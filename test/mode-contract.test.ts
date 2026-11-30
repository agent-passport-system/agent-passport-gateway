// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// The enforcement mode is decided inside the /evaluate admission transaction, before any debit.
// A request the mode blocks is never debited. No mode configuration keeps the documented observe
// default. A mode configuration that cannot be read, or that names an unsupported mode, blocks.
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { unlinkSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import type { Server } from 'node:http'
import express from 'express'
import { initDB, getDB } from '../src/db/schema.js'
import { initGatewayIdentity } from '../src/gateway/identity.js'
import { authMiddleware, createTenant } from '../src/auth/api-keys.js'
import { gatewayRouter } from '../src/gateway/enforce.js'
import { setMode } from '../src/gateway/simulation/mode-config.js'

let dbPath: string
let server: Server
let baseUrl: string

before(async () => {
  dbPath = join(tmpdir(), `mode-contract-${randomUUID()}.db`)
  initDB(dbPath)
  initGatewayIdentity()
  const app = express()
  app.use(express.json())
  app.use('/api/v1', authMiddleware, gatewayRouter)
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      baseUrl = `http://127.0.0.1:${(server.address() as any).port}`
      resolve()
    })
  })
})

after(() => {
  server?.close()
  try { getDB().close() } catch {}
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) { try { unlinkSync(f) } catch {} }
})

// root --d--> agent with a legacy dollar budget of 100.
function setup(name: string, scope: string) {
  const { tenant, apiKey } = createTenant({ name, email: `${name}-${randomUUID()}@test.local` })
  const root = `root-${randomUUID()}`
  const agent = `agent-${randomUUID()}`
  const delegationId = `d-${randomUUID()}`
  const db = getDB()
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, is_root) VALUES (?, ?, ?, ?, 'active', 1)`).run(randomUUID(), tenant.id, root, `pk-${root}`)
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, 'active')`).run(randomUUID(), tenant.id, agent, `pk-${agent}`)
  db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status, spend_limit, spend_used) VALUES (?, ?, ?, ?, ?, 'active', 100, 0)`)
    .run(delegationId, tenant.id, root, agent, scope)
  return { tenant, apiKey, agent, delegationId }
}

async function evaluate(apiKey: string, body: Record<string, unknown>) {
  const r = await fetch(`${baseUrl}/api/v1/evaluate`, {
    method: 'POST',
    headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  return { status: r.status, json: await r.json() as any }
}

const spendUsed = (tenantId: string, delegationId: string) =>
  (getDB().prepare(`SELECT spend_used FROM delegations WHERE tenant_id = ? AND id = ?`).get(tenantId, delegationId) as any).spend_used

describe('mode contract: the mode is decided before the debit', () => {
  it('no configuration keeps the observe default: a permit is debited', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('mc-default', 'data:read')
    const r = await evaluate(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5 })
    assert.equal(r.json.mode, 'observe')
    assert.equal(r.json.verdict, 'permit')
    assert.equal(r.json.effective_verdict, 'permit')
    assert.equal(spendUsed(tenant.id, delegationId), 5)
  })

  it('observe lets a raw deny through and debits nothing', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('mc-observe-deny', 'data:read')
    const r = await evaluate(apiKey, { agent_id: agent, action_type: 'data:write', scope_required: 'data:write', estimated_cost: 5 })
    assert.equal(r.json.verdict, 'deny')
    assert.equal(r.json.effective_verdict, 'permit')
    assert.equal(r.json.enforced, false)
    assert.equal(spendUsed(tenant.id, delegationId), 0)
  })

  it('enforce blocks a raw deny and debits nothing', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('mc-enforce-deny', 'data:read')
    setMode({ tenantId: tenant.id, mode: 'enforce' })
    const r = await evaluate(apiKey, { agent_id: agent, action_type: 'data:write', scope_required: 'data:write', estimated_cost: 5 })
    assert.equal(r.json.verdict, 'deny')
    assert.equal(r.json.mode, 'enforce')
    assert.equal(r.json.effective_verdict, 'deny')
    assert.equal(r.json.enforced, true)
    assert.equal(spendUsed(tenant.id, delegationId), 0)
  })

  // The risk band comes from the scope root (delete is high risk). The action type is a read, so
  // the freshness tier allows it without evidence and the raw policy verdict is a permit.
  it('emergency blocks a high-risk permit, and the blocked permit is not debited', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('mc-emergency', 'delete:files')
    setMode({ tenantId: tenant.id, mode: 'emergency' })
    const r = await evaluate(apiKey, { agent_id: agent, action_type: 'read:files', scope_required: 'delete:files', estimated_cost: 5 })
    assert.equal(r.json.verdict, 'permit', JSON.stringify(r.json))
    assert.equal(r.json.effective_verdict, 'deny')
    assert.equal(r.json.enforced, true)
    assert.equal(r.json.mode_effect, 'block')
    assert.equal(spendUsed(tenant.id, delegationId), 0)
  })

  it('emergency lets a medium-risk permit through and debits it (control)', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('mc-emergency-medium', 'data:read')
    setMode({ tenantId: tenant.id, mode: 'emergency' })
    const r = await evaluate(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5 })
    assert.equal(r.json.effective_verdict, 'permit')
    assert.equal(spendUsed(tenant.id, delegationId), 5)
  })
})

describe('mode contract: an unreadable or unsupported configuration blocks', () => {
  it('a configuration that cannot be read blocks a permit and debits nothing', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('mc-unreadable', 'data:read')
    setMode({ tenantId: tenant.id, mode: 'enforce' })
    getDB().exec(`ALTER TABLE mode_config RENAME TO mode_config_hidden`)
    try {
      const r = await evaluate(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5 })
      assert.equal(r.json.verdict, 'permit')
      assert.equal(r.json.effective_verdict, 'deny')
      assert.equal(r.json.enforced, true)
      assert.equal(r.json.mode_error, 'mode_config_unreadable')
      assert.equal(r.json.mode, null)
      assert.equal(spendUsed(tenant.id, delegationId), 0)
    } finally {
      getDB().exec(`ALTER TABLE mode_config_hidden RENAME TO mode_config`)
    }
  })

  it('a tenant mode the gateway does not support blocks', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('mc-unsupported', 'data:read')
    getDB().prepare(`INSERT INTO mode_config (id, tenant_id, workflow_id, mode) VALUES (?, ?, '', 'chaos')`).run(randomUUID(), tenant.id)
    const r = await evaluate(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5 })
    assert.equal(r.json.effective_verdict, 'deny')
    assert.equal(r.json.mode_error, 'mode_config_unsupported')
    assert.equal(spendUsed(tenant.id, delegationId), 0)
  })

  it('an unsupported workflow override blocks requests naming that workflow only', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('mc-unsupported-wf', 'data:read')
    setMode({ tenantId: tenant.id, mode: 'enforce' })
    getDB().prepare(`INSERT INTO mode_config (id, tenant_id, workflow_id, mode) VALUES (?, ?, 'wf-1', 'chaos')`).run(randomUUID(), tenant.id)
    const blocked = await evaluate(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5, workflow_id: 'wf-1' })
    assert.equal(blocked.json.effective_verdict, 'deny')
    assert.equal(blocked.json.mode_error, 'mode_config_unsupported')
    const allowed = await evaluate(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5 })
    assert.equal(allowed.json.mode, 'enforce')
    assert.equal(allowed.json.effective_verdict, 'permit')
    assert.equal(spendUsed(tenant.id, delegationId), 5)
  })
})
