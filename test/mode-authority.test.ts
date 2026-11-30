// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// Who can change enforcement (C1), and what a caller-named workflow can do (C1b).
//   - A runtime key can read the mode but cannot change it, in either direction. A tenant_admin
//     key can change it.
//   - The tenant mode (configured or default) is a floor. A workflow mode named by the caller can
//     make a decision stricter and never looser.
//   - The read-only mode routes report what admission does, including an unavailable configuration.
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
import { issueTenantAdminKey } from '../src/auth/tenant-admin.js'
import { gatewayRouter } from '../src/gateway/enforce.js'
import { simulationRouter } from '../src/gateway/simulation/router.js'
import { setMode } from '../src/gateway/simulation/mode-config.js'

let dbPath: string
let server: Server
let baseUrl: string

before(async () => {
  dbPath = join(tmpdir(), `mode-authority-${randomUUID()}.db`)
  initDB(dbPath)
  initGatewayIdentity()
  const app = express()
  app.use(express.json())
  app.use('/api/v1', authMiddleware, gatewayRouter)
  app.use('/api/v1', authMiddleware, simulationRouter)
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
  return { tenant, apiKey, agent, delegationId, adminKey: issueTenantAdminKey(tenant.id).apiKey }
}

async function call(method: string, path: string, key: string, body?: unknown) {
  const r = await fetch(`${baseUrl}/api/v1${path}`, {
    method,
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  return { status: r.status, json: await r.json() as any }
}
const storedMode = (tenantId: string, workflowId = '') =>
  (getDB().prepare(`SELECT mode FROM mode_config WHERE tenant_id = ? AND workflow_id = ?`).get(tenantId, workflowId) as any)?.mode ?? null

describe('C1: only a management key changes the enforcement mode', () => {
  it('a runtime key cannot relax enforce to observe', async () => {
    const { tenant, apiKey } = setup('c1-relax', 'data:read')
    setMode({ tenantId: tenant.id, mode: 'enforce' })
    const r = await call('PUT', '/modes', apiKey, { mode: 'observe' })
    assert.equal(r.status, 403)
    assert.equal(r.json.code, 'tenant_admin_required')
    assert.equal(storedMode(tenant.id), 'enforce')
  })

  it('a runtime key cannot tighten either, or add a workflow row', async () => {
    const { tenant, apiKey } = setup('c1-tighten', 'data:read')
    assert.equal((await call('PUT', '/modes', apiKey, { mode: 'emergency' })).status, 403)
    assert.equal((await call('PUT', '/modes', apiKey, { mode: 'observe', workflow_id: 'wf' })).status, 403)
    assert.equal(storedMode(tenant.id), null)
    assert.equal(storedMode(tenant.id, 'wf'), null)
  })

  it('a tenant_admin key changes the mode, and both keys can read it', async () => {
    const { tenant, apiKey, adminKey } = setup('c1-admin', 'data:read')
    const put = await call('PUT', '/modes', adminKey, { mode: 'enforce' })
    assert.equal(put.status, 200, JSON.stringify(put.json))
    assert.equal(storedMode(tenant.id), 'enforce')
    for (const key of [apiKey, adminKey]) {
      const r = await call('GET', '/modes', key)
      assert.equal(r.status, 200)
      assert.equal(r.json.active_mode, 'enforce')
      assert.equal(r.json.status, 'configured')
    }
  })
})

describe('C1b: the tenant mode is a floor for caller-named workflows', () => {
  it('a looser workflow mode does not let through a raw deny the tenant blocks', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('c1b-loose', 'data:read')
    setMode({ tenantId: tenant.id, mode: 'enforce' })
    setMode({ tenantId: tenant.id, mode: 'observe', workflowId: 'wf-loose' })
    const r = await call('POST', '/evaluate', apiKey, { agent_id: agent, action_type: 'data:write', scope_required: 'data:write', estimated_cost: 5, workflow_id: 'wf-loose' })
    assert.equal(r.json.verdict, 'deny')
    assert.equal(r.json.effective_verdict, 'deny')
    assert.equal(r.json.mode, 'enforce')
    assert.equal(r.json.mode_source, 'tenant')
    const spent = (getDB().prepare(`SELECT spend_used FROM delegations WHERE id = ?`).get(delegationId) as any).spend_used
    assert.equal(spent, 0)
  })

  it('a stricter workflow mode applies to requests naming it, and not to others', async () => {
    const { tenant, apiKey, agent } = setup('c1b-strict', 'data:read')
    setMode({ tenantId: tenant.id, mode: 'enforce', workflowId: 'wf-strict' })
    const named = await call('POST', '/evaluate', apiKey, { agent_id: agent, action_type: 'data:write', scope_required: 'data:write', workflow_id: 'wf-strict' })
    assert.equal(named.json.effective_verdict, 'deny')
    assert.equal(named.json.mode, 'enforce')
    assert.equal(named.json.mode_source, 'workflow')
    const other = await call('POST', '/evaluate', apiKey, { agent_id: agent, action_type: 'data:write', scope_required: 'data:write' })
    assert.equal(other.json.effective_verdict, 'permit')
    assert.equal(other.json.mode, 'observe')
    assert.equal(other.json.mode_source, 'default')
  })

  it('a workflow in emergency holds a high-risk permit the tenant enforce would pass', async () => {
    const { tenant, apiKey, agent } = setup('c1b-emergency', 'delete:files')
    setMode({ tenantId: tenant.id, mode: 'enforce' })
    setMode({ tenantId: tenant.id, mode: 'emergency', workflowId: 'wf-incident' })
    const r = await call('POST', '/evaluate', apiKey, { agent_id: agent, action_type: 'read:files', scope_required: 'delete:files', workflow_id: 'wf-incident' })
    assert.equal(r.json.verdict, 'permit', JSON.stringify(r.json))
    assert.equal(r.json.effective_verdict, 'deny')
    assert.equal(r.json.mode, 'emergency')
  })
})

describe('read-only mode routes report what admission does', () => {
  it('no configuration reads as the default, not as configured', async () => {
    const { apiKey } = setup('read-default', 'data:read')
    const r = await call('GET', '/modes', apiKey)
    assert.equal(r.json.active_mode, 'observe')
    assert.equal(r.json.status, 'default')
  })

  it('an unsupported stored mode reads as unavailable, and the metric refuses', async () => {
    const { tenant, apiKey } = setup('read-unsupported', 'data:read')
    getDB().prepare(`INSERT INTO mode_config (id, tenant_id, workflow_id, mode) VALUES (?, ?, '', 'chaos')`).run(randomUUID(), tenant.id)
    const r = await call('GET', '/modes', apiKey)
    assert.equal(r.json.active_mode, null)
    assert.equal(r.json.status, 'unavailable')
    assert.equal(r.json.mode_error, 'mode_config_unsupported')
    const m = await call('GET', '/modes/migration-metric', apiKey)
    assert.equal(m.status, 503)
    assert.equal(m.json.mode_error, 'mode_config_unsupported')
  })
})
