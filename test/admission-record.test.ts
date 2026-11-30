// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// The effective admission decision is recorded in the transaction that decides the debit, for
// every outcome in the contract (src/gateway/admission-record.ts), and its digest commits to the
// recorded fields. A failure recording it rolls the debit back.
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
  dbPath = join(tmpdir(), `admission-record-${randomUUID()}.db`)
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

function setup(name: string, scope: string, agentStatus = 'active') {
  const { tenant, apiKey } = createTenant({ name, email: `${name}-${randomUUID()}@test.local` })
  const root = `root-${randomUUID()}`
  const agent = `agent-${randomUUID()}`
  const delegationId = `d-${randomUUID()}`
  const db = getDB()
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, is_root) VALUES (?, ?, ?, ?, 'active', 1)`).run(randomUUID(), tenant.id, root, `pk-${root}`)
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, ?)`).run(randomUUID(), tenant.id, agent, `pk-${agent}`, agentStatus)
  db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status, spend_limit, spend_used) VALUES (?, ?, ?, ?, ?, 'active', 100, 0)`)
    .run(delegationId, tenant.id, root, agent, scope)
  return { tenant, apiKey, agent, delegationId }
}

async function call(method: string, path: string, key: string, body?: unknown) {
  const r = await fetch(`${baseUrl}/api/v1${path}`, {
    method,
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  return { status: r.status, json: await r.json() as any }
}
const spent = (delegationId: string) => (getDB().prepare(`SELECT spend_used FROM delegations WHERE id = ?`).get(delegationId) as any).spend_used

async function evaluateAndRead(apiKey: string, body: Record<string, unknown>) {
  const r = await call('POST', '/evaluate', apiKey, body)
  const rec = await call('GET', `/admission-decisions/${r.json.evaluation_id}`, apiKey)
  assert.equal(rec.status, 200, JSON.stringify(r.json))
  assert.equal(rec.json.digest_matches, true)
  assert.equal(rec.json.record_digest, r.json.admission_digest)
  assert.equal(rec.json.effective_verdict, r.json.effective_verdict)
  return { response: r.json, record: rec.json }
}

describe('admission contract: one recorded decision per evaluation', () => {
  it('raw permit, allowed: effective permit, debited', async () => {
    const { apiKey, agent, delegationId } = setup('ar-permit', 'data:read')
    const { record } = await evaluateAndRead(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5 })
    assert.equal(record.raw_verdict, 'permit')
    assert.equal(record.mode, 'observe')
    assert.equal(record.mode_source, 'default')
    assert.equal(record.effect, 'permit')
    assert.equal(record.debit_amount, 5)
    assert.equal(record.debit_cents, 500)
    assert.equal(record.delegation_id, delegationId)
    assert.equal(spent(delegationId), 5)
  })

  it('raw permit, blocked by the mode: effective deny, nothing debited', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('ar-blocked', 'delete:files')
    setMode({ tenantId: tenant.id, mode: 'emergency' })
    const { record } = await evaluateAndRead(apiKey, { agent_id: agent, action_type: 'read:files', scope_required: 'delete:files', estimated_cost: 5 })
    assert.equal(record.raw_verdict, 'permit')
    assert.equal(record.mode, 'emergency')
    assert.equal(record.mode_source, 'tenant')
    assert.equal(record.risk, 'high')
    assert.equal(record.effect, 'block')
    assert.equal(record.effective_verdict, 'deny')
    assert.equal(record.debit_amount, 0)
    assert.equal(spent(delegationId), 0)
  })

  it('raw deny, let through in observe: effective permit, nothing debited', async () => {
    const { apiKey, agent, delegationId } = setup('ar-observe', 'data:read')
    const { response, record } = await evaluateAndRead(apiKey, { agent_id: agent, action_type: 'data:write', scope_required: 'data:write', estimated_cost: 5 })
    assert.equal(record.raw_verdict, 'deny')
    assert.equal(record.effective_verdict, 'permit')
    assert.equal(record.effect, response.mode_effect)
    assert.equal(record.debit_amount, 0)
    assert.equal(spent(delegationId), 0)
  })

  it('raw deny, blocked: effective deny', async () => {
    const { tenant, apiKey, agent } = setup('ar-enforce', 'data:read')
    setMode({ tenantId: tenant.id, mode: 'enforce' })
    const { record } = await evaluateAndRead(apiKey, { agent_id: agent, action_type: 'data:write', scope_required: 'data:write' })
    assert.equal(record.raw_verdict, 'deny')
    assert.equal(record.effect, 'block')
    assert.equal(record.effective_verdict, 'deny')
  })

  it('configuration error: effective deny with the mode error, nothing debited', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('ar-config', 'data:read')
    getDB().prepare(`INSERT INTO mode_config (id, tenant_id, workflow_id, mode) VALUES (?, ?, '', 'chaos')`).run(randomUUID(), tenant.id)
    const { record } = await evaluateAndRead(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5 })
    assert.equal(record.raw_verdict, 'permit')
    assert.equal(record.mode, null)
    assert.equal(record.mode_error, 'mode_config_unsupported')
    assert.equal(record.effective_verdict, 'deny')
    assert.equal(spent(delegationId), 0)
  })

  it('mandatory denial (pre-flight guard): recorded with its policy evaluation', async () => {
    const { apiKey, agent } = setup('ar-guard', 'admin:delete')
    const { response, record } = await evaluateAndRead(apiKey, { agent_id: agent, action_type: 'admin:delete', scope_required: 'admin:delete' })
    assert.equal(record.effect, 'mandatory_deny')
    assert.equal(record.mode, null)
    assert.equal(record.mode_reason, response.violations[0])
    assert.ok(getDB().prepare(`SELECT 1 FROM policy_evaluations WHERE id = ?`).get(response.evaluation_id))
  })

  it('mandatory denial (suspended agent on arrival): recorded', async () => {
    const { apiKey, agent } = setup('ar-suspended', 'data:read', 'suspended')
    const { record } = await evaluateAndRead(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read' })
    assert.equal(record.effect, 'mandatory_deny')
    assert.equal(record.mode_reason, 'agent_suspended')
  })
})

describe('admission record: the workflow and both configured modes', () => {
  it('records the named workflow, the tenant floor and the workflow mode, and which one decided', async () => {
    const { tenant, apiKey, agent } = setup('ar-workflow', 'delete:files')
    setMode({ tenantId: tenant.id, mode: 'enforce' })
    setMode({ tenantId: tenant.id, mode: 'emergency', workflowId: 'wf-incident' })
    const { record } = await evaluateAndRead(apiKey, { agent_id: agent, action_type: 'read:files', scope_required: 'delete:files', workflow_id: 'wf-incident' })
    assert.equal(record.workflow_id, 'wf-incident')
    assert.equal(record.tenant_mode, 'enforce')
    assert.equal(record.tenant_mode_source, 'tenant')
    assert.equal(record.workflow_mode, 'emergency')
    assert.equal(record.mode, 'emergency')
    assert.equal(record.mode_source, 'workflow')
    assert.equal(record.effective_verdict, 'deny')
  })

  it('records a named workflow with no row as having no workflow mode', async () => {
    const { apiKey, agent } = setup('ar-workflow-none', 'data:read')
    const { record } = await evaluateAndRead(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', workflow_id: 'wf-unset' })
    assert.equal(record.workflow_id, 'wf-unset')
    assert.equal(record.tenant_mode, 'observe')
    assert.equal(record.tenant_mode_source, 'default')
    assert.equal(record.workflow_mode, null)
  })

  it('refuses a workflow_id that is not a string, before any evaluation', async () => {
    const { apiKey, agent } = setup('ar-workflow-type', 'data:read')
    const r = await call('POST', '/evaluate', apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', workflow_id: { x: 1 } })
    assert.equal(r.status, 400)
  })
})

describe('admission record integrity', () => {
  it('a failure recording the decision rolls the debit and the evaluation back', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('ar-atomic', 'data:read')
    const evaluationsBefore = (getDB().prepare(`SELECT COUNT(*) AS c FROM policy_evaluations WHERE tenant_id = ?`).get(tenant.id) as any).c
    getDB().exec(`CREATE TRIGGER fail_admission BEFORE INSERT ON admission_decisions BEGIN SELECT RAISE(ABORT, 'injected'); END`)
    try {
      const r = await call('POST', '/evaluate', apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5 })
      assert.equal(r.status, 500)
    } finally {
      getDB().exec(`DROP TRIGGER IF EXISTS fail_admission`)
    }
    assert.equal(spent(delegationId), 0)
    assert.equal((getDB().prepare(`SELECT COUNT(*) AS c FROM policy_evaluations WHERE tenant_id = ?`).get(tenant.id) as any).c, evaluationsBefore)
  })

  it('a changed field no longer matches the digest', async () => {
    const { apiKey, agent } = setup('ar-tamper', 'data:read')
    const { response } = await evaluateAndRead(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5 })
    getDB().prepare(`UPDATE admission_decisions SET debit_amount = 0 WHERE evaluation_id = ?`).run(response.evaluation_id)
    const rec = await call('GET', `/admission-decisions/${response.evaluation_id}`, apiKey)
    assert.equal(rec.json.digest_matches, false)
  })

  it('another tenant cannot read the decision', async () => {
    const a = setup('ar-owner', 'data:read')
    const b = setup('ar-other', 'data:read')
    const r = await call('POST', '/evaluate', a.apiKey, { agent_id: a.agent, action_type: 'data:read', scope_required: 'data:read' })
    assert.equal((await call('GET', `/admission-decisions/${r.json.evaluation_id}`, b.apiKey)).status, 404)
  })
})
