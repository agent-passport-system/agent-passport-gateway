// /evaluate decides on the acting agent's posture as committed at the decision, not as read
// when the request arrived. Each race test holds the entity verification call open, changes
// the agent row, then lets the request finish.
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
import { gatewayRouter, actingAgentPostureDenial } from '../src/gateway/enforce.js'
import { initModeConfigTable, setMode } from '../src/gateway/simulation/mode-config.js'
import { ENFORCEMENT_MODES } from '../src/gateway/simulation/modes.js'

let dbPath: string
let server: Server
let baseUrl: string
const realFetch = globalThis.fetch
let entered: (() => void) | null = null
let release: Promise<void> | null = null

before(async () => {
  dbPath = join(tmpdir(), `evaluate-posture-${randomUUID()}.db`)
  initDB(dbPath)
  initGatewayIdentity()
  initModeConfigTable()
  const app = express()
  app.use(express.json())
  app.use('/api/v1', authMiddleware, gatewayRouter)
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      baseUrl = `http://127.0.0.1:${(server.address() as any).port}`
      resolve()
    })
  })
  globalThis.fetch = (async (input: any, init?: any) => {
    if (String(input).startsWith('https://entity.example/')) {
      entered?.()
      if (release) await release
      return { ok: true, json: async () => ({ status: 'active' }) } as any
    }
    return realFetch(input, init)
  }) as any
})

after(() => {
  globalThis.fetch = realFetch
  server?.close()
  try { getDB().close() } catch {}
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) { try { unlinkSync(f) } catch {} }
})

async function post(apiKey: string, path: string, body: Record<string, unknown>) {
  const r = await realFetch(`${baseUrl}/api/v1${path}`, {
    method: 'POST',
    headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  return { status: r.status, json: await r.json() as any }
}

function setup(name: string) {
  const { tenant, apiKey } = createTenant({ name, email: `${name}-${randomUUID()}@test.local` })
  const root = `root-${randomUUID()}`
  const agent = `agent-${randomUUID()}`
  const db = getDB()
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, 'active')`)
    .run(randomUUID(), tenant.id, root, `pk-${root}`)
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, entity_id, entity_verification_endpoint) VALUES (?, ?, ?, ?, 'active', 'ent-1', 'https://entity.example/status')`)
    .run(randomUUID(), tenant.id, agent, `pk-${agent}`)
  db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status, spend_limit, spend_used) VALUES (?, ?, ?, ?, 'data:read', 'active', 100, 0)`)
    .run(randomUUID(), tenant.id, root, agent)
  return { tenant, apiKey, agent }
}

const body = (agent: string) => ({ agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5 })

function spendUsed(tenantId: string, agent: string): number {
  return (getDB().prepare(`SELECT spend_used FROM delegations WHERE tenant_id = ? AND child_agent_id = ?`).get(tenantId, agent) as any).spend_used
}

function records(tenantId: string, evaluationId: string) {
  const evaluation = getDB().prepare(`SELECT verdict, reason FROM policy_evaluations WHERE tenant_id = ? AND id = ?`).get(tenantId, evaluationId) as any
  const receipt = getDB().prepare(`SELECT verdict, reason_code FROM evaluation_receipts WHERE tenant_id = ? AND evaluation_id = ?`).get(tenantId, evaluationId) as any
  return { evaluation, receipt }
}

/** Start an evaluate, wait until it is held at the entity check, run `change`, then let it finish. */
async function evaluateWithChangeDuringWait(apiKey: string, agent: string, change: () => Promise<void> | void) {
  let open!: () => void
  release = new Promise<void>((r) => { open = r })
  const inFlight = new Promise<void>((r) => { entered = r })
  const pending = post(apiKey, '/evaluate', body(agent))
  pending.catch(() => {})
  try {
    await within(inFlight, 'the request to reach the entity check')
    await change()
  } finally {
    // Always let the held request go, so a failed step cannot leave it waiting.
    open()
    release = null; entered = null
  }
  return within(pending, 'the evaluate response')
}

/** Bounded wait: a step that never completes fails the test instead of hanging it. */
function within<T>(p: Promise<T>, what: string, ms = 5000): Promise<T> {
  let timer: NodeJS.Timeout
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timed out after ${ms} ms waiting for ${what}`)), ms)
  })
  return Promise.race([p, timeout]).finally(() => clearTimeout(timer)) as Promise<T>
}

describe('/evaluate re-reads the acting agent posture inside the decision transaction', () => {
  it('active agent: permit, spend debited once, permit recorded', async () => {
    const { tenant, apiKey, agent } = setup('active')
    const e = await evaluateWithChangeDuringWait(apiKey, agent, () => {})
    assert.equal(e.json.verdict, 'permit', JSON.stringify(e.json))
    assert.equal(spendUsed(tenant.id, agent), 5)
    const { evaluation, receipt } = records(tenant.id, e.json.evaluation_id)
    assert.equal(evaluation.verdict, 'permit')
    assert.equal(receipt.verdict, 'permit')
  })

  it('suspended during the wait: deny, no debit, deny receipt', async () => {
    const { tenant, apiKey, agent } = setup('suspended')
    const e = await evaluateWithChangeDuringWait(apiKey, agent, async () => {
      const s = await post(apiKey, `/agents/${agent}/posture`, { status: 'suspended', reason: 'test' })
      assert.equal(s.status, 200, JSON.stringify(s.json))
    })
    assert.equal(e.json.verdict, 'deny', JSON.stringify(e.json))
    assert.deepEqual(e.json.violations, ['agent_suspended'])
    assert.equal(spendUsed(tenant.id, agent), 0)
    const { evaluation, receipt } = records(tenant.id, e.json.evaluation_id)
    assert.equal(evaluation.verdict, 'deny')
    assert.equal(receipt.verdict, 'deny')
    assert.equal(receipt.reason_code, 'agent_suspended')
  })

  it('scope restricted during the wait: deny, no debit', async () => {
    const { tenant, apiKey, agent } = setup('restricted')
    const e = await evaluateWithChangeDuringWait(apiKey, agent, async () => {
      const s = await post(apiKey, `/agents/${agent}/posture`, { status: 'restricted', reason: 'test', restricted_scopes: ['data'] })
      assert.equal(s.status, 200, JSON.stringify(s.json))
    })
    assert.equal(e.json.verdict, 'deny', JSON.stringify(e.json))
    assert.deepEqual(e.json.violations, ['scope_restricted'])
    assert.equal(spendUsed(tenant.id, agent), 0)
    assert.equal(records(tenant.id, e.json.evaluation_id).receipt.reason_code, 'scope_restricted')
  })

  it('agent status set to revoked during the wait, delegation row still active: deny, no debit', async () => {
    const { tenant, apiKey, agent } = setup('revoked')
    const e = await evaluateWithChangeDuringWait(apiKey, agent, () => {
      getDB().prepare(`UPDATE agents SET status = 'revoked' WHERE tenant_id = ? AND agent_id = ?`).run(tenant.id, agent)
    })
    assert.equal(e.json.verdict, 'deny', JSON.stringify(e.json))
    assert.deepEqual(e.json.violations, ['agent_not_active'])
    assert.equal(spendUsed(tenant.id, agent), 0)
    assert.equal(records(tenant.id, e.json.evaluation_id).receipt.verdict, 'deny')
  })

  it('agent status set to frozen during the wait: deny, no debit', async () => {
    const { tenant, apiKey, agent } = setup('frozen')
    const e = await evaluateWithChangeDuringWait(apiKey, agent, () => {
      getDB().prepare(`UPDATE agents SET status = 'frozen' WHERE tenant_id = ? AND agent_id = ?`).run(tenant.id, agent)
    })
    assert.equal(e.json.verdict, 'deny', JSON.stringify(e.json))
    assert.equal(spendUsed(tenant.id, agent), 0)
  })

  it('a suspension after a completed permit changes nothing about that permit', async () => {
    const { tenant, apiKey, agent } = setup('after')
    const e = await evaluateWithChangeDuringWait(apiKey, agent, () => {})
    assert.equal(e.json.verdict, 'permit')
    const s = await post(apiKey, `/agents/${agent}/posture`, { status: 'suspended', reason: 'test' })
    assert.equal(s.status, 200)
    assert.equal(spendUsed(tenant.id, agent), 5)
    const { evaluation, receipt } = records(tenant.id, e.json.evaluation_id)
    assert.equal(evaluation.verdict, 'permit')
    assert.equal(receipt.verdict, 'permit')
  })

  for (const mode of ENFORCEMENT_MODES) {
    it(`mode ${mode}: a suspension during the wait is a deny, with no debit and a deny receipt`, async () => {
      const { tenant, apiKey, agent } = setup(`mode-${mode}`)
      setMode({ tenantId: tenant.id, mode })
      const e = await evaluateWithChangeDuringWait(apiKey, agent, async () => {
        const s = await post(apiKey, `/agents/${agent}/posture`, { status: 'suspended', reason: 'test' })
        assert.equal(s.status, 200, JSON.stringify(s.json))
      })
      assert.equal(e.json.verdict, 'deny', JSON.stringify(e.json))
      assert.equal(e.json.effective_verdict, 'deny', JSON.stringify(e.json))
      assert.equal(e.json.enforced, true)
      assert.deepEqual(e.json.violations, ['agent_suspended'])
      assert.equal(spendUsed(tenant.id, agent), 0)
      const { evaluation, receipt } = records(tenant.id, e.json.evaluation_id)
      assert.equal(evaluation.verdict, 'deny')
      assert.equal(receipt.verdict, 'deny')
      assert.equal(receipt.reason_code, 'agent_suspended')
    })
  }

  it('agent row removed during the wait: deny, no debit, evaluation and deny receipt recorded', async () => {
    const { tenant, apiKey, agent } = setup('removed')
    const e = await evaluateWithChangeDuringWait(apiKey, agent, () => {
      const r = getDB().prepare(`DELETE FROM agents WHERE tenant_id = ? AND agent_id = ?`).run(tenant.id, agent)
      assert.equal(r.changes, 1)
    })
    assert.equal(e.status, 200, JSON.stringify(e.json))
    assert.equal(e.json.verdict, 'deny', JSON.stringify(e.json))
    assert.deepEqual(e.json.violations, ['agent_not_active'])
    assert.equal(spendUsed(tenant.id, agent), 0)
    const { evaluation, receipt } = records(tenant.id, e.json.evaluation_id)
    assert.equal(evaluation.verdict, 'deny')
    assert.equal(receipt.verdict, 'deny')
    assert.equal(receipt.reason_code, 'agent_not_active')
  })

  it('status unavailable fails closed', () => {
    assert.equal(actingAgentPostureDenial(undefined, 'data:read')?.code, 'agent_not_active')
    assert.equal(actingAgentPostureDenial(null, 'data:read')?.code, 'agent_not_active')
    assert.equal(actingAgentPostureDenial({ status: null }, 'data:read')?.code, 'agent_not_active')
    assert.equal(actingAgentPostureDenial({ status: 'something-new' }, 'data:read')?.code, 'agent_not_active')
    assert.equal(actingAgentPostureDenial({ status: 'active' }, 'data:read'), null)
    assert.equal(actingAgentPostureDenial({ status: 'restricted', restricted_scopes: '["pay"]' }, 'payroll'), null)
    assert.equal(actingAgentPostureDenial({ status: 'restricted', restricted_scopes: '["pay"]' }, 'pay:send')?.code, 'scope_restricted')
  })
})
