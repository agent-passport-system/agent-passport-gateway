// A restricted scope list is accepted only in a shape the gateway can enforce, and a stored
// list it cannot read denies instead of restricting nothing.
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
import { gatewayRouter, actingAgentPostureDenial, parseRestrictedScopes } from '../src/gateway/enforce.js'
import { initModeConfigTable, setMode } from '../src/gateway/simulation/mode-config.js'
import { ENFORCEMENT_MODES } from '../src/gateway/simulation/modes.js'

let dbPath: string
let server: Server
let baseUrl: string
const realFetch = globalThis.fetch
let entered: (() => void) | null = null
let release: Promise<void> | null = null
let entityCalls = 0

before(async () => {
  dbPath = join(tmpdir(), `posture-scopes-${randomUUID()}.db`)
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
      entityCalls++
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

function setup(name: string, withEntity = false) {
  const { tenant, apiKey } = createTenant({ name, email: `${name}-${randomUUID()}@test.local` })
  const root = `root-${randomUUID()}`
  const agent = `agent-${randomUUID()}`
  const db = getDB()
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, 'active')`)
    .run(randomUUID(), tenant.id, root, `pk-${root}`)
  if (withEntity) {
    db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, entity_id, entity_verification_endpoint) VALUES (?, ?, ?, ?, 'active', 'ent-1', 'https://entity.example/status')`)
      .run(randomUUID(), tenant.id, agent, `pk-${agent}`)
  } else {
    db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, 'active')`)
      .run(randomUUID(), tenant.id, agent, `pk-${agent}`)
  }
  db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status, spend_limit, spend_used) VALUES (?, ?, ?, ?, 'data:read', 'active', 100, 0)`)
    .run(randomUUID(), tenant.id, root, agent)
  return { tenant, apiKey, agent }
}

const evalBody = (agent: string, scope = 'data:read') => ({ agent_id: agent, action_type: scope, scope_required: scope, estimated_cost: 5 })

function agentRow(tenantId: string, agent: string) {
  return getDB().prepare(`SELECT status, restricted_scopes FROM agents WHERE tenant_id = ? AND agent_id = ?`).get(tenantId, agent) as any
}

function spendUsed(tenantId: string, agent: string): number {
  return (getDB().prepare(`SELECT spend_used FROM delegations WHERE tenant_id = ? AND child_agent_id = ?`).get(tenantId, agent) as any).spend_used
}

function receipt(tenantId: string, evaluationId: string) {
  return getDB().prepare(`SELECT verdict, reason_code FROM evaluation_receipts WHERE tenant_id = ? AND evaluation_id = ?`).get(tenantId, evaluationId) as any
}

function within<T>(p: Promise<T>, what: string, ms = 5000): Promise<T> {
  let timer: NodeJS.Timeout
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timed out after ${ms} ms waiting for ${what}`)), ms)
  })
  return Promise.race([p, timeout]).finally(() => clearTimeout(timer)) as Promise<T>
}

const malformedBodies: Array<[string, unknown]> = [
  ['a string', 'data'],
  ['an object', { data: true }],
  ['an array of numbers', [1]],
  ['an empty array', []],
  ['an array with an empty string', ['data', '']],
  ['an array with a blank string', ['  ']],
  ['null', null],
]

describe('posture route refuses a restricted scope list it cannot enforce', () => {
  for (const [label, value] of malformedBodies) {
    it(`restricted_scopes as ${label}: 400, agent row unchanged`, async () => {
      const { tenant, apiKey, agent } = setup(`route-${label.replace(/\W+/g, '-')}`)
      const r = await post(apiKey, `/agents/${agent}/posture`, { status: 'restricted', reason: 'test', restricted_scopes: value })
      assert.equal(r.status, 400, JSON.stringify(r.json))
      assert.deepEqual(agentRow(tenant.id, agent), { status: 'active', restricted_scopes: null })
    })
  }

  it('restricted_scopes missing: 400', async () => {
    const { tenant, apiKey, agent } = setup('route-missing')
    const r = await post(apiKey, `/agents/${agent}/posture`, { status: 'restricted', reason: 'test' })
    assert.equal(r.status, 400)
    assert.equal(agentRow(tenant.id, agent).status, 'active')
  })

  it('a valid list that covers the scope is stored and denies it', async () => {
    const { tenant, apiKey, agent } = setup('route-valid-deny')
    const r = await post(apiKey, `/agents/${agent}/posture`, { status: 'restricted', reason: 'test', restricted_scopes: ['data'] })
    assert.equal(r.status, 200, JSON.stringify(r.json))
    assert.deepEqual(agentRow(tenant.id, agent), { status: 'restricted', restricted_scopes: '["data"]' })
    setMode({ tenantId: tenant.id, mode: 'enforce' })
    const denied = await post(apiKey, '/evaluate', evalBody(agent))
    assert.equal(denied.json.verdict, 'deny')
    assert.deepEqual(denied.json.violations, ['scope_restricted'])
    assert.equal(spendUsed(tenant.id, agent), 0)
  })

  it('a valid list that does not cover the scope permits it in enforce mode, and debits', async () => {
    const { tenant, apiKey, agent } = setup('route-valid-permit')
    const r = await post(apiKey, `/agents/${agent}/posture`, { status: 'restricted', reason: 'test', restricted_scopes: ['data:write'] })
    assert.equal(r.status, 200, JSON.stringify(r.json))
    setMode({ tenantId: tenant.id, mode: 'enforce' })
    const permitted = await post(apiKey, '/evaluate', evalBody(agent))
    assert.equal(permitted.json.verdict, 'permit', JSON.stringify(permitted.json))
    assert.equal((permitted.json.violations ?? []).length, 0)
    assert.equal(spendUsed(tenant.id, agent), 5)
    assert.deepEqual(receipt(tenant.id, permitted.json.evaluation_id).verdict, 'permit')
  })
})

const malformedStored: Array<[string, string | null]> = [
  ['a JSON string', '"data"'],
  ['a JSON object', '{"data":true}'],
  ['an array of numbers', '[1]'],
  ['an empty array', '[]'],
  ['text that is not JSON', 'data'],
  ['NULL', null],
]

describe('/evaluate denies a restricted agent whose stored scope list cannot be read', () => {
  for (const mode of ENFORCEMENT_MODES) {
    for (const [label, stored] of malformedStored) {
      it(`mode ${mode}, stored ${label}: deny, no debit, deny receipt`, async () => {
        const { tenant, apiKey, agent } = setup(`stored-${mode}-${label.replace(/\W+/g, '-')}`)
        setMode({ tenantId: tenant.id, mode })
        getDB().prepare(`UPDATE agents SET status = 'restricted', restricted_scopes = ? WHERE tenant_id = ? AND agent_id = ?`)
          .run(stored, tenant.id, agent)
        const e = await post(apiKey, '/evaluate', evalBody(agent))
        assert.equal(e.status, 200, JSON.stringify(e.json))
        assert.equal(e.json.verdict, 'deny', JSON.stringify(e.json))
        assert.equal(e.json.effective_verdict, 'deny', JSON.stringify(e.json))
        assert.equal(e.json.enforced, true)
        assert.deepEqual(e.json.violations, ['posture_unreadable'])
        assert.equal(spendUsed(tenant.id, agent), 0)
        assert.deepEqual(receipt(tenant.id, e.json.evaluation_id), { verdict: 'deny', reason_code: 'posture_unreadable' })
      })
    }
  }

  it('an unreadable posture is refused on arrival, before the entity verification call', async () => {
    const { tenant, apiKey, agent } = setup('stored-before-entity', true)
    getDB().prepare(`UPDATE agents SET status = 'restricted', restricted_scopes = '"data"' WHERE tenant_id = ? AND agent_id = ?`)
      .run(tenant.id, agent)
    const before = entityCalls
    const e = await post(apiKey, '/evaluate', evalBody(agent))
    assert.equal(e.json.verdict, 'deny', JSON.stringify(e.json))
    assert.deepEqual(e.json.violations, ['posture_unreadable'])
    assert.equal(entityCalls, before, 'the entity endpoint was not called')
  })

  for (const mode of ENFORCEMENT_MODES) {
  it(`mode ${mode}: a malformed list written during the wait is denied by the decision transaction`, async () => {
    const { tenant, apiKey, agent } = setup(`stored-during-wait-${mode}`, true)
    setMode({ tenantId: tenant.id, mode })
    let open!: () => void
    release = new Promise<void>((r) => { open = r })
    const inFlight = new Promise<void>((r) => { entered = r })
    const pending = post(apiKey, '/evaluate', evalBody(agent))
    pending.catch(() => {})
    try {
      await within(inFlight, 'the request to reach the entity check')
      getDB().prepare(`UPDATE agents SET status = 'restricted', restricted_scopes = '"data"' WHERE tenant_id = ? AND agent_id = ?`)
        .run(tenant.id, agent)
    } finally {
      open()
      release = null; entered = null
    }
    const e = await within(pending, 'the evaluate response')
    assert.equal(e.json.verdict, 'deny', JSON.stringify(e.json))
    assert.equal(e.json.effective_verdict, 'deny', JSON.stringify(e.json))
    assert.equal(e.json.enforced, true)
    assert.deepEqual(e.json.violations, ['posture_unreadable'])
    assert.equal(spendUsed(tenant.id, agent), 0)
    assert.equal(receipt(tenant.id, e.json.evaluation_id).reason_code, 'posture_unreadable')
  })
  }
})

describe('the posture predicate', () => {
  it('parses only a non-empty array of non-empty strings', () => {
    assert.deepEqual(parseRestrictedScopes(['pay', 'data:write']), ['pay', 'data:write'])
    for (const v of ['pay', { pay: true }, [1], [], [''], ['  '], null, undefined, ['pay', 2]]) {
      assert.equal(parseRestrictedScopes(v), null, JSON.stringify(v))
    }
  })

  it('restricted with a readable list denies only its scopes, an unreadable list denies everything', () => {
    assert.equal(actingAgentPostureDenial({ status: 'restricted', restricted_scopes: '["pay"]' }, 'payroll'), null)
    assert.equal(actingAgentPostureDenial({ status: 'restricted', restricted_scopes: '["pay"]' }, 'pay:send')?.code, 'scope_restricted')
    for (const stored of ['"pay"', '{"pay":true}', '[1]', '[]', 'pay', null]) {
      assert.equal(actingAgentPostureDenial({ status: 'restricted', restricted_scopes: stored }, 'payroll')?.code, 'posture_unreadable', String(stored))
    }
    assert.equal(actingAgentPostureDenial({ status: 'active', restricted_scopes: '"pay"' }, 'pay:send'), null)
  })
})
