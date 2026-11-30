// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// An agent bound to an entity acts only while the entity's status is established as active and the
// scope is within its ceiling. Every way the status can fail to be established is a mandatory
// denial (entity_status_unknown): it debits nothing, is recorded as an admission decision, and holds
// in every enforcement mode. A failure recording the denial is a 500, never a permit.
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
const realFetch = globalThis.fetch

// Entity endpoints answered here, by path. Everything else goes to the real fetch.
const ENTITY = 'https://entity.example'
before(async () => {
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = String(input)
    if (!url.startsWith(ENTITY)) return realFetch(input, init)
    const path = url.slice(ENTITY.length)
    if (path === '/active') return { ok: true, status: 200, json: async () => ({ status: 'active' }) } as any
    if (path === '/active-ceiling') return { ok: true, status: 200, json: async () => ({ status: 'active', authority_ceiling: ['data'] }) } as any
    if (path === '/timeout') throw new DOMException('The operation was aborted due to timeout', 'TimeoutError')
    if (path === '/redirect') { assert.equal(init?.redirect, 'error'); throw new TypeError('fetch failed: redirect') }
    if (path === '/http-500') return { ok: false, status: 500, json: async () => ({}) } as any
    if (path === '/not-json') return { ok: true, status: 200, json: async () => { throw new SyntaxError('Unexpected token') } } as any
    if (path === '/no-status') return { ok: true, status: 200, json: async () => ({ name: 'x' }) } as any
    if (path === '/bad-ceiling') return { ok: true, status: 200, json: async () => ({ status: 'active', authority_ceiling: 'data' }) } as any
    throw new Error(`unexpected entity path ${path}`)
  }) as any
  dbPath = join(tmpdir(), `entity-binding-${randomUUID()}.db`)
  initDB(dbPath)
  initGatewayIdentity()
  const app = express()
  app.use(express.json())
  app.use('/api/v1', authMiddleware, gatewayRouter)
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => { baseUrl = `http://127.0.0.1:${(server.address() as any).port}`; resolve() })
  })
})
after(() => {
  globalThis.fetch = realFetch
  server?.close()
  try { getDB().close() } catch {}
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) { try { unlinkSync(f) } catch {} }
})

function setup(name: string, entityId: string | null, endpoint: string | null) {
  const { tenant, apiKey } = createTenant({ name, email: `${name}-${randomUUID()}@test.local` })
  const root = `root-${randomUUID()}`
  const agent = `agent-${randomUUID()}`
  const delegationId = `d-${randomUUID()}`
  const db = getDB()
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, is_root) VALUES (?, ?, ?, ?, 'active', 1)`).run(randomUUID(), tenant.id, root, `pk-${root}`)
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, entity_id, entity_verification_endpoint) VALUES (?, ?, ?, ?, 'active', ?, ?)`)
    .run(randomUUID(), tenant.id, agent, `pk-${agent}`, entityId, endpoint)
  db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status, spend_limit, spend_used) VALUES (?, ?, ?, ?, 'data:read', 'active', 100, 0)`)
    .run(delegationId, tenant.id, root, agent)
  return { tenant, apiKey, agent, delegationId }
}
async function evaluate(apiKey: string, agent: string) {
  const r = await fetch(`${baseUrl}/api/v1/evaluate`, { method: 'POST', headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
    body: JSON.stringify({ agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 5 }) })
  return { status: r.status, json: await r.json() as any }
}
const spent = (id: string) => (getDB().prepare(`SELECT spend_used FROM delegations WHERE id = ?`).get(id) as any).spend_used
const admission = (evaluationId: string) => getDB().prepare(`SELECT effect, mode_reason, debit_amount FROM admission_decisions WHERE evaluation_id = ?`).get(evaluationId) as any

describe('entity binding: an established active status passes', () => {
  it('active entity, no ceiling: permitted and debited', async () => {
    const s = setup('ent-active', 'ent-1', `${ENTITY}/active`)
    const r = await evaluate(s.apiKey, s.agent)
    assert.equal(r.json.verdict, 'permit', JSON.stringify(r.json))
    assert.equal(spent(s.delegationId), 5)
  })
  it('active entity, scope within the ceiling: permitted', async () => {
    const s = setup('ent-ceiling-ok', 'ent-1', `${ENTITY}/active-ceiling`)
    assert.equal((await evaluate(s.apiKey, s.agent)).json.verdict, 'permit')
  })
  it('no binding at all: the entity check does not apply', async () => {
    const s = setup('ent-none', null, null)
    assert.equal((await evaluate(s.apiKey, s.agent)).json.verdict, 'permit')
  })
})

describe('entity binding: a status that cannot be established denies', () => {
  const cases: Array<[string, string | null, string | null, string]> = [
    ['timeout', 'ent-1', `${ENTITY}/timeout`, 'unreachable_or_unreadable'],
    ['redirect', 'ent-1', `${ENTITY}/redirect`, 'unreachable_or_unreadable'],
    ['non-2xx', 'ent-1', `${ENTITY}/http-500`, 'http_500'],
    ['unreadable body', 'ent-1', `${ENTITY}/not-json`, 'unreachable_or_unreadable'],
    ['no status', 'ent-1', `${ENTITY}/no-status`, 'malformed_response'],
    ['malformed ceiling', 'ent-1', `${ENTITY}/bad-ceiling`, 'malformed_ceiling'],
    ['unsafe endpoint', 'ent-1', 'http://127.0.0.1:9/entity', 'endpoint_unsafe'],
    ['entity id without endpoint', 'ent-1', null, 'binding_incomplete'],
    ['endpoint without entity id', null, `${ENTITY}/active`, 'binding_incomplete'],
  ]
  for (const [label, entityId, endpoint, detail] of cases) {
    it(`${label}: entity_status_unknown, nothing debited, recorded`, async () => {
      const s = setup(`ent-${label.replace(/\W+/g, '-')}`, entityId, endpoint)
      const r = await evaluate(s.apiKey, s.agent)
      assert.equal(r.json.verdict, 'deny', JSON.stringify(r.json))
      assert.deepEqual(r.json.violations, ['entity_status_unknown'])
      assert.equal(r.json.entity_check, detail)
      assert.equal(r.json.effective_verdict, 'deny')
      assert.equal(r.json.enforced, true)
      assert.equal(spent(s.delegationId), 0)
      assert.deepEqual({ ...admission(r.json.evaluation_id) }, { effect: 'mandatory_deny', mode_reason: 'entity_status_unknown', debit_amount: 0 })
    })
  }

  for (const mode of ['observe', 'warn', 'approval', 'enforce', 'emergency'] as const) {
    it(`unreachable entity denies in ${mode} mode`, async () => {
      const s = setup(`ent-mode-${mode}`, 'ent-1', `${ENTITY}/timeout`)
      setMode({ tenantId: s.tenant.id, mode })
      const r = await evaluate(s.apiKey, s.agent)
      assert.equal(r.json.effective_verdict, 'deny')
      assert.equal(spent(s.delegationId), 0)
    })
  }
})

describe('a mandatory denial survives a failure to record it', () => {
  it('recording fails: 500, no permit, no debit', async () => {
    const s = setup('ent-record-fails', 'ent-1', `${ENTITY}/timeout`)
    // Only the mandatory denial's record fails. If the evaluation went on, its own record would succeed
    // and the request would come back as a permit, so this tells the two apart.
    getDB().exec(`CREATE TRIGGER fail_entity_record BEFORE INSERT ON admission_decisions WHEN NEW.effect = 'mandatory_deny' BEGIN SELECT RAISE(ABORT, 'injected'); END`)
    try {
      const r = await evaluate(s.apiKey, s.agent)
      assert.equal(r.status, 500)
      assert.notEqual(r.json.verdict, 'permit')
      assert.notEqual(r.json.effective_verdict, 'permit')
    } finally {
      getDB().exec(`DROP TRIGGER IF EXISTS fail_entity_record`)
    }
    assert.equal(spent(s.delegationId), 0)
  })
})
