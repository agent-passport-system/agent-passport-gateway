// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// 0.5.3: routes that start new work for an agent apply its current posture and authority, inside
// the transaction that records the work. Evidence and completion of existing work stay available.
// A registered playbook does not waive the high-risk guard. The posture route cannot change a
// revoked agent and cannot bypass the thaw procedure for a frozen one.
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { unlinkSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { spawn } from 'node:child_process'
import type { Server } from 'node:http'
import express from 'express'
import { initDB, getDB } from '../src/db/schema.js'
import { initGatewayIdentity } from '../src/gateway/identity.js'
import { initLineageTables } from '../src/gateway/lineage.js'
import { authMiddleware, createTenant } from '../src/auth/api-keys.js'
import { gatewayRouter } from '../src/gateway/enforce.js'
import { bmoRouter } from '../src/gateway/bmo.js'
import { coordinationRouter } from '../src/gateway/coordination.js'
import { playbooksRouter } from '../src/gateway/playbooks/router.js'
import { initPlaybookTables } from '../src/gateway/playbooks/index.js'
import { guardsRouter } from '../src/gateway/guards/router.js'
import { initModeConfigTable, setMode } from '../src/gateway/simulation/mode-config.js'
import { fireResponse } from '../src/gateway/playbooks/index.js'
import { getScopeAuthorizes } from '../src/gateway/enforce.js'
import { getCurrentEpoch } from '../src/gateway/revocation/epochs.js'
import { initRevocationTables } from '../src/gateway/revocation/index.js'
import { panicFreeze, proposeThaw, addThawApproval, finalizeThaw } from '../src/gateway/revocation/freeze.js'

let dbPath: string
let server: Server
let baseUrl: string
// The lock tests use a second app whose test middleware resolves the tenant with a read only.
// authMiddleware writes api_keys.last_used_at, and that write would wait for the held lock before
// the route ran, so the route's own reads would never happen while the lock is held.
let lockServer: Server
let lockBaseUrl: string
const lockHolders = new Set<ReturnType<typeof spawn>>()
const realFetch = globalThis.fetch

before(async () => {
  dbPath = join(tmpdir(), `posture-coverage-${randomUUID()}.db`)
  initDB(dbPath)
  initLineageTables()
  initGatewayIdentity()
  initModeConfigTable()
  initPlaybookTables()
  initRevocationTables()
  // Entity verification endpoints are answered here. Every other URL goes to the real fetch.
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = String(input)
    if (url === 'https://entity.example/suspended') return { ok: true, json: async () => ({ status: 'suspended' }) } as any
    if (url === 'https://entity.example/ceiling') return { ok: true, json: async () => ({ status: 'active', authority_ceiling: ['other'] }) } as any
    return realFetch(input, init)
  }) as any
  const app = express()
  app.use(express.json())
  app.use('/api/v1', authMiddleware, gatewayRouter, bmoRouter, coordinationRouter, playbooksRouter, guardsRouter)
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      baseUrl = `http://127.0.0.1:${(server.address() as any).port}`
      resolve()
    })
  })
  const lockApp = express()
  lockApp.use(express.json())
  lockApp.use('/api/v1', (req: any, _res: any, next: any) => {
    const row = getDB().prepare(`SELECT * FROM tenants WHERE id = ?`).get(String(req.headers['x-test-tenant'])) as any
    req.tenant = { ...row, role: 'user', key_class: 'runtime' }
    next()
  }, gatewayRouter, bmoRouter, coordinationRouter, playbooksRouter)
  await new Promise<void>((resolve) => {
    lockServer = lockApp.listen(0, '127.0.0.1', () => {
      lockBaseUrl = `http://127.0.0.1:${(lockServer.address() as any).port}`
      resolve()
    })
  })
})

after(() => {
  for (const child of lockHolders) { try { child.kill('SIGKILL') } catch {} }
  globalThis.fetch = realFetch
  server?.close()
  lockServer?.close()
  try { getDB().close() } catch {}
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) { try { unlinkSync(f) } catch {} }
})

async function call(method: string, apiKey: string, path: string, body?: Record<string, unknown>) {
  const r = await fetch(`${baseUrl}/api/v1${path}`, {
    method,
    headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  })
  return { status: r.status, json: await r.json() as any }
}
const post = (k: string, p: string, b: Record<string, unknown>) => call('POST', k, p, b)

function within<T>(p: Promise<T>, what: string, ms = 8000): Promise<T> {
  let timer: NodeJS.Timeout
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timed out after ${ms} ms waiting for ${what}`)), ms)
  })
  return Promise.race([p, timeout]).finally(() => clearTimeout(timer)) as Promise<T>
}

// A second process takes the database write lock, holds it for holdMs, applies the statements and
// commits. The request under test is sent while the lock is held, so the route's own transaction
// has to wait for the lock and then sees the committed change. A route that decided on a read made
// before its transaction would act on the stale state instead.
const LOCK_SCRIPT = `
const Database = require('better-sqlite3')
const [dbFile, stmtsJson, holdMs] = process.argv.slice(1)
const db = new Database(dbFile)
db.pragma('busy_timeout = 5000')
db.exec('BEGIN IMMEDIATE')
process.stdout.write('locked\\n')
setTimeout(() => {
  for (const [sql, params] of JSON.parse(stmtsJson)) db.prepare(sql).run(...params)
  db.exec('COMMIT')
  db.close()
}, Number(holdMs))
`
async function underLock(statements: Array<[string, unknown[]]>, holdMs: number, request: () => Promise<any>) {
  const child = spawn(process.execPath, ['-e', LOCK_SCRIPT, dbPath, JSON.stringify(statements), String(holdMs)],
    { cwd: process.cwd(), stdio: ['ignore', 'pipe', 'inherit'] })
  lockHolders.add(child)
  let out = ''
  const locked = new Promise<void>((resolve, reject) => {
    child.stdout!.on('data', (d) => { out += String(d); if (out.includes('locked')) resolve() })
    child.on('exit', (code) => { if (!out.includes('locked')) reject(new Error(`lock holder exited ${code}`)) })
  })
  const exited = new Promise<number | null>((resolve) => child.on('exit', resolve))
  try {
    await within(locked, 'the lock holder')
    const result = await within(request(), 'the request under the lock')
    assert.equal(await within(exited, 'the lock holder to exit'), 0)
    return result
  } finally {
    // An assertion or timeout above must not leave the lock holder running.
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    lockHolders.delete(child)
  }
}

// Deterministic transaction entry. `change` runs at the moment the code under test enters its first
// IMMEDIATE transaction, before BEGIN, on the same connection, and commits at once. A check made
// before that point acted on the state before the change. A check made inside the transaction sees
// it. Nothing depends on timing. `entered` counts IMMEDIATE transactions, so a test can show one ran.
async function atTransactionEntry<T>(where: string, change: () => void, action: () => Promise<T> | T): Promise<{ result: T; entered: number }> {
  // Commits `change` at the moment the first IMMEDIATE transaction opens, and then checks that this
  // transaction was the intended one: its call stack must pass through `where`. A refusal that came
  // from somewhere else, or no transaction at all, fails the test instead of passing it.
  const db = getDB() as any
  const original = db.transaction
  let entered = 0
  let site = ''
  db.transaction = function (fn: any) {
    const tx = original.call(db, fn)
    const wrapped: any = (...args: any[]) => tx(...args)
    wrapped.deferred = (...args: any[]) => tx.deferred(...args)
    wrapped.exclusive = (...args: any[]) => tx.exclusive(...args)
    wrapped.immediate = (...args: any[]) => {
      entered++
      if (entered === 1) {
        site = new Error().stack ?? ''
        change()
      }
      return tx.immediate(...args)
    }
    return wrapped
  }
  let result: T
  try {
    result = await action()
  } finally {
    db.transaction = original
  }
  assert.ok(entered >= 1, `no IMMEDIATE transaction was entered, expected one in ${where}`)
  assert.ok(site.includes(where), `the first IMMEDIATE transaction was not in ${where}:\n${site.split('\n').slice(1, 6).join('\n')}`)
  return { result, entered }
}

function seedWallet(tenantId: string, agent: string) {
  getDB().prepare(`INSERT INTO agent_wallets (id, tenant_id, agent_id, nano_address, wallet_index, status) VALUES (?, ?, ?, ?, 0, 'active')`)
    .run(`w-${agent}`, tenantId, agent, `nano_${agent}`)
}
const walletStatus = (tenantId: string, agent: string) =>
  (getDB().prepare(`SELECT status FROM agent_wallets WHERE tenant_id = ? AND agent_id = ?`).get(tenantId, agent) as any).status
const freezeRows = (tenantId: string, agent: string) =>
  getDB().prepare(`SELECT freeze_id, active, thawed_at FROM agent_freezes WHERE tenant_id = ? AND agent_id = ? ORDER BY rowid`).all(tenantId, agent)
const thawRow = (thawId: string) =>
  getDB().prepare(`SELECT state, completed_at FROM agent_thaws WHERE thaw_id = ?`).get(thawId)
const put = (k: string, p: string, b: Record<string, unknown>) => call('PUT', k, p, b)

// A request to the lock-test app, which reads the tenant without writing anything.
async function lockCall(method: string, tenantId: string, path: string, body: Record<string, unknown>) {
  const r = await fetch(`${lockBaseUrl}/api/v1${path}`, {
    method,
    headers: { 'x-test-tenant': tenantId, 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  return { status: r.status, json: await r.json() as any }
}

// root --d1--> agent, with the given scope. root is a designated root grantor.
function setup(name: string, scope: string) {
  const { tenant, apiKey } = createTenant({ name, email: `${name}-${randomUUID()}@test.local` })
  const root = `root-${randomUUID()}`
  const agent = `agent-${randomUUID()}`
  const delegationId = `d-${randomUUID()}`
  const db = getDB()
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, is_root) VALUES (?, ?, ?, ?, 'active', 1)`)
    .run(randomUUID(), tenant.id, root, `pk-${root}`)
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, 'active')`)
    .run(randomUUID(), tenant.id, agent, `pk-${agent}`)
  db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status, spend_limit, spend_used) VALUES (?, ?, ?, ?, ?, 'active', 100, 0)`)
    .run(delegationId, tenant.id, root, agent, scope)
  return { tenant, apiKey, root, agent, delegationId }
}

function setPosture(tenantId: string, agent: string, status: string, restricted: string | null = null) {
  getDB().prepare(`UPDATE agents SET status = ?, restricted_scopes = ? WHERE tenant_id = ? AND agent_id = ?`)
    .run(status, restricted, tenantId, agent)
}

const statusOf = (tenantId: string, agent: string) =>
  (getDB().prepare(`SELECT status FROM agents WHERE tenant_id = ? AND agent_id = ?`).get(tenantId, agent) as any).status
const bmoCount = (tenantId: string) =>
  (getDB().prepare(`SELECT COUNT(*) AS n FROM behavioral_memory_objects WHERE tenant_id = ?`).get(tenantId) as any).n

const bmoBody = (issuer: string) => ({
  principal_id: 'owner', issuer_id: issuer, pattern_category: 'audit', pattern_description: 'audit',
  observation_window_start: '2026-01-01', observation_window_end: '2026-01-02',
  derivation_source: 'test', issuer_signature: 'present',
})

describe('0.5.3 BMO creation applies the issuer\'s current posture and authority', () => {
  it('active issuer with retention authority stores the BMO', async () => {
    const { tenant, apiKey, agent } = setup('bmo-active', 'bmo:write')
    const r = await post(apiKey, '/bmo', bmoBody(agent))
    assert.equal(r.status, 201, JSON.stringify(r.json))
    assert.equal(r.json.stored, true)
    assert.equal(bmoCount(tenant.id), 1)
  })

  const refusals: Array<[string, string, string | null, string, string]> = [
    // label, posture, restricted list, delegation scope, expected code
    ['suspended', 'suspended', null, 'bmo:write', 'agent_suspended'],
    ['frozen', 'frozen', null, 'bmo:write', 'agent_not_active'],
    ['revoked with an active delegation', 'revoked', null, 'bmo:write', 'agent_not_active'],
    ['restricted on bmo', 'restricted', '["bmo"]', 'bmo:write', 'scope_restricted'],
    ['restricted on data:retention, authorized through *', 'restricted', '["data:retention"]', '*', 'scope_restricted'],
    ['restricted on bmo:write, authorized through data:retention', 'restricted', '["bmo:write"]', 'data:retention', 'scope_restricted'],
    ['restricted with an unreadable list', 'restricted', '{not json', 'bmo:write', 'posture_unreadable'],
  ]
  for (const [label, posture, restricted, scope, code] of refusals) {
    it(`${label}: 403 ${code}, nothing stored`, async () => {
      const { tenant, apiKey, agent } = setup(`bmo-${label.replace(/\W+/g, '-')}`, scope)
      setPosture(tenant.id, agent, posture, restricted)
      const r = await post(apiKey, '/bmo', bmoBody(agent))
      assert.equal(r.status, 403, JSON.stringify(r.json))
      assert.equal(r.json.code, code)
      assert.equal(bmoCount(tenant.id), 0)
    })
  }

  it('restricted on an unrelated scope still stores', async () => {
    const { tenant, apiKey, agent } = setup('bmo-restricted-other', 'bmo:write')
    setPosture(tenant.id, agent, 'restricted', '["commerce:send"]')
    const r = await post(apiKey, '/bmo', bmoBody(agent))
    assert.equal(r.status, 201, JSON.stringify(r.json))
    assert.equal(bmoCount(tenant.id), 1)
  })

  it('an issuer that is not a registered agent is refused', async () => {
    const { tenant, apiKey } = setup('bmo-unknown', 'bmo:write')
    const r = await post(apiKey, '/bmo', bmoBody('nobody'))
    assert.equal(r.status, 403)
    assert.equal(r.json.code, 'issuer_not_found')
    assert.equal(bmoCount(tenant.id), 0)
  })

  it('a suspended grantor on the bound chain stops the store', async () => {
    const { tenant, apiKey, root, agent } = setup('bmo-chain', 'bmo:write')
    setPosture(tenant.id, root, 'suspended')
    const r = await post(apiKey, '/bmo', bmoBody(agent))
    assert.equal(r.status, 403)
    assert.equal(r.json.code, 'authority_chain_invalid')
    assert.equal(bmoCount(tenant.id), 0)
  })
})

async function taskTo(apiKey: string, agent: string, stage: 'assigned' | 'approved') {
  const created = await post(apiKey, '/tasks', { title: 't', created_by: 'creator' })
  const id = created.json.id
  assert.equal((await put(apiKey, `/tasks/${id}/assign`, { agent_id: agent })).status, 200)
  if (stage === 'approved') {
    assert.equal((await put(apiKey, `/tasks/${id}/accept`, { agent_id: agent })).status, 200)
    assert.equal((await put(apiKey, `/tasks/${id}/evidence`, { agent_id: agent, evidence: 'done' })).status, 200)
    assert.equal((await put(apiKey, `/tasks/${id}/review`, { reviewer_id: 'reviewer', verdict: 'approved' })).status, 200)
  }
  return id
}
const taskStatus = (tenantId: string, id: string) =>
  (getDB().prepare(`SELECT status FROM tasks WHERE tenant_id = ? AND id = ?`).get(tenantId, id) as any).status

describe('0.5.3 tasks: assignment and acceptance require an active agent, delivery is bound to the assignee', () => {
  for (const [posture, restricted] of [['suspended', null], ['frozen', null], ['revoked', null], ['restricted', '["task"]']] as const) {
    it(`accept by a ${posture} assignee: 409, task stays assigned`, async () => {
      const { tenant, apiKey, agent } = setup(`task-accept-${posture}`, 'task:run')
      const id = await taskTo(apiKey, agent, 'assigned')
      setPosture(tenant.id, agent, posture, restricted)
      const r = await put(apiKey, `/tasks/${id}/accept`, { agent_id: agent })
      assert.equal(r.status, 409, JSON.stringify(r.json))
      assert.match(r.json.error, new RegExp(`is ${posture}`))
      assert.equal(taskStatus(tenant.id, id), 'assigned')
    })
  }

  it('accept by an active assignee starts the work', async () => {
    const { tenant, apiKey, agent } = setup('task-accept-active', 'task:run')
    const id = await taskTo(apiKey, agent, 'assigned')
    const r = await put(apiKey, `/tasks/${id}/accept`, { agent_id: agent })
    assert.equal(r.status, 200)
    assert.equal(taskStatus(tenant.id, id), 'in_progress')
  })

  it('assign to a suspended agent: 409, task stays draft', async () => {
    const { tenant, apiKey, agent } = setup('task-assign-suspended', 'task:run')
    const created = await post(apiKey, '/tasks', { title: 't', created_by: 'creator' })
    setPosture(tenant.id, agent, 'suspended')
    const r = await put(apiKey, `/tasks/${created.json.id}/assign`, { agent_id: agent })
    assert.equal(r.status, 409)
    assert.equal(taskStatus(tenant.id, created.json.id), 'draft')
  })

  it('evidence from an assignee suspended after accepting is still recorded', async () => {
    const { tenant, apiKey, agent } = setup('task-evidence-suspended', 'task:run')
    const created = await post(apiKey, '/tasks', { title: 't', created_by: 'creator' })
    const id = created.json.id
    await put(apiKey, `/tasks/${id}/assign`, { agent_id: agent })
    await put(apiKey, `/tasks/${id}/accept`, { agent_id: agent })
    setPosture(tenant.id, agent, 'suspended')
    const r = await put(apiKey, `/tasks/${id}/evidence`, { agent_id: agent, evidence: 'what happened' })
    assert.equal(r.status, 200)
    assert.equal(taskStatus(tenant.id, id), 'evidence_submitted')
  })

  it('delivery by an agent other than the assignee: 409, task stays approved', async () => {
    const { tenant, apiKey, agent } = setup('task-deliver-other', 'task:run')
    const id = await taskTo(apiKey, agent, 'approved')
    const r = await put(apiKey, `/tasks/${id}/deliver`, { agent_id: 'someone-else', deliverable: 'x' })
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.match(r.json.error, /Only the assigned agent can deliver/)
    assert.equal(taskStatus(tenant.id, id), 'approved')
  })

  it('delivery by the assignee completes approved work, even after a later suspension', async () => {
    const { tenant, apiKey, agent } = setup('task-deliver-assignee', 'task:run')
    const id = await taskTo(apiKey, agent, 'approved')
    setPosture(tenant.id, agent, 'suspended')
    const r = await put(apiKey, `/tasks/${id}/deliver`, { agent_id: agent, deliverable: 'x' })
    assert.equal(r.status, 200, JSON.stringify(r.json))
    assert.equal(taskStatus(tenant.id, id), 'completed')
  })
})

describe('0.5.3 playbooks over HTTP', () => {
  const responses = [{ responseId: 'r1', action: 'route_alert', scope: 'governance:route_alert' }]

  it('registration naming a delegation that does not exist: 403, nothing stored', async () => {
    const { tenant, apiKey, agent } = setup('pb-missing', 'governance:route_alert')
    const r = await post(apiKey, '/playbooks', { name: 'pb', trigger: 't', authorized_responses: responses, delegation_id: 'no-such', subject_kind: 'agent', subject_id: agent })
    assert.equal(r.status, 403, JSON.stringify(r.json))
    assert.equal(r.json.code, 'playbook_delegation_not_found')
    assert.equal((getDB().prepare(`SELECT COUNT(*) AS n FROM gc2_playbooks WHERE tenant_id = ?`).get(tenant.id) as any).n, 0)
  })

  it('malformed responses: 400', async () => {
    const { apiKey, agent, delegationId } = setup('pb-malformed', 'governance:route_alert')
    const r = await post(apiKey, '/playbooks', { name: 'pb', trigger: 't', authorized_responses: [{ responseId: 'r1' }], delegation_id: delegationId, subject_kind: 'agent', subject_id: agent })
    assert.equal(r.status, 400)
    assert.equal(r.json.code, 'playbook_responses_invalid')
  })

  it('a valid playbook fires, and stops firing once its acting agent is suspended', async () => {
    const { apiKey, agent, delegationId } = setup('pb-fire', 'governance:route_alert')
    const reg = await post(apiKey, '/playbooks', { name: 'pb', trigger: 't', authorized_responses: responses, delegation_id: delegationId, subject_kind: 'agent', subject_id: agent })
    assert.equal(reg.status, 201, JSON.stringify(reg.json))
    const ok = await post(apiKey, '/playbooks/fire', { trigger: 't', response_scope: 'governance:route_alert' })
    assert.equal(ok.status, 201, JSON.stringify(ok.json))
    assert.equal((await post(apiKey, `/agents/${agent}/posture`, { status: 'suspended', reason: 'incident' })).status, 200)
    const refused = await post(apiKey, '/playbooks/fire', { trigger: 't', response_scope: 'governance:route_alert' })
    assert.equal(refused.status, 409)
    assert.equal(refused.json.code, 'playbook_agent_posture')
  })
})

describe('0.5.3 the high-risk guard is not waived by a registered playbook', () => {
  it('/evaluate refuses commerce:send pre-flight even with a live, valid playbook covering it', async () => {
    const { apiKey, agent, delegationId } = setup('guard-evaluate', 'commerce:send')
    const reg = await post(apiKey, '/playbooks', {
      name: 'pb', trigger: 'pay', delegation_id: delegationId, subject_kind: 'agent', subject_id: agent,
      authorized_responses: [{ responseId: 'r', action: 'pay', scope: 'commerce:send' }],
    })
    assert.equal(reg.status, 201, JSON.stringify(reg.json))
    const r = await post(apiKey, '/evaluate', { agent_id: agent, action_type: 'commerce:send', scope_required: 'commerce:send' })
    assert.equal(r.status, 200)
    assert.equal(r.json.verdict, 'deny')
    assert.deepEqual(r.json.violations, ['guard_high_risk_unsigned'])
  })

  it('/guards/dry-run reports the same block', async () => {
    const { apiKey, agent, delegationId } = setup('guard-dry-run', 'commerce:send')
    const reg = await post(apiKey, '/playbooks', {
      name: 'pb', trigger: 'pay', delegation_id: delegationId, subject_kind: 'agent', subject_id: agent,
      authorized_responses: [{ responseId: 'r', action: 'pay', scope: 'commerce:send' }],
    })
    assert.equal(reg.status, 201, JSON.stringify(reg.json))
    const r = await post(apiKey, '/guards/dry-run', { scope_required: 'commerce:send' })
    assert.equal(r.status, 200)
    assert.equal(r.json.decision, 'block')
    assert.equal(r.json.code, 'guard_high_risk_unsigned')
  })
})

describe('0.5.3 checks run on the row as it stands when the route\'s transaction commits', () => {
  it('assign: an agent suspended while the assignment waits for the lock is refused', async () => {
    const { tenant, apiKey, agent } = setup('lock-assign', 'task:run')
    const created = await post(apiKey, '/tasks', { title: 't', created_by: 'creator' })
    const r = await underLock([[`UPDATE agents SET status = 'suspended' WHERE tenant_id = ? AND agent_id = ?`, [tenant.id, agent]]], 300,
      () => lockCall('PUT', tenant.id, `/tasks/${created.json.id}/assign`, { agent_id: agent }))
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.equal(taskStatus(tenant.id, created.json.id), 'draft')
  })

  it('accept: an assignee suspended while the acceptance waits for the lock is refused', async () => {
    const { tenant, apiKey, agent } = setup('lock-accept', 'task:run')
    const id = await taskTo(apiKey, agent, 'assigned')
    const r = await underLock([[`UPDATE agents SET status = 'suspended' WHERE tenant_id = ? AND agent_id = ?`, [tenant.id, agent]]], 300,
      () => lockCall('PUT', tenant.id, `/tasks/${id}/accept`, { agent_id: agent }))
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.equal(taskStatus(tenant.id, id), 'assigned')
  })

  it('BMO: an issuer suspended while the store waits for the lock is refused', async () => {
    const { tenant, apiKey, agent } = setup('lock-bmo', 'bmo:write')
    const r = await underLock([[`UPDATE agents SET status = 'suspended' WHERE tenant_id = ? AND agent_id = ?`, [tenant.id, agent]]], 300,
      () => lockCall('POST', tenant.id, '/bmo', bmoBody(agent)))
    assert.equal(r.status, 403, JSON.stringify(r.json))
    assert.equal(r.json.code, 'agent_suspended')
    assert.equal(bmoCount(tenant.id), 0)
  })

  it('posture route: an agent revoked while the posture change waits for the lock stays revoked', async () => {
    const { tenant, apiKey, agent } = setup('lock-posture', 'data:read')
    assert.equal((await post(apiKey, `/agents/${agent}/posture`, { status: 'suspended', reason: 'x' })).status, 200)
    const r = await underLock([[`UPDATE agents SET status = 'revoked' WHERE tenant_id = ? AND agent_id = ?`, [tenant.id, agent]]], 300,
      () => lockCall('POST', tenant.id, `/agents/${agent}/posture`, { status: 'active', reason: 'undo' }))
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.equal(r.json.code, 'agent_revoked_terminal')
    assert.equal(statusOf(tenant.id, agent), 'revoked')
  })

  it('fire: a delegation revoked while the fire waits for the lock stops the fire', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('lock-fire', 'governance:route_alert')
    const reg = await post(apiKey, '/playbooks', { name: 'pb', trigger: 't', delegation_id: delegationId, subject_kind: 'agent', subject_id: agent,
      authorized_responses: [{ responseId: 'r1', action: 'route_alert', scope: 'governance:route_alert' }] })
    assert.equal(reg.status, 201, JSON.stringify(reg.json))
    const r = await underLock([[`UPDATE delegations SET status = 'revoked' WHERE tenant_id = ? AND id = ?`, [tenant.id, delegationId]]], 300,
      () => lockCall('POST', tenant.id, '/playbooks/fire', { trigger: 't', response_scope: 'governance:route_alert' }))
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.equal(r.json.code, 'playbook_delegation_inactive')
  })

  it('fire: a playbook whose TTL passes while the fire waits for the lock does not fire', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('lock-ttl', 'governance:route_alert')
    // 0.0002 hours is 720 ms. The lock is held for 1500 ms after the request is sent.
    const reg = await post(apiKey, '/playbooks', { name: 'pb', trigger: 't', delegation_id: delegationId, subject_kind: 'agent', subject_id: agent, ttl_hours: 0.0002,
      authorized_responses: [{ responseId: 'r1', action: 'route_alert', scope: 'governance:route_alert' }] })
    assert.equal(reg.status, 201, JSON.stringify(reg.json))
    const r = await underLock([], 1500,
      () => lockCall('POST', tenant.id, '/playbooks/fire', { trigger: 't', response_scope: 'governance:route_alert' }))
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.match(r.json.reason, /no live signed playbook/)
  })
})

describe('0.5.3 transaction entry (deterministic): authority is read inside the transaction that acts', () => {
  const suspend = (tenantId: string, agent: string) => () =>
    getDB().prepare(`UPDATE agents SET status = 'suspended' WHERE tenant_id = ? AND agent_id = ?`).run(tenantId, agent)

  it('BMO store', async () => {
    const { tenant, apiKey, agent } = setup('entry-bmo', 'bmo:write')
    const { result, entered } = await atTransactionEntry('/gateway/bmo.ts', suspend(tenant.id, agent), () => post(apiKey, '/bmo', bmoBody(agent)))
    assert.ok(entered >= 1)
    assert.equal(result.status, 403, JSON.stringify(result.json))
    assert.equal(result.json.code, 'agent_suspended')
    assert.equal(bmoCount(tenant.id), 0)
  })

  it('task assignment', async () => {
    const { tenant, apiKey, agent } = setup('entry-assign', 'task:run')
    const created = await post(apiKey, '/tasks', { title: 't', created_by: 'creator' })
    const { result } = await atTransactionEntry('/gateway/coordination.ts', suspend(tenant.id, agent), () => put(apiKey, `/tasks/${created.json.id}/assign`, { agent_id: agent }))
    assert.equal(result.status, 409, JSON.stringify(result.json))
    assert.equal(taskStatus(tenant.id, created.json.id), 'draft')
  })

  it('task acceptance', async () => {
    const { tenant, apiKey, agent } = setup('entry-accept', 'task:run')
    const id = await taskTo(apiKey, agent, 'assigned')
    const { result } = await atTransactionEntry('/gateway/coordination.ts', suspend(tenant.id, agent), () => put(apiKey, `/tasks/${id}/accept`, { agent_id: agent }))
    assert.equal(result.status, 409, JSON.stringify(result.json))
    assert.equal(taskStatus(tenant.id, id), 'assigned')
  })

  it('posture route against a revocation committed at entry', async () => {
    const { tenant, apiKey, agent } = setup('entry-posture', 'data:read')
    assert.equal((await post(apiKey, `/agents/${agent}/posture`, { status: 'suspended', reason: 'x' })).status, 200)
    const { result } = await atTransactionEntry('/gateway/enforce.ts', 
      () => getDB().prepare(`UPDATE agents SET status = 'revoked' WHERE tenant_id = ? AND agent_id = ?`).run(tenant.id, agent),
      () => post(apiKey, `/agents/${agent}/posture`, { status: 'active', reason: 'undo' }))
    assert.equal(result.status, 409, JSON.stringify(result.json))
    assert.equal(statusOf(tenant.id, agent), 'revoked')
  })

  it('playbook registration against a revocation committed at entry', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('entry-register', 'governance:route_alert')
    const { result } = await atTransactionEntry('/gateway/playbooks/index.ts', 
      () => getDB().prepare(`UPDATE delegations SET status = 'revoked' WHERE tenant_id = ? AND id = ?`).run(tenant.id, delegationId),
      () => post(apiKey, '/playbooks', { name: 'pb', trigger: 't', delegation_id: delegationId, subject_kind: 'agent', subject_id: agent,
        authorized_responses: [{ responseId: 'r1', action: 'route_alert', scope: 'governance:route_alert' }] }))
    assert.equal(result.status, 403, JSON.stringify(result.json))
    assert.equal(result.json.code, 'playbook_delegation_inactive')
  })

  it('playbook fire against a revocation committed at entry', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('entry-fire', 'governance:route_alert')
    assert.equal((await post(apiKey, '/playbooks', { name: 'pb', trigger: 't', delegation_id: delegationId, subject_kind: 'agent', subject_id: agent,
      authorized_responses: [{ responseId: 'r1', action: 'route_alert', scope: 'governance:route_alert' }] })).status, 201)
    const { result } = await atTransactionEntry('/gateway/playbooks/index.ts', 
      () => getDB().prepare(`UPDATE delegations SET status = 'revoked' WHERE tenant_id = ? AND id = ?`).run(tenant.id, delegationId),
      () => post(apiKey, '/playbooks/fire', { trigger: 't', response_scope: 'governance:route_alert' }))
    assert.equal(result.status, 409, JSON.stringify(result.json))
    assert.equal(result.json.code, 'playbook_delegation_inactive')
  })

  it('playbook fire reads the clock inside the transaction', async () => {
    const { tenant, apiKey, agent, delegationId } = setup('entry-clock', 'governance:route_alert')
    assert.equal((await post(apiKey, '/playbooks', { name: 'pb', trigger: 't', delegation_id: delegationId, subject_kind: 'agent', subject_id: agent, ttl_hours: 1,
      authorized_responses: [{ responseId: 'r1', action: 'route_alert', scope: 'governance:route_alert' }] })).status, 201)
    const scopeAuthorizes = await getScopeAuthorizes()
    const realNow = Date.now
    try {
      // At transaction entry the clock jumps two hours, past the one hour TTL.
      const { result } = await atTransactionEntry('/gateway/playbooks/index.ts', () => { const at = realNow() + 2 * 3600_000; Date.now = () => at },
        () => fireResponse({ tenantId: tenant.id, trigger: 't', responseScope: 'governance:route_alert', triggerPayload: null, scopeAuthorizes }))
      assert.equal(result.fired, false)
      assert.match(result.reason, /no live signed playbook/)
    } finally {
      Date.now = realNow
    }
  })
})

describe('0.5.3 thaw lifecycle: a restore lifts only the freeze it was proposed for, decided under the lock', () => {
  function frozenAgent(name: string) {
    const ctx = setup(name, 'data:read')
    seedWallet(ctx.tenant.id, ctx.agent)
    panicFreeze({ tenantId: ctx.tenant.id, agentId: ctx.agent, mode: 'read_only', frozenBy: 'operator' })
    return ctx
  }
  function approved(tenantId: string, agent: string) {
    const thaw = proposeThaw({ tenantId, agentId: agent, kind: 'restore', requiredQuorum: 2, proposedBy: 'admin-a' })
    addThawApproval({ thawId: thaw.thawId, signer: 'admin-a' })
    addThawApproval({ thawId: thaw.thawId, signer: 'admin-b' })
    return thaw
  }
  function snapshot(tenantId: string, agent: string, thawId: string) {
    return {
      epoch: getCurrentEpoch(tenantId, 'agent', agent),
      status: statusOf(tenantId, agent),
      wallet: walletStatus(tenantId, agent),
      freezes: JSON.stringify(freezeRows(tenantId, agent)),
      thaw: JSON.stringify(thawRow(thawId)),
    }
  }

  it('approvals collected for an earlier freeze do not lift a later freeze, and the refusal changes nothing', () => {
    const { tenant, agent } = frozenAgent('thaw-stale')
    const stale = approved(tenant.id, agent)
    const used = approved(tenant.id, agent)
    finalizeThaw({ thawId: used.thawId, finalizedBy: 'admin-a' })
    assert.equal(statusOf(tenant.id, agent), 'active')
    panicFreeze({ tenantId: tenant.id, agentId: agent, mode: 'read_only', frozenBy: 'operator' })
    const before = snapshot(tenant.id, agent, stale.thawId)
    assert.throws(() => finalizeThaw({ thawId: stale.thawId, finalizedBy: 'admin-a' }), /no longer active/)
    assert.deepEqual(snapshot(tenant.id, agent, stale.thawId), before)
    assert.equal(before.status, 'frozen')
    assert.equal(before.wallet, 'frozen')
  })

  it('a restore for an older freeze is refused while a newer one is active, and one for the newest lifts both', () => {
    const { tenant, agent } = frozenAgent('thaw-newer')
    const older = approved(tenant.id, agent)
    panicFreeze({ tenantId: tenant.id, agentId: agent, mode: 'read_only', frozenBy: 'operator' })
    const before = snapshot(tenant.id, agent, older.thawId)
    assert.throws(() => finalizeThaw({ thawId: older.thawId, finalizedBy: 'admin-a' }), /newer freeze is active/)
    assert.deepEqual(snapshot(tenant.id, agent, older.thawId), before)
    const newest = approved(tenant.id, agent)
    finalizeThaw({ thawId: newest.thawId, finalizedBy: 'admin-a' })
    assert.equal(statusOf(tenant.id, agent), 'active')
    assert.equal(walletStatus(tenant.id, agent), 'active')
    assert.ok((freezeRows(tenant.id, agent) as any[]).every(f => f.active === 0))
  })

  it('finalizing twice bumps the epoch once and completes once', () => {
    const { tenant, agent } = frozenAgent('thaw-twice')
    const thaw = approved(tenant.id, agent)
    const epochBefore = getCurrentEpoch(tenant.id, 'agent', agent)
    const first = finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' })
    const second = finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-b' })
    assert.equal(getCurrentEpoch(tenant.id, 'agent', agent), epochBefore + 1)
    assert.equal(first.state, 'complete')
    assert.equal(second.completedAt, first.completedAt)
  })

  it('a restore refused because the agent is revoked changes nothing', async () => {
    const { tenant, apiKey, agent } = frozenAgent('thaw-revoked')
    const thaw = approved(tenant.id, agent)
    assert.equal((await post(apiKey, '/revoke', { target_type: 'agent', target_id: agent })).status, 200)
    const before = snapshot(tenant.id, agent, thaw.thawId)
    assert.throws(() => finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' }), /only a frozen agent can be restored/)
    assert.deepEqual(snapshot(tenant.id, agent, thaw.thawId), before)
  })

  it('a restore proposal stored without a freeze binding never finalizes', () => {
    const { tenant, agent } = frozenAgent('thaw-unbound')
    const thaw = approved(tenant.id, agent)
    getDB().prepare(`UPDATE agent_thaws SET freeze_id = NULL WHERE thaw_id = ?`).run(thaw.thawId)
    assert.throws(() => finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' }), /not bound to a freeze/)
    assert.equal(statusOf(tenant.id, agent), 'frozen')
  })

  it('quorum is counted inside the transaction (deterministic)', async () => {
    const { tenant, agent } = frozenAgent('thaw-quorum')
    const thaw = approved(tenant.id, agent)
    const before = snapshot(tenant.id, agent, thaw.thawId)
    const outcome = await atTransactionEntry('/gateway/revocation/freeze.ts', 
      () => getDB().prepare(`DELETE FROM agent_thaw_approvals WHERE thaw_id = ? AND signer = 'admin-b'`).run(thaw.thawId),
      () => { try { finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' }); return 'finalized' } catch (e) { return String(e) } })
    assert.match(outcome.result, /quorum not reached/)
    assert.equal(statusOf(tenant.id, agent), 'frozen')
    assert.equal(getCurrentEpoch(tenant.id, 'agent', agent), before.epoch)
  })

  it('a thaw completed by someone else at entry is not completed again (deterministic)', async () => {
    const { tenant, agent } = frozenAgent('thaw-race')
    const thaw = approved(tenant.id, agent)
    const epochBefore = getCurrentEpoch(tenant.id, 'agent', agent)
    const outcome = await atTransactionEntry('/gateway/revocation/freeze.ts', 
      () => getDB().prepare(`UPDATE agent_thaws SET state = 'complete', completed_at = 'elsewhere' WHERE thaw_id = ?`).run(thaw.thawId),
      () => finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' }))
    assert.equal(outcome.result.completedAt, 'elsewhere')
    assert.equal(getCurrentEpoch(tenant.id, 'agent', agent), epochBefore)
    assert.equal(statusOf(tenant.id, agent), 'frozen')
  })
})

describe('0.5.3 mandatory denials returned before mode handling say deny in both fields, in every mode', () => {
  const spendUsed = (tenantId: string, delegationId: string) =>
    (getDB().prepare(`SELECT spend_used FROM delegations WHERE tenant_id = ? AND id = ?`).get(tenantId, delegationId) as any).spend_used

  for (const mode of ['observe', 'warn', 'approval', 'enforce', 'emergency'] as const) {
    it(`high-risk guard in ${mode} mode: deny, enforced, nothing debited`, async () => {
      const { tenant, apiKey, agent, delegationId } = setup(`guard-mode-${mode}`, 'commerce:send')
      setMode({ tenantId: tenant.id, mode })
      const r = await post(apiKey, '/evaluate', { agent_id: agent, action_type: 'commerce:send', scope_required: 'commerce:send', estimated_cost: 5 })
      assert.equal(r.status, 200)
      assert.equal(r.json.verdict, 'deny')
      assert.equal(r.json.effective_verdict, 'deny')
      assert.equal(r.json.enforced, true)
      assert.deepEqual(r.json.violations, ['guard_high_risk_unsigned'])
      assert.equal(spendUsed(tenant.id, delegationId), 0)
    })
  }

  it('retired signing key: deny, enforced', async () => {
    const { tenant, apiKey, agent } = setup('retired-key', 'data:read')
    getDB().prepare(`INSERT INTO key_rotations (tenant_id, agent_id, old_key, new_key, mode, announced_at, activation_time, state, completed_at, rotation_signature) VALUES (?, ?, 'old-key', 'new-key', 'emergency', datetime('now'), datetime('now'), 'activated', datetime('now'), 'sig')`)
      .run(tenant.id, agent)
    const r = await post(apiKey, '/evaluate', { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', signing_key: 'old-key' })
    assert.equal(r.json.verdict, 'deny')
    assert.deepEqual(r.json.violations, ['key_retired'])
    assert.equal(r.json.effective_verdict, 'deny')
    assert.equal(r.json.enforced, true)
  })

  for (const [label, endpoint, code] of [['entity not active', 'https://entity.example/suspended', 'entity_binding_violation'], ['entity ceiling', 'https://entity.example/ceiling', 'entity_ceiling_exceeded']] as const) {
    it(`${label}: deny, enforced`, async () => {
      const { tenant, apiKey, agent } = setup(`entity-${code}`, 'data:read')
      getDB().prepare(`UPDATE agents SET entity_id = 'ent-1', entity_verification_endpoint = ? WHERE tenant_id = ? AND agent_id = ?`).run(endpoint, tenant.id, agent)
      const r = await post(apiKey, '/evaluate', { agent_id: agent, action_type: 'data:read', scope_required: 'data:read' })
      assert.equal(r.json.verdict, 'deny', JSON.stringify(r.json))
      assert.deepEqual(r.json.violations, [code])
      assert.equal(r.json.effective_verdict, 'deny')
      assert.equal(r.json.enforced, true)
    })
  }
})

describe('0.5.3 every default high-risk scope stays blocked with a covering playbook', () => {
  it('dry-run blocks all nine scopes', async () => {
    const scopes = ['admin:delete', 'admin:write', 'revocation:execute', 'revocation:bump_epoch', 'revocation:panic_freeze', 'commerce:send', 'wallet:transfer', 'key:rotate_root', 'evidence:delete']
    const { apiKey, agent, delegationId } = setup('guard-all', '*')
    const reg = await post(apiKey, '/playbooks', { name: 'pb', trigger: 'all', delegation_id: delegationId, subject_kind: 'agent', subject_id: agent,
      authorized_responses: scopes.map((s, i) => ({ responseId: `r${i}`, action: 'a', scope: s })) })
    assert.equal(reg.status, 201, JSON.stringify(reg.json))
    for (const s of scopes) {
      const r = await post(apiKey, '/guards/dry-run', { scope_required: s })
      assert.equal(r.json.decision, 'block', s)
      assert.equal(r.json.code, 'guard_high_risk_unsigned', s)
    }
  })
})

describe('0.5.3 revocation is terminal for the agent; frozen agents are restored only by thaw', () => {
  it('a thaw restore cannot lift a revocation made through /revoke', async () => {
    const { tenant, apiKey, agent } = setup('terminal-thaw', 'data:read')
    assert.equal((await post(apiKey, '/revoke', { target_type: 'agent', target_id: agent })).status, 200)
    // With no freeze there is nothing a restore could lift.
    assert.throws(() => proposeThaw({ tenantId: tenant.id, agentId: agent, kind: 'restore', requiredQuorum: 2, proposedBy: 'admin-a' }), /no active freeze/)
    // A freeze on a revoked agent records the freeze but leaves the agent revoked.
    panicFreeze({ tenantId: tenant.id, agentId: agent, mode: 'read_only', frozenBy: 'operator' })
    assert.equal(statusOf(tenant.id, agent), 'revoked')
    const thaw = proposeThaw({ tenantId: tenant.id, agentId: agent, kind: 'restore', requiredQuorum: 2, proposedBy: 'admin-a' })
    addThawApproval({ thawId: thaw.thawId, signer: 'admin-a' })
    addThawApproval({ thawId: thaw.thawId, signer: 'admin-b' })
    assert.throws(() => finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' }), /only a frozen agent can be restored/)
    assert.equal(statusOf(tenant.id, agent), 'revoked')
  })

  const postureEvents = (tenantId: string, agent: string) =>
    (getDB().prepare(`SELECT COUNT(*) AS n FROM posture_events WHERE tenant_id = ? AND agent_id = ?`).get(tenantId, agent) as any).n

  it('a revoked agent cannot be set to active, restricted or suspended, and no posture event is written', async () => {
    const { tenant, apiKey, agent } = setup('terminal-revoked', 'data:read')
    assert.equal((await post(apiKey, '/revoke', { target_type: 'agent', target_id: agent })).status, 200)
    assert.equal(statusOf(tenant.id, agent), 'revoked')
    for (const body of [
      { status: 'active', reason: 'undo' },
      { status: 'suspended', reason: 'x' },
      { status: 'restricted', reason: 'x', restricted_scopes: ['data'] },
    ]) {
      const r = await post(apiKey, `/agents/${agent}/posture`, body)
      assert.equal(r.status, 409, JSON.stringify(r.json))
      assert.equal(r.json.code, 'agent_revoked_terminal')
    }
    assert.equal(statusOf(tenant.id, agent), 'revoked')
    assert.equal(postureEvents(tenant.id, agent), 0)
    // The revoked delegation rows stay revoked as well.
    const active = (getDB().prepare(`SELECT COUNT(*) AS n FROM delegations WHERE tenant_id = ? AND child_agent_id = ? AND status = 'active'`).get(tenant.id, agent) as any).n
    assert.equal(active, 0)
  })

  it('a frozen agent cannot be restored through the posture route, and the thaw procedure still restores it', async () => {
    const { tenant, apiKey, agent } = setup('terminal-frozen', 'data:read')
    panicFreeze({ tenantId: tenant.id, agentId: agent, mode: 'read_only', frozenBy: 'operator' })
    assert.equal(statusOf(tenant.id, agent), 'frozen')
    const r = await post(apiKey, `/agents/${agent}/posture`, { status: 'active', reason: 'undo' })
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.equal(r.json.code, 'agent_frozen_requires_thaw')
    assert.equal(statusOf(tenant.id, agent), 'frozen')

    const thaw = proposeThaw({ tenantId: tenant.id, agentId: agent, kind: 'restore', requiredQuorum: 2, proposedBy: 'admin-a' })
    addThawApproval({ thawId: thaw.thawId, signer: 'admin-a' })
    addThawApproval({ thawId: thaw.thawId, signer: 'admin-b' })
    finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' })
    assert.equal(statusOf(tenant.id, agent), 'active')
  })

  it('a suspended agent is restored by the posture route (control)', async () => {
    const { tenant, apiKey, agent } = setup('terminal-control', 'data:read')
    assert.equal((await post(apiKey, `/agents/${agent}/posture`, { status: 'suspended', reason: 'x' })).status, 200)
    const r = await post(apiKey, `/agents/${agent}/posture`, { status: 'active', reason: 'cleared' })
    assert.equal(r.status, 200)
    assert.equal(r.json.old_status, 'suspended')
    assert.equal(statusOf(tenant.id, agent), 'active')
    assert.equal(postureEvents(tenant.id, agent), 2)
  })
})
