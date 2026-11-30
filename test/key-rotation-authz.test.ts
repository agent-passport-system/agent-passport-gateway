// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// Key rotation authorization, over HTTP with the production router
// (createKeyRotationRouter, the one server.ts mounts) behind the real
// authMiddleware, and a tenant_admin key issued through the real auth router.
//
//   - both modes: old_key must be the agent's current key (409), unknown agent 404
//   - planned: rotation_signature must verify under old_key over the canonical
//     message (401 when missing or bad), and the message binds every field
//   - emergency: tenant_admin key only (403 for runtime), signature optional,
//     key class recorded
//   - activation only through the authenticated /activate route, with the
//     stored signature re-verified

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { unlinkSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import type { Server } from 'node:http'
import express from 'express'
import { generateKeyPair, sign as edSign, canonicalize } from 'agent-passport-system'
import { initDB, getDB } from '../src/db/schema.js'
import { initGatewayIdentity } from '../src/gateway/identity.js'
import { createTenant } from '../src/auth/api-keys.js'
import { hashPassword, setTenantPassword } from '../src/auth/email-password.js'
import { createAuthRouter } from '../src/auth/auth-router.js'
import Database from 'better-sqlite3'
import { createKeyRotationRouter, keyRotationMessage, rotationAuthorizationId, activateDuePlannedRotation, KEY_ROTATION_DOMAIN, type RotationFields, type RotationAuthorization } from '../src/gateway/key-rotation.js'

const PASSWORD = 'correct horse battery staple'
let dbPath: string
let server: Server
let baseUrl: string
const changed: string[] = []

before(async () => {
  dbPath = join(tmpdir(), `aeoess-key-rotation-authz-${randomUUID()}.db`)
  initDB(dbPath)
  initGatewayIdentity()
  const app = express()
  app.use(express.json())
  app.use(createAuthRouter({ sendEmail: async () => ({ sent: false, queued: false }) }))
  app.use(createKeyRotationRouter({ onKeyChange: (a) => changed.push(a) }))
  await new Promise<void>((r) => {
    server = app.listen(0, '127.0.0.1', () => {
      baseUrl = `http://127.0.0.1:${(server.address() as any).port}`
      r()
    })
  })
})

after(() => {
  server?.close()
  try { getDB().close() } catch {}
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) { try { unlinkSync(f) } catch {} }
})

async function call(path: string, key: string | undefined, body: unknown) {
  const headers: Record<string, string> = { 'content-type': 'application/json' }
  if (key) headers.authorization = `Bearer ${key}`
  const r = await fetch(`${baseUrl}${path}`, { method: 'POST', headers, body: JSON.stringify(body) })
  let json: any = null
  try { json = await r.json() } catch { json = null }
  return { status: r.status, json }
}

interface T { id: string; runtimeKey: string; adminKey: string }
// The admin issuance route is rate limited, so issue for two tenants once and
// reuse them. Every test uses its own agent ids.
const pool: T[] = []
let next = 0
async function tenant(): Promise<T> {
  if (pool.length < 2) pool.push(await issueTenant())
  return pool[next++ % pool.length]
}
async function otherThan(t: T): Promise<T> {
  await tenant(); await tenant()
  const o = pool.find(p => p.id !== t.id)!
  assert.notEqual(o.id, t.id)
  return o
}
async function issueTenant(): Promise<T> {
  const email = `rot-${randomUUID()}@test.local`
  const { tenant: t, apiKey } = createTenant({ name: 'n', email })
  setTenantPassword(t.id, await hashPassword(PASSWORD))
  const issued = await call('/auth/tenant-admin/issue', undefined, { email, password: PASSWORD })
  assert.equal(issued.status, 201, JSON.stringify(issued.json))
  return { id: t.id, runtimeKey: apiKey, adminKey: issued.json.api_key }
}

function agent(tenantId: string, agentId: string, publicKey: string) {
  getDB().prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, 'active')`)
    .run(randomUUID(), tenantId, agentId, publicKey)
}
function currentKey(tenantId: string, agentId: string): string {
  return (getDB().prepare(`SELECT public_key FROM agents WHERE tenant_id = ? AND agent_id = ?`).get(tenantId, agentId) as any).public_key
}
function rotationRows(tenantId: string, agentId: string): any[] {
  return getDB().prepare(`SELECT * FROM key_rotations WHERE tenant_id = ? AND agent_id = ? ORDER BY id`).all(tenantId, agentId) as any[]
}

const PAST = () => new Date(Date.now() - 60_000).toISOString()
const FUTURE = () => new Date(Date.now() + 3_600_000).toISOString()

function generation(tenantId: string, agentId: string): number {
  const r = getDB().prepare(`SELECT key_generation FROM agents WHERE tenant_id = ? AND agent_id = ?`).get(tenantId, agentId) as any
  return r ? r.key_generation : 1
}
const SOON = () => new Date(Date.now() + 3_600_000).toISOString()
function auth(f: RotationFields): RotationAuthorization {
  return { key_generation: generation(f.tenant_id, f.agent_id), authorization_expires_at: SOON() }
}
function body(f: RotationFields, signerPriv?: string, a: RotationAuthorization = auth(f)) {
  const { tenant_id: _t, ...rest } = f
  return signerPriv ? { ...rest, ...a, rotation_signature: edSign(keyRotationMessage(f, a), signerPriv) } : { ...rest, ...a }
}

describe('canonical rotation message', () => {
  it('is the SDK canonicalize of the domain tag, the six fields, the key generation and the deadline', () => {
    const f: RotationFields = {
      tenant_id: 't', agent_id: 'a', old_key: 'o', new_key: 'n', mode: 'planned', activation_time: '2026-12-01T00:00:00.000Z',
    }
    const a: RotationAuthorization = { key_generation: 3, authorization_expires_at: '2026-11-30T00:00:00.000Z' }
    assert.equal(keyRotationMessage(f, a),
      '{"activation_time":"2026-12-01T00:00:00.000Z","agent_id":"a","authorization_expires_at":"2026-11-30T00:00:00.000Z",' +
      '"domain":"aeoess-gateway/key-rotation/v2","key_generation":3,' +
      '"mode":"planned","new_key":"n","old_key":"o","tenant_id":"t"}')
    assert.equal(keyRotationMessage(f, a), canonicalize({ domain: KEY_ROTATION_DOMAIN, ...f, ...a }))
  })
})

describe('emergency rotation: tenant_admin only', () => {
  it('a runtime key is refused with 403 and the agent key is unchanged', async () => {
    const t = await tenant()
    const old = generateKeyPair()
    agent(t.id, 'em-rt', old.publicKey)
    const attacker = generateKeyPair().publicKey
    const r = await call('/api/v1/key-rotation', t.runtimeKey, {
      agent_id: 'em-rt', old_key: old.publicKey, new_key: attacker, mode: 'emergency', activation_time: PAST(), rotation_signature: 'x',
    })
    assert.equal(r.status, 403, JSON.stringify(r.json))
    assert.equal(r.json.code, 'tenant_admin_required')
    assert.equal(currentKey(t.id, 'em-rt'), old.publicKey)
    assert.equal(rotationRows(t.id, 'em-rt').length, 0)
  })

  it('a tenant_admin key rotates without a signature, writes the key and records the key class', async () => {
    const t = await tenant()
    const old = generateKeyPair()
    agent(t.id, 'em-admin', old.publicKey)
    const next = generateKeyPair().publicKey
    const r = await call('/api/v1/key-rotation', t.adminKey, {
      agent_id: 'em-admin', old_key: old.publicKey, new_key: next, mode: 'emergency', activation_time: PAST(),
    })
    assert.equal(r.status, 200, JSON.stringify(r.json))
    assert.equal(r.json.state, 'activated')
    assert.equal(r.json.performed_by_key_class, 'tenant_admin')
    assert.equal(r.json.signature_verified, false)
    assert.equal(currentKey(t.id, 'em-admin'), next)
    const [row] = rotationRows(t.id, 'em-admin')
    assert.equal(row.performed_by_key_class, 'tenant_admin')
    assert.ok(row.performed_by_key_id, 'key id recorded')
    assert.equal(row.signature_verified, 0)
    assert.ok(changed.includes('em-admin'), 'cache invalidation hook called')
  })

  it('a tenant_admin key with a valid old-key signature is accepted and marked verified', async () => {
    const t = await tenant()
    const old = generateKeyPair()
    agent(t.id, 'em-signed', old.publicKey)
    const f: RotationFields = {
      tenant_id: t.id, agent_id: 'em-signed', old_key: old.publicKey, new_key: generateKeyPair().publicKey,
      mode: 'emergency', activation_time: PAST(),
    }
    const r = await call('/api/v1/key-rotation', t.adminKey, body(f, old.privateKey))
    assert.equal(r.status, 200, JSON.stringify(r.json))
    assert.equal(r.json.signature_verified, true)
    assert.equal(rotationRows(t.id, 'em-signed')[0].signature_verified, 1)
  })

  it('a tenant_admin key with a present but invalid signature is refused with 401', async () => {
    const t = await tenant()
    const old = generateKeyPair()
    agent(t.id, 'em-badsig', old.publicKey)
    // Signed over mode "planned": the mode is bound, so it does not verify for "emergency".
    const f: RotationFields = {
      tenant_id: t.id, agent_id: 'em-badsig', old_key: old.publicKey, new_key: generateKeyPair().publicKey,
      mode: 'planned', activation_time: PAST(),
    }
    const b = { ...body(f, old.privateKey), mode: 'emergency' }
    const r = await call('/api/v1/key-rotation', t.adminKey, b)
    assert.equal(r.status, 401, JSON.stringify(r.json))
    assert.equal(currentKey(t.id, 'em-badsig'), old.publicKey)
  })
})

describe('old_key must be the current key, agent must exist in the tenant', () => {
  it('planned: a mismatched old_key is 409 even with a valid signature under that old_key', async () => {
    const t = await tenant()
    agent(t.id, 'mm-planned', generateKeyPair().publicKey)
    const claimed = generateKeyPair()
    const f: RotationFields = {
      tenant_id: t.id, agent_id: 'mm-planned', old_key: claimed.publicKey, new_key: generateKeyPair().publicKey,
      mode: 'planned', activation_time: PAST(),
    }
    const r = await call('/api/v1/key-rotation', t.runtimeKey, body(f, claimed.privateKey))
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.equal(r.json.code, 'old_key_mismatch')
    assert.equal(rotationRows(t.id, 'mm-planned').length, 0)
  })

  it('emergency: a mismatched old_key is 409 for a tenant_admin key and the key is unchanged', async () => {
    const t = await tenant()
    const cur = generateKeyPair().publicKey
    agent(t.id, 'mm-em', cur)
    const r = await call('/api/v1/key-rotation', t.adminKey, {
      agent_id: 'mm-em', old_key: generateKeyPair().publicKey, new_key: generateKeyPair().publicKey,
      mode: 'emergency', activation_time: PAST(),
    })
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.equal(currentKey(t.id, 'mm-em'), cur)
  })

  it('an agent unknown in the tenant is 404, including an agent of another tenant', async () => {
    const a = await tenant()
    const b = await otherThan(a)
    const old = generateKeyPair()
    agent(a.id, 'other-tenant-agent', old.publicKey)
    for (const [key, agentId] of [[b.runtimeKey, 'nope'], [b.runtimeKey, 'other-tenant-agent']]) {
      const f: RotationFields = {
        tenant_id: b.id, agent_id: agentId, old_key: old.publicKey, new_key: generateKeyPair().publicKey,
        mode: 'planned', activation_time: PAST(),
      }
      const r = await call('/api/v1/key-rotation', key, body(f, old.privateKey))
      assert.equal(r.status, 404, `${agentId}: ${JSON.stringify(r.json)}`)
    }
    assert.equal(currentKey(a.id, 'other-tenant-agent'), old.publicKey)
  })
})

describe('planned rotation: signature under the current key', () => {
  it('a missing signature is 401 and the error documents the message', async () => {
    const t = await tenant()
    const old = generateKeyPair()
    agent(t.id, 'pl-nosig', old.publicKey)
    const r = await call('/api/v1/key-rotation', t.runtimeKey, {
      agent_id: 'pl-nosig', old_key: old.publicKey, new_key: generateKeyPair().publicKey, mode: 'planned', activation_time: PAST(),
    })
    assert.equal(r.status, 401, JSON.stringify(r.json))
    assert.equal(r.json.code, 'rotation_signature_required')
    assert.match(r.json.error, /aeoess-gateway\/key-rotation\/v2/)
    assert.match(r.json.error, /tenant_id, agent_id, old_key, new_key, mode, activation_time, key_generation, authorization_expires_at/)
  })

  it('a bad signature is 401: garbage, wrong signer, and each bound field changed', async () => {
    const t = await tenant()
    const old = generateKeyPair()
    agent(t.id, 'pl-bad', old.publicKey)
    const f: RotationFields = {
      tenant_id: t.id, agent_id: 'pl-bad', old_key: old.publicKey, new_key: generateKeyPair().publicKey,
      mode: 'planned', activation_time: PAST(),
    }
    const a = auth(f)
    const good = edSign(keyRotationMessage(f, a), old.privateKey)
    const base = body(f, undefined, a)
    const variants: Array<[string, any]> = [
      ['garbage', { ...base, rotation_signature: 'deadbeef' }],
      ['wrong signer (new key signs)', body(f, generateKeyPair().privateKey, a)],
      ['other tenant_id', { ...base, rotation_signature: edSign(keyRotationMessage({ ...f, tenant_id: 'other' }, a), old.privateKey) }],
      ['other agent_id', { ...base, rotation_signature: edSign(keyRotationMessage({ ...f, agent_id: 'x' }, a), old.privateKey) }],
      ['new_key swapped', { ...base, new_key: generateKeyPair().publicKey, rotation_signature: good }],
      ['activation_time changed', { ...base, activation_time: new Date(0).toISOString(), rotation_signature: good }],
      ['deadline changed', { ...base, authorization_expires_at: new Date(Date.now() + 7_200_000).toISOString(), rotation_signature: good }],
      ['no domain tag', { ...base, rotation_signature: edSign(canonicalize({ ...f, ...a }), old.privateKey) }],
    ]
    for (const [name, b] of variants) {
      const r = await call('/api/v1/key-rotation', t.runtimeKey, b)
      assert.equal(r.status, 401, `${name}: ${JSON.stringify(r.json)}`)
    }
    assert.equal(rotationRows(t.id, 'pl-bad').length, 0)
    assert.equal(currentKey(t.id, 'pl-bad'), old.publicKey)
  })

  it('a good planned rotation is announced, not activated, and records the key class', async () => {
    const t = await tenant()
    const old = generateKeyPair()
    agent(t.id, 'pl-good', old.publicKey)
    const f: RotationFields = {
      tenant_id: t.id, agent_id: 'pl-good', old_key: old.publicKey, new_key: generateKeyPair().publicKey,
      mode: 'planned', activation_time: PAST(),
    }
    const r = await call('/api/v1/key-rotation', t.runtimeKey, body(f, old.privateKey))
    assert.equal(r.status, 200, JSON.stringify(r.json))
    assert.equal(r.json.state, 'announced')
    assert.equal(r.json.performed_by_key_class, 'runtime')
    assert.equal(currentKey(t.id, 'pl-good'), old.publicKey)
    const [row] = rotationRows(t.id, 'pl-good')
    assert.equal(row.signature_verified, 1)
    assert.equal(row.performed_by_key_class, 'runtime')
  })
})

describe('new_key admissibility (GHSA-72cm-hhw9-f66f) still applies', () => {
  it('a small-order new_key is refused with 400 before any other check', async () => {
    const t = await tenant()
    const old = generateKeyPair()
    agent(t.id, 'adm-new', old.publicKey)
    const f: RotationFields = {
      tenant_id: t.id, agent_id: 'adm-new', old_key: old.publicKey, new_key: '01' + '00'.repeat(31),
      mode: 'planned', activation_time: PAST(),
    }
    const r = await call('/api/v1/key-rotation', t.runtimeKey, body(f, old.privateKey))
    assert.equal(r.status, 400, JSON.stringify(r.json))
    assert.equal(r.json.code, 'new_key_inadmissible')
  })
})

describe('planned activation: authenticated route only', () => {
  async function announce(t: T, agentId: string, activationTime: string) {
    const old = generateKeyPair()
    agent(t.id, agentId, old.publicKey)
    const next = generateKeyPair().publicKey
    const f: RotationFields = { tenant_id: t.id, agent_id: agentId, old_key: old.publicKey, new_key: next, mode: 'planned', activation_time: activationTime }
    const r = await call('/api/v1/key-rotation', t.runtimeKey, body(f, old.privateKey))
    assert.equal(r.status, 200, JSON.stringify(r.json))
    return { old: old.publicKey, next }
  }

  it('a due planned rotation activates on POST /activate with a runtime key', async () => {
    const t = await tenant()
    const { next } = await announce(t, 'act-due', PAST())
    const r = await call('/api/v1/key-rotation/activate', t.runtimeKey, { agent_id: 'act-due' })
    assert.equal(r.status, 200, JSON.stringify(r.json))
    assert.equal(r.json.activated, true)
    assert.equal(currentKey(t.id, 'act-due'), next)
    assert.equal(rotationRows(t.id, 'act-due')[0].state, 'activated')
    // Idempotent: nothing left to activate.
    const again = await call('/api/v1/key-rotation/activate', t.runtimeKey, { agent_id: 'act-due' })
    assert.equal(again.json.activated, false)
    assert.equal(again.json.reason, 'no_pending_rotation')
  })

  it('a rotation not yet due is not activated', async () => {
    const t = await tenant()
    const { old } = await announce(t, 'act-future', FUTURE())
    const r = await call('/api/v1/key-rotation/activate', t.runtimeKey, { agent_id: 'act-future' })
    assert.equal(r.json.activated, false)
    assert.equal(r.json.reason, 'not_due')
    assert.equal(currentKey(t.id, 'act-future'), old)
  })

  it('activation needs authentication and refuses a tenant_admin key (not allowlisted)', async () => {
    const t = await tenant()
    const { old } = await announce(t, 'act-auth', PAST())
    assert.equal((await call('/api/v1/key-rotation/activate', undefined, { agent_id: 'act-auth' })).status, 401)
    const adm = await call('/api/v1/key-rotation/activate', t.adminKey, { agent_id: 'act-auth' })
    assert.equal(adm.status, 403)
    assert.equal(adm.json.code, 'tenant_admin_scope')
    const other = await otherThan(t)
    assert.equal((await call('/api/v1/key-rotation/activate', other.runtimeKey, { agent_id: 'act-auth' })).status, 404)
    assert.equal(currentKey(t.id, 'act-auth'), old)
  })

  it('a stored row whose signature does not verify (written before this change) is never activated', async () => {
    const t = await tenant()
    const old = generateKeyPair().publicKey
    agent(t.id, 'act-legacy', old)
    getDB().prepare(`INSERT INTO key_rotations (tenant_id, agent_id, old_key, new_key, mode, announced_at, activation_time, state, rotation_signature)
                     VALUES (?, ?, ?, ?, 'planned', ?, ?, 'announced', 'sig')`)
      .run(t.id, 'act-legacy', old, generateKeyPair().publicKey, PAST(), PAST())
    const r = await call('/api/v1/key-rotation/activate', t.runtimeKey, { agent_id: 'act-legacy' })
    assert.equal(r.json.activated, false)
    assert.equal(r.json.reason, 'not_authorized')
    assert.equal(currentKey(t.id, 'act-legacy'), old)
    const [row] = rotationRows(t.id, 'act-legacy')
    assert.equal(row.state, 'announced', 'the legacy row is left in place, not activated or deleted')
    assert.equal(row.completed_at, null)
  })

  it('a legacy row shaped like the one in production (non-hex keys, no verifiable signature) stays unchanged', async () => {
    const t = await tenant()
    agent(t.id, 'act-legacy-prod', 'legacy-old-key')
    getDB().prepare(`INSERT INTO key_rotations (tenant_id, agent_id, old_key, new_key, mode, announced_at, activation_time, state, rotation_signature)
                     VALUES (?, ?, 'legacy-old-key', 'legacy-new-key', 'planned', ?, ?, 'announced', 'test-sig')`)
      .run(t.id, 'act-legacy-prod', PAST(), PAST())
    const before = rotationRows(t.id, 'act-legacy-prod')
    const r = await call('/api/v1/key-rotation/activate', t.runtimeKey, { agent_id: 'act-legacy-prod' })
    assert.equal(r.json.activated, false)
    assert.equal(currentKey(t.id, 'act-legacy-prod'), 'legacy-old-key')
    assert.deepEqual(rotationRows(t.id, 'act-legacy-prod'), before)
  })

  it('an emergency rotation after a pending planned one wins: the planned one no longer activates', async () => {
    const t = await tenant()
    const { old } = await announce(t, 'act-race', PAST())
    const emergencyKey = generateKeyPair().publicKey
    const em = await call('/api/v1/key-rotation', t.adminKey, {
      agent_id: 'act-race', old_key: old, new_key: emergencyKey, mode: 'emergency', activation_time: PAST(),
    })
    assert.equal(em.status, 200, JSON.stringify(em.json))
    // Force the planned row to be the latest (highest id), the harder case.
    getDB().prepare(`UPDATE key_rotations SET id = id + 100000 WHERE tenant_id = ? AND agent_id = ? AND mode = 'planned'`)
      .run(t.id, 'act-race')
    const r = await call('/api/v1/key-rotation/activate', t.runtimeKey, { agent_id: 'act-race' })
    assert.equal(r.json.activated, false)
    assert.equal(r.json.reason, 'old_key_mismatch')
    assert.equal(currentKey(t.id, 'act-race'), emergencyKey)
  })
})

describe('destination key and replay', () => {
  it('a non-hex placeholder new_key is refused in both modes, key unchanged', async () => {
    const t = await tenant()
    const old = generateKeyPair()
    agent(t.id, 'dest-placeholder', old.publicKey)
    const em = await call('/api/v1/key-rotation', t.adminKey, {
      agent_id: 'dest-placeholder', old_key: old.publicKey, new_key: 'pk-placeholder', mode: 'emergency', activation_time: PAST(),
    })
    assert.equal(em.status, 400, JSON.stringify(em.json))
    assert.equal(em.json.code, 'new_key_inadmissible')
    const f: RotationFields = {
      tenant_id: t.id, agent_id: 'dest-placeholder', old_key: old.publicKey, new_key: 'pk-placeholder', mode: 'planned', activation_time: FUTURE(),
    }
    const pl = await call('/api/v1/key-rotation', t.runtimeKey, body(f, old.privateKey))
    assert.equal(pl.status, 400, JSON.stringify(pl.json))
    assert.equal(pl.json.code, 'new_key_inadmissible')
    assert.equal(currentKey(t.id, 'dest-placeholder'), old.publicKey)
    assert.equal(rotationRows(t.id, 'dest-placeholder').length, 0)
  })

  it('the same signed planned request cannot be stored twice', async () => {
    const t = await tenant()
    const old = generateKeyPair()
    agent(t.id, 'replay-same', old.publicKey)
    const f: RotationFields = {
      tenant_id: t.id, agent_id: 'replay-same', old_key: old.publicKey, new_key: generateKeyPair().publicKey, mode: 'planned', activation_time: FUTURE(),
    }
    const signed = body(f, old.privateKey)
    const first = await call('/api/v1/key-rotation', t.runtimeKey, signed)
    assert.equal(first.status, 200, JSON.stringify(first.json))
    const again = await call('/api/v1/key-rotation', t.runtimeKey, signed)
    assert.equal(again.status, 409, JSON.stringify(again.json))
    assert.equal(again.json.code, 'authorization_replayed')
    assert.equal(rotationRows(t.id, 'replay-same').length, 1)
  })

  it('a signed planned request from before a key change authorizes nothing after it', async () => {
    const t = await tenant()
    const old = generateKeyPair()
    agent(t.id, 'replay-after-change', old.publicKey)
    const f: RotationFields = {
      tenant_id: t.id, agent_id: 'replay-after-change', old_key: old.publicKey, new_key: generateKeyPair().publicKey, mode: 'planned', activation_time: PAST(),
    }
    const signed = body(f, old.privateKey)
    const recovered = generateKeyPair()
    const em = await call('/api/v1/key-rotation', t.adminKey, {
      agent_id: 'replay-after-change', old_key: old.publicKey, new_key: recovered.publicKey, mode: 'emergency', activation_time: PAST(),
    })
    assert.equal(em.status, 200, JSON.stringify(em.json))
    const replay = await call('/api/v1/key-rotation', t.runtimeKey, signed)
    assert.equal(replay.status, 409, JSON.stringify(replay.json))
    assert.equal(replay.json.code, 'old_key_mismatch')
    assert.equal(currentKey(t.id, 'replay-after-change'), recovered.publicKey)
    assert.equal(rotationRows(t.id, 'replay-after-change').length, 1)
  })
})

describe('authorization is bound to one key generation and one use', () => {
  function signed(t: T, agentId: string, old: { publicKey: string; privateKey: string }, activation: string,
                  a?: RotationAuthorization) {
    const f: RotationFields = { tenant_id: t.id, agent_id: agentId, old_key: old.publicKey, new_key: generateKeyPair().publicKey, mode: 'planned', activation_time: activation }
    const auth0 = a ?? auth(f)
    return { f, a: auth0, b: body(f, old.privateKey, auth0) }
  }
  async function emergency(t: T, agentId: string, from: string, to: string) {
    const r = await call('/api/v1/key-rotation', t.adminKey, { agent_id: agentId, old_key: from, new_key: to, mode: 'emergency', activation_time: PAST() })
    assert.equal(r.status, 200, JSON.stringify(r.json))
  }

  it('every key change raises the key generation', async () => {
    const t = await tenant()
    const k1 = generateKeyPair(), k2 = generateKeyPair()
    agent(t.id, 'gen-up', k1.publicKey)
    assert.equal(generation(t.id, 'gen-up'), 1)
    await emergency(t, 'gen-up', k1.publicKey, k2.publicKey)
    assert.equal(generation(t.id, 'gen-up'), 2)
  })

  it('an unused authorization from generation 1 is refused in generation 3 when the same key is back', async () => {
    const t = await tenant()
    const k1 = generateKeyPair(), k3 = generateKeyPair()
    agent(t.id, 'gen-restore', k1.publicKey)
    const early = signed(t, 'gen-restore', k1, PAST())
    await emergency(t, 'gen-restore', k1.publicKey, k3.publicKey)
    await emergency(t, 'gen-restore', k3.publicKey, k1.publicKey)
    assert.equal(currentKey(t.id, 'gen-restore'), k1.publicKey)
    assert.equal(generation(t.id, 'gen-restore'), 3)
    const r = await call('/api/v1/key-rotation', t.runtimeKey, early.b)
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.equal(r.json.code, 'key_generation_mismatch')
    assert.equal(currentKey(t.id, 'gen-restore'), k1.publicKey)
  })

  it('a pending plan from generation 1 does not activate in generation 3 when the same key is back', async () => {
    const t = await tenant()
    const k1 = generateKeyPair(), k3 = generateKeyPair()
    agent(t.id, 'gen-restore-act', k1.publicKey)
    const plan = signed(t, 'gen-restore-act', k1, PAST())
    assert.equal((await call('/api/v1/key-rotation', t.runtimeKey, plan.b)).status, 200)
    await emergency(t, 'gen-restore-act', k1.publicKey, k3.publicKey)
    await emergency(t, 'gen-restore-act', k3.publicKey, k1.publicKey)
    getDB().prepare(`UPDATE key_rotations SET id = id + 100000 WHERE tenant_id = ? AND agent_id = ? AND mode = 'planned'`).run(t.id, 'gen-restore-act')
    const r = await call('/api/v1/key-rotation/activate', t.runtimeKey, { agent_id: 'gen-restore-act' })
    assert.equal(r.json.activated, false)
    assert.equal(r.json.reason, 'key_generation_mismatch')
    assert.equal(currentKey(t.id, 'gen-restore-act'), k1.publicKey)
  })

  it('an expired authorization is refused, and one more than 7 days ahead is refused', async () => {
    const t = await tenant()
    const k1 = generateKeyPair()
    agent(t.id, 'gen-exp', k1.publicKey)
    const f: RotationFields = { tenant_id: t.id, agent_id: 'gen-exp', old_key: k1.publicKey, new_key: generateKeyPair().publicKey, mode: 'planned', activation_time: FUTURE() }
    const past = await call('/api/v1/key-rotation', t.runtimeKey, body(f, k1.privateKey, { key_generation: 1, authorization_expires_at: new Date(Date.now() - 1000).toISOString() }))
    assert.equal(past.status, 401, JSON.stringify(past.json))
    assert.equal(past.json.code, 'authorization_expired')
    const far = await call('/api/v1/key-rotation', t.runtimeKey, body(f, k1.privateKey, { key_generation: 1, authorization_expires_at: new Date(Date.now() + 8 * 24 * 3600 * 1000).toISOString() }))
    assert.equal(far.status, 400, JSON.stringify(far.json))
    assert.equal(far.json.code, 'authorization_expires_at_too_far')
    assert.equal(rotationRows(t.id, 'gen-exp').length, 0)
  })

  it('the same authorization with its signature in upper case is still a replay', async () => {
    const t = await tenant()
    const k1 = generateKeyPair()
    agent(t.id, 'replay-case', k1.publicKey)
    const plan = signed(t, 'replay-case', k1, FUTURE())
    assert.equal((await call('/api/v1/key-rotation', t.runtimeKey, plan.b)).status, 200)
    const upper = { ...plan.b, rotation_signature: String(plan.b.rotation_signature).toUpperCase() }
    const r = await call('/api/v1/key-rotation', t.runtimeKey, upper)
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.equal(r.json.code, 'authorization_replayed')
    assert.equal(rotationRows(t.id, 'replay-case').length, 1)
    assert.equal(rotationRows(t.id, 'replay-case')[0].rotation_signature, String(plan.b.rotation_signature).toLowerCase())
  })

  it('a historical row with good keys and a good signature but no admission marker never activates', async () => {
    const t = await tenant()
    const k1 = generateKeyPair()
    agent(t.id, 'hist-good', k1.publicKey)
    const { f, a } = signed(t, 'hist-good', k1, PAST())
    getDB().prepare(`INSERT INTO key_rotations (tenant_id, agent_id, old_key, new_key, mode, announced_at, activation_time, state, rotation_signature)
                     VALUES (?, ?, ?, ?, 'planned', ?, ?, 'announced', ?)`)
      .run(t.id, 'hist-good', f.old_key, f.new_key, PAST(), PAST(), edSign(keyRotationMessage(f, a), k1.privateKey))
    const before = rotationRows(t.id, 'hist-good')
    const r = await call('/api/v1/key-rotation/activate', t.runtimeKey, { agent_id: 'hist-good' })
    assert.equal(r.json.activated, false)
    assert.equal(r.json.reason, 'not_authorized')
    assert.equal(currentKey(t.id, 'hist-good'), k1.publicKey)
    assert.deepEqual(rotationRows(t.id, 'hist-good'), before)
  })

  it('activation rolls back both updates when the rotation row is not updated', async () => {
    const t = await tenant()
    const k1 = generateKeyPair()
    agent(t.id, 'act-rollback', k1.publicKey)
    const plan = signed(t, 'act-rollback', k1, PAST())
    assert.equal((await call('/api/v1/key-rotation', t.runtimeKey, plan.b)).status, 200)
    const db = getDB()
    db.exec(`CREATE TRIGGER test_block_mark BEFORE UPDATE OF state ON key_rotations BEGIN SELECT RAISE(IGNORE); END`)
    try {
      assert.throws(() => activateDuePlannedRotation(db, t.id, 'act-rollback'))
    } finally {
      db.exec(`DROP TRIGGER test_block_mark`)
    }
    assert.equal(currentKey(t.id, 'act-rollback'), k1.publicKey, 'the agent key update was rolled back')
    assert.equal(generation(t.id, 'act-rollback'), 1)
    assert.equal(rotationRows(t.id, 'act-rollback')[0].state, 'announced')
  })

  it('a newer plan written by a second connection while activation waits for the lock is the one that activates', async () => {
    const t = await tenant()
    const k1 = generateKeyPair()
    agent(t.id, 'two-conn', k1.publicKey)
    const older = signed(t, 'two-conn', k1, PAST())
    assert.equal((await call('/api/v1/key-rotation', t.runtimeKey, older.b)).status, 200)
    const newer = signed(t, 'two-conn', k1, PAST())
    const db = getDB()
    const other = new Database(dbPath)
    const prevTimeout = db.pragma('busy_timeout', { simple: true })
    db.pragma('busy_timeout = 50')
    try {
      // The second connection holds the write lock and records a newer plan.
      other.exec('BEGIN IMMEDIATE')
      other.prepare(`INSERT INTO key_rotations (tenant_id, agent_id, old_key, new_key, mode, announced_at, activation_time, state, rotation_signature,
                       performed_by_key_class, signature_verified, key_generation, authorization_id, authorization_expires_at)
                     VALUES (?, ?, ?, ?, 'planned', ?, ?, 'announced', ?, 'runtime', 1, ?, ?, ?)`)
        .run(t.id, 'two-conn', newer.f.old_key, newer.f.new_key, PAST(), newer.f.activation_time, String(newer.b.rotation_signature).toLowerCase(),
          newer.a.key_generation, rotationAuthorizationId(newer.f, newer.a), newer.a.authorization_expires_at)
      // Activation cannot read a stale latest row: it waits for the lock and fails, changing nothing.
      assert.throws(() => activateDuePlannedRotation(db, t.id, 'two-conn'), /busy|locked/i)
      assert.equal(currentKey(t.id, 'two-conn'), k1.publicKey)
      other.exec('COMMIT')
    } finally {
      try { other.exec('ROLLBACK') } catch {}
      other.close()
      db.pragma(`busy_timeout = ${prevTimeout}`)
    }
    const r = activateDuePlannedRotation(db, t.id, 'two-conn')
    assert.equal(r.activated, true, JSON.stringify(r))
    assert.equal(currentKey(t.id, 'two-conn'), newer.f.new_key)
    const rows = rotationRows(t.id, 'two-conn')
    assert.equal(rows.find(x => x.new_key === older.f.new_key).state, 'announced', 'the older plan did not activate')
  })
})

describe('timestamps and the deadline under the lock', () => {
  it('a malformed or non-UTC activation_time is 400, never 500', async () => {
    const t = await tenant()
    const k1 = generateKeyPair()
    agent(t.id, 'ts-bad', k1.publicKey)
    for (const activation_time of ['2026-13-45T99:99:99.999Z', '2026-02-30T00:00:00.000Z', '2026-12-01T00:00:00', '2026-12-01T09:00:00.000+09:00', 'Dec 1 2026']) {
      const f: RotationFields = { tenant_id: t.id, agent_id: 'ts-bad', old_key: k1.publicKey, new_key: generateKeyPair().publicKey, mode: 'planned', activation_time }
      const r = await call('/api/v1/key-rotation', t.runtimeKey, body(f, k1.privateKey))
      assert.equal(r.status, 400, `${activation_time}: ${JSON.stringify(r.json)}`)
      assert.equal(r.json.code, 'activation_time_invalid')
    }
    const f: RotationFields = { tenant_id: t.id, agent_id: 'ts-bad', old_key: k1.publicKey, new_key: generateKeyPair().publicKey, mode: 'planned', activation_time: FUTURE() }
    const bad = await call('/api/v1/key-rotation', t.runtimeKey, body(f, k1.privateKey, { key_generation: 1, authorization_expires_at: '2026-13-45T99:99:99.999Z' }))
    assert.equal(bad.status, 400, JSON.stringify(bad.json))
    assert.equal(bad.json.code, 'authorization_expires_at_invalid')
    assert.equal(rotationRows(t.id, 'ts-bad').length, 0)
  })

  it('an authorization that expires while the request waits for the write lock is refused', async () => {
    const t = await tenant()
    const k1 = generateKeyPair()
    agent(t.id, 'ts-lock', k1.publicKey)
    const f: RotationFields = { tenant_id: t.id, agent_id: 'ts-lock', old_key: k1.publicKey, new_key: generateKeyPair().publicKey, mode: 'planned', activation_time: FUTURE() }
    const a: RotationAuthorization = { key_generation: 1, authorization_expires_at: new Date(Date.now() + 1500).toISOString() }
    const signedBody = body(f, k1.privateKey, a)
    // A second process takes the write lock and holds it past the deadline.
    const { spawn } = await import('node:child_process')
    const holder = spawn(process.execPath, ['-e', `
      const D = require('better-sqlite3'); const db = new D(${JSON.stringify(dbPath)});
      db.exec('BEGIN IMMEDIATE'); process.stdout.write('locked\\n');
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2500);
      db.exec('COMMIT'); db.close();`], { cwd: process.cwd(), stdio: ['ignore', 'pipe', 'inherit'] })
    await new Promise<void>((res) => holder.stdout!.on('data', (d: Buffer) => { if (String(d).includes('locked')) res() }))
    const { registerKeyRotation } = await import('../src/gateway/key-rotation.js')
    assert.ok(Date.now() < Date.parse(a.authorization_expires_at), 'still valid when the request starts')
    const r = registerKeyRotation(getDB(), { tenantId: t.id, keyClass: 'runtime', keyId: null }, signedBody)
    await new Promise<void>((res) => holder.on('exit', () => res()))
    assert.equal(r.status, 401, JSON.stringify(r.body))
    assert.equal((r.body as any).code, 'authorization_expired')
    assert.equal(rotationRows(t.id, 'ts-lock').length, 0)
  })
})
