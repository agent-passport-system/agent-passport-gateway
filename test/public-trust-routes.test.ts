// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// Route level: the public trust profile and attestation routes of the real server, run as a child
// process on a temporary database. A cached profile belongs to one registration in one state:
//   - an id that a second registration (any status) gets becomes ambiguous, cached or not
//   - a revoked agent is not found, even while its profile is cached
//   - a key change on the same registration is not hidden by the cache
//   - a profile cached for one tenant's registration is never served for another registration
//   - the attestation route signs only a profile cached for the registration it resolves now
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { unlinkSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import Database from 'better-sqlite3'

const dbPath = join(tmpdir(), `public-trust-routes-${randomUUID()}.db`)
let child: ChildProcess
let base = ''
let db: Database.Database

const freePort = () => new Promise<number>((resolve) => {
  const s = createServer(); s.listen(0, '127.0.0.1', () => { const p = (s.address() as any).port; s.close(() => resolve(p)) })
})

before(async () => {
  const port = await freePort()
  const env: Record<string, string> = { ...process.env as any, DB_PATH: dbPath, PORT: String(port), NODE_ENV: 'development' }
  for (const k of ['RESEND_API_KEY', 'SMTP_HOST', 'SMTP_USER', 'SMTP_PASS', 'RNWY_TRUST_ENABLED']) delete env[k]
  child = spawn(process.execPath, ['--import', 'tsx', 'src/server.ts'], { env, stdio: ['ignore', 'pipe', 'pipe'] })
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('server did not start')), 30_000)
    let out = ''
    child.stdout!.on('data', (d) => { out += d; if (out.includes('Listening on')) { clearTimeout(timer); resolve() } })
    child.on('exit', (code) => { clearTimeout(timer); reject(new Error(`server exited ${code}`)) })
  })
  child.removeAllListeners('exit')
  base = `http://127.0.0.1:${port}/api/v1/public/trust`
  db = new Database(dbPath)
  db.pragma('busy_timeout = 5000')
  for (const t of ['t-a', 't-b', 't-c']) db.prepare(`INSERT INTO tenants (id, name, email) VALUES (?, ?, ?)`).run(t, t, `${t}-${randomUUID()}@test.local`)
})

after(() => {
  try { db?.close() } catch {}
  child?.kill('SIGKILL')
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) { try { unlinkSync(f) } catch {} }
})

const register = (rowId: string, tenant: string, agentId: string, status = 'active') =>
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, ?)`).run(rowId, tenant, agentId, `pk-${rowId}`, status)
const get = async (path: string) => { const r = await fetch(`${base}/${path}`); return { status: r.status, json: await r.json() as any } }

describe('public trust routes bind the cache to the registration', () => {
  it('a second registration makes a cached id ambiguous on both routes', async () => {
    register('r-shared-a', 't-a', 'shared')
    assert.equal((await get('shared')).json.found, true)
    assert.equal((await get('shared/attestation')).status, 200)
    register('r-shared-b', 't-b', 'shared', 'revoked')
    const profile = await get('shared')
    assert.equal(profile.status, 409)
    assert.equal(profile.json.reason, 'ambiguous_agent_id')
    assert.equal((await get('shared/attestation')).status, 409)
  })

  it('a revoked agent is not found while its profile is cached, and is not attested', async () => {
    register('r-gone', 't-a', 'gone')
    assert.equal((await get('gone')).json.found, true)
    db.prepare(`UPDATE agents SET status = 'revoked' WHERE id = 'r-gone'`).run()
    assert.equal((await get('gone')).json.found, false)
    assert.equal((await get('gone/attestation')).status, 404)
  })

  it('a key change on the same registration is not hidden by the cache', async () => {
    register('r-rekey', 't-a', 'rekey')
    assert.equal((await get('rekey')).json.did_binding, 'unverified')
    // A key change that did not go through the rotation route, so nothing cleared the cache.
    db.prepare(`UPDATE agents SET public_key = ?, key_generation = 2 WHERE id = 'r-rekey'`).run('ab'.repeat(32))
    assert.equal((await get('rekey')).json.did_binding, 'bound')
    assert.equal((await get('rekey/attestation')).json.signed.did_binding, 'bound')
  })

  it("a profile cached for one tenant's registration is not served for another registration of the id", async () => {
    register('r-moved-a', 't-a', 'moved')
    db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, is_root) VALUES ('r-root-a', 't-a', 'root-a', 'pk-root', 'active', 1)`).run()
    db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status) VALUES ('d-moved', 't-a', 'root-a', 'moved', 'data:read', 'active')`).run()
    const first = await get('moved')
    assert.equal(first.json.has_delegation, true)
    // The registration in tenant a goes away and tenant c registers the id: one registration again.
    db.prepare(`DELETE FROM delegations WHERE id = 'd-moved'`).run()
    db.prepare(`DELETE FROM agents WHERE id = 'r-moved-a'`).run()
    register('r-moved-c', 't-c', 'moved')
    const second = await get('moved')
    assert.equal(second.json.found, true)
    assert.equal(second.json.has_delegation, false)
    const attested = await get('moved/attestation')
    assert.equal(attested.status, 200)
    assert.equal(attested.json.signed.has_delegation, false)
  })
})
