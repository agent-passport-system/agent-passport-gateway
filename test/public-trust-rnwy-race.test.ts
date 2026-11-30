// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// Route level: a registration that changes while the public trust route awaits the RNWY enrichment
// is not cached, signed or returned, and the public id is resolved again after the await. The child
// server runs with a preload that answers the RNWY call locally and revokes or rekeys the agent, or
// registers the same agent_id in a second tenant, during it. Shared cache headers are checked too.
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { unlinkSync, readFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import Database from 'better-sqlite3'

const dbPath = join(tmpdir(), `public-trust-rnwy-${randomUUID()}.db`)
let child: ChildProcess
let base = ''
let db: Database.Database

const freePort = () => new Promise<number>((resolve) => {
  const s = createServer(); s.listen(0, '127.0.0.1', () => { const p = (s.address() as any).port; s.close(() => resolve(p)) })
})

before(async () => {
  const port = await freePort()
  const env: Record<string, string> = { ...process.env as any, DB_PATH: dbPath, PORT: String(port), NODE_ENV: 'development', RNWY_TRUST_ENABLED: 'true' }
  for (const k of ['RESEND_API_KEY', 'SMTP_HOST', 'SMTP_USER', 'SMTP_PASS']) delete env[k]
  child = spawn(process.execPath, ['--import', 'tsx', '--import', './test/fixtures/rnwy-race-preload.mjs', 'src/server.ts'], { env, stdio: ['ignore', 'pipe', 'pipe'] })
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
  for (const tn of ['t-r', 't-r2']) db.prepare(`INSERT INTO tenants (id, name, email) VALUES (?, ?, ?)`).run(tn, tn, `${tn}-${randomUUID()}@test.local`)
})

after(() => {
  try { db?.close() } catch {}
  child?.kill('SIGKILL')
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) { try { unlinkSync(f) } catch {} }
})

const register = (agentId: string, rnwyId: string) =>
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, metadata) VALUES (?, 't-r', ?, ?, 'active', ?)`)
    .run(`row-${agentId}`, agentId, `pk-${agentId}`, JSON.stringify({ rnwy_id: rnwyId }))
const get = async (path: string) => { const r = await fetch(`${base}/${path}`); return { status: r.status, json: await r.json() as any } }

describe('a registration change during the RNWY await', () => {
  it('control: an unchanged registration gets the enriched profile', async () => {
    register('rnwy-steady', 'race-none')
    const r = await get('rnwy-steady')
    assert.equal(r.status, 200)
    assert.equal(r.json.found, true)
    assert.equal(r.json.behavioral_trust?.source, 'rnwy')
  })
  it('shared caches may keep a profile 60 seconds, never stale, and never store anything signed or refused', async () => {
    const both = (r: Response) => [r.headers.get('cache-control'), r.headers.get('cdn-cache-control')]
    const profileRule = ['public, max-age=60, must-revalidate', 'public, max-age=60, must-revalidate']
    const none = ['no-store', 'no-store']
    assert.deepEqual(both(await fetch(`${base}/rnwy-steady`)), profileRule)
    const attestation = await fetch(`${base}/rnwy-steady/attestation`)
    assert.equal(attestation.status, 200)
    assert.deepEqual(both(attestation), none)
    assert.deepEqual(both(await fetch(`${base}/rnwy-steady?signal=governance_attestation`)), none)
    const unmapped = await fetch(`${base}/x?wallet=nano_${'1'.repeat(60)}`)
    assert.equal((await unmapped.json() as any).reason, 'no_agent_mapping')
    assert.deepEqual(both(unmapped), profileRule)
    assert.deepEqual(both(await fetch(`${base}/x?wallet=nano_${'1'.repeat(60)}&signal=governance_attestation`)), none)
    assert.deepEqual(both(await fetch(`${base}/by-wallet/0x${'00'.repeat(20)}`)), profileRule)
    const badAddress = await fetch(`${base}/by-wallet/not-an-address`)
    assert.equal(badAddress.status, 400)
    assert.deepEqual(both(badAddress), none)
  })
  it('the health and status routes report the package version', async () => {
    const root = base.replace('/api/v1/public/trust', '')
    const version = JSON.parse(readFileSync('package.json', 'utf8')).version
    for (const path of ['/healthz', '/health', '/api/v1/status']) {
      assert.equal((await (await fetch(`${root}${path}`)).json() as any).version, version, path)
    }
  })
  it('a revocation during the await is answered 409, never cached, then not found', async () => {
    register('rnwy-revoked', 'race-revoke')
    const raw = await fetch(`${base}/rnwy-revoked`)
    assert.equal(raw.status, 409)
    assert.equal(raw.headers.get('cache-control'), 'no-store')
    assert.equal((await raw.json() as any).reason, 'registration_changed')
    assert.equal((await get('rnwy-revoked')).json.found, false)
    assert.equal((await get('rnwy-revoked/attestation')).status, 404)
  })
  it('a second registration of the same agent_id during the await is answered 409, then the id is ambiguous', async () => {
    register('rnwy-ambiguous', 'race-ambiguous')
    const r = await get('rnwy-ambiguous')
    assert.equal(r.status, 409)
    assert.equal(r.json.reason, 'registration_changed')
    const after = await fetch(`${base}/rnwy-ambiguous`)
    assert.equal(after.status, 409)
    assert.equal(after.headers.get('cache-control'), 'no-store')
    assert.equal((await after.json() as any).reason, 'ambiguous_agent_id')
  })
  it('a key change during the await is answered 409', async () => {
    register('rnwy-rekey', 'race-rekey')
    const r = await get('rnwy-rekey')
    assert.equal(r.status, 409)
    assert.equal(r.json.reason, 'registration_changed')
    assert.equal((db.prepare(`SELECT key_generation FROM agents WHERE agent_id = 'rnwy-rekey'`).get() as any).key_generation, 2)
  })
})
