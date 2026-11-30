// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// Route level: the address-shaped path of the public trust route (an EVM wallet bound to an agent)
// still answers after the RNWY enrichment, and is refused when, during that await, a registration
// appears whose agent_id is the address itself, since the public id then names that registration.
// The wallet index is built at boot, so the rows exist before the server starts.
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { unlinkSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import Database from 'better-sqlite3'

const dbPath = join(tmpdir(), `public-trust-rnwy-evm-${randomUUID()}.db`)
const STEADY = '0x' + 'ab'.repeat(20)
const CLAIMED = '0x' + 'cd'.repeat(20)
let child: ChildProcess | undefined
let base = ''

const freePort = () => new Promise<number>((resolve) => {
  const s = createServer(); s.listen(0, '127.0.0.1', () => { const p = (s.address() as any).port; s.close(() => resolve(p)) })
})

async function start(): Promise<string> {
  const port = await freePort()
  const env: Record<string, string> = { ...process.env as any, DB_PATH: dbPath, PORT: String(port), NODE_ENV: 'development', RNWY_TRUST_ENABLED: 'true' }
  for (const k of ['RESEND_API_KEY', 'SMTP_HOST', 'SMTP_USER', 'SMTP_PASS']) delete env[k]
  child = spawn(process.execPath, ['--import', 'tsx', '--import', './test/fixtures/rnwy-race-preload.mjs', 'src/server.ts'], { env, stdio: ['ignore', 'pipe', 'pipe'] })
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('server did not start')), 30_000)
    let out = ''
    child!.stdout!.on('data', (d) => { out += d; if (out.includes('Listening on')) { clearTimeout(timer); resolve() } })
    child!.on('exit', (code) => { clearTimeout(timer); reject(new Error(`server exited ${code}`)) })
  })
  child.removeAllListeners('exit')
  return `http://127.0.0.1:${port}/api/v1/public/trust`
}
async function stop() {
  if (!child) return
  const done = new Promise((r) => child!.once('exit', r))
  child.kill('SIGKILL')
  await done
  child = undefined
}

before(async () => {
  await start() // creates the schema
  await stop()
  const db = new Database(dbPath)
  db.pragma('busy_timeout = 5000')
  for (const t of ['t-e', 't-e2']) db.prepare(`INSERT INTO tenants (id, name, email) VALUES (?, ?, ?)`).run(t, t, `${t}-${randomUUID()}@test.local`)
  const add = (agentId: string, rnwyId: string, address: string) =>
    db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, metadata) VALUES (?, 't-e', ?, ?, 'active', ?)`)
      .run(`row-${agentId}`, agentId, `pk-${agentId}`, JSON.stringify({ rnwy_id: rnwyId, bound_wallets: [{ chain: 'ethereum', address }] }))
  add('evm-steady', 'race-none', STEADY)
  add('evm-claimed', 'race-addr-claim', CLAIMED)
  db.close()
  base = await start()
})

after(async () => {
  await stop()
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) { try { unlinkSync(f) } catch {} }
})

const get = async (path: string) => { const r = await fetch(`${base}/${path}`); return { status: r.status, json: await r.json() as any } }

describe('the address-shaped path after the RNWY await', () => {
  it('control: a bound wallet address resolves to its agent with the enriched profile', async () => {
    const r = await get(STEADY)
    assert.equal(r.status, 200)
    assert.equal(r.json.found, true)
    assert.equal(r.json.behavioral_trust?.source, 'rnwy')
  })
  it('a registration of the address as an agent_id during the await is answered 409', async () => {
    const r = await get(CLAIMED)
    assert.equal(r.status, 409)
    assert.equal(r.json.reason, 'registration_changed')
  })
})
