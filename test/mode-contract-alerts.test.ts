// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// A permit the enforcement mode blocks is not debited, so it must not send a spend alert
// that reports the request's cost as spent. The email queue is read from a temp file and
// no outbound provider is configured, so nothing leaves the process.
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { existsSync, readFileSync, unlinkSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import type { Server } from 'node:http'

const queuePath = join(tmpdir(), `mode-contract-alerts-${randomUUID()}.jsonl`)
let dbPath: string
let server: Server
let baseUrl: string
let getDB: () => any
let createTenant: (o: { name: string; email: string }) => { tenant: any; apiKey: string }
let setMode: (o: { tenantId: string; mode: string }) => void

before(async () => {
  process.env.EMAIL_QUEUE_PATH = queuePath
  for (const k of ['RESEND_API_KEY', 'SMTP_HOST', 'SMTP_USER', 'SMTP_PASS']) delete process.env[k]
  const schema = await import('../src/db/schema.js')
  const identity = await import('../src/gateway/identity.js')
  const auth = await import('../src/auth/api-keys.js')
  const enforce = await import('../src/gateway/enforce.js')
  const modes = await import('../src/gateway/simulation/mode-config.js')
  const express = (await import('express')).default
  getDB = schema.getDB
  createTenant = auth.createTenant as any
  setMode = modes.setMode as any
  dbPath = join(tmpdir(), `mode-contract-alerts-${randomUUID()}.db`)
  schema.initDB(dbPath)
  identity.initGatewayIdentity()
  const app = express()
  app.use(express.json())
  app.use('/api/v1', auth.authMiddleware, enforce.gatewayRouter)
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
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`, queuePath]) { try { unlinkSync(f) } catch {} }
})

// root --d--> agent, budget 10 with 7 already spent, so a cost of 2 crosses the 80% alert line.
function setup(name: string, scope: string) {
  const email = `${name}-${randomUUID()}@test.local`
  const { tenant, apiKey } = createTenant({ name, email })
  const root = `root-${randomUUID()}`
  const agent = `agent-${randomUUID()}`
  const db = getDB()
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, is_root) VALUES (?, ?, ?, ?, 'active', 1)`).run(randomUUID(), tenant.id, root, `pk-${root}`)
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, 'active')`).run(randomUUID(), tenant.id, agent, `pk-${agent}`)
  db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status, spend_limit, spend_used) VALUES (?, ?, ?, ?, ?, 'active', 10, 7)`)
    .run(`d-${randomUUID()}`, tenant.id, root, agent, scope)
  return { tenant, apiKey, agent, email }
}

async function evaluate(apiKey: string, body: Record<string, unknown>) {
  const r = await fetch(`${baseUrl}/api/v1/evaluate`, {
    method: 'POST',
    headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  return r.json() as Promise<any>
}

const queuedFor = (to: string) => !existsSync(queuePath) ? 0 :
  readFileSync(queuePath, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)).filter(e => e.to === to).length

describe('mode contract: spend alerts follow the debit', () => {
  it('a permit the mode blocks sends no spend alert', async () => {
    const { tenant, apiKey, agent, email } = setup('mca-blocked', 'delete:files')
    setMode({ tenantId: tenant.id, mode: 'emergency' })
    const r = await evaluate(apiKey, { agent_id: agent, action_type: 'read:files', scope_required: 'delete:files', estimated_cost: 2 })
    assert.equal(r.verdict, 'permit', JSON.stringify(r))
    assert.equal(r.effective_verdict, 'deny')
    assert.equal(queuedFor(email), 0)
  })

  it('a debited permit that crosses the alert line queues one alert (control)', async () => {
    const { tenant, apiKey, agent, email } = setup('mca-debited', 'data:read')
    setMode({ tenantId: tenant.id, mode: 'emergency' })
    const r = await evaluate(apiKey, { agent_id: agent, action_type: 'data:read', scope_required: 'data:read', estimated_cost: 2 })
    assert.equal(r.effective_verdict, 'permit', JSON.stringify(r))
    assert.equal(queuedFor(email), 1)
  })
})
