// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// A stored receipt records the key its signature was verified under and that key's generation,
// taken from the verification itself, per signer for bilateral receipts. A later key change does
// not change them. Rows stored before this carry no context and stay unknown.
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import express from 'express'
import type { Server } from 'node:http'
import { generateKeyPair, sign, canonicalize, createBilateralReceipt } from 'agent-passport-system'
import { initDB, getDB } from '../../src/db/schema.js'
import { initGatewayIdentity } from '../../src/gateway/identity.js'
import { gatewayRouter } from '../../src/gateway/enforce.js'

const TENANT = 'tnt_receipt_ctx'
let server: Server
let baseUrl: string
const post = (p: string, b: unknown) => fetch(`${baseUrl}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) })

function register(agentId: string, publicKey: string, generation = 1) {
  getDB().prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, key_generation) VALUES (?, ?, ?, ?, 'active', ?)`)
    .run(`row-${agentId}`, TENANT, agentId, publicKey, generation)
}

before(async () => {
  process.env.BILATERAL_RECEIPTS_ENABLED = '1'
  initDB(':memory:')
  initGatewayIdentity()
  getDB().prepare(`INSERT OR IGNORE INTO tenants (id, name, email) VALUES (?, ?, ?)`).run(TENANT, TENANT, `${TENANT}@test.local`)
  const app = express()
  app.use(express.json())
  app.use((req: any, _res, next) => { req.tenant = { id: TENANT, role: 'user', plan: 'enterprise' }; next() })
  app.use('/api/v1', gatewayRouter)
  await new Promise<void>((resolve) => { server = app.listen(0, () => { const a = server.address(); baseUrl = `http://127.0.0.1:${typeof a === 'object' && a ? a.port : 0}/api/v1`; resolve() }) })
})
after(() => server?.close())

describe('single-signer receipts', () => {
  it('records the verifying key and generation, and a later rotation does not change them', async () => {
    const kp = generateKeyPair()
    register('signer', kp.publicKey, 3)
    const receipt = { receiptId: 'rcpt-ctx-1', version: '1.1', agentId: 'signer', action: { type: 'read', target: 't', scopeUsed: 'data:read' }, result: { status: 'success', summary: 'ok' }, delegationChain: [kp.publicKey] }
    const r = await post('/receipt', { agent_id: 'signer', signature: sign(canonicalize(receipt), kp.privateKey), payload: receipt })
    const body = await r.json() as any
    assert.equal(r.status, 201, JSON.stringify(body))
    const next = generateKeyPair()
    getDB().prepare(`UPDATE agents SET public_key = ?, key_generation = 4 WHERE tenant_id = ? AND agent_id = 'signer'`).run(next.publicKey, TENANT)
    const row = getDB().prepare(`SELECT verified_public_key, verified_key_generation FROM receipts WHERE id = ?`).get(body.receipt_id) as any
    assert.deepEqual(row, { verified_public_key: kp.publicKey, verified_key_generation: 3 })
  })

  it('a row stored without context stays unknown', () => {
    getDB().prepare(`INSERT INTO receipts (id, tenant_id, agent_id, action_type, verdict, execution_result, signature, payload) VALUES ('legacy', ?, 'signer', '', '', '', 'sig', '{}')`).run(TENANT)
    const row = getDB().prepare(`SELECT verified_public_key, verified_key_generation FROM receipts WHERE id = 'legacy'`).get() as any
    assert.deepEqual(row, { verified_public_key: null, verified_key_generation: null })
  })
})

describe('bilateral receipts', () => {
  const requester = generateKeyPair()
  const server_ = generateKeyPair()
  before(() => {
    register('req-agent', requester.publicKey, 2)
    register('srv-agent', server_.publicKey, 5)
  })
  const mint = (receiptId: string) => createBilateralReceipt({
    requestingAgentId: 'req-agent', servingAgentId: 'srv-agent',
    outcome: { toolName: 't', requestHash: receiptId, responseHash: 'rs', status: 'success', summary: 'ok' },
    requestedAt: '2026-06-01T00:00:00.000Z', completedAt: '2026-06-01T00:00:01.000Z',
    requestingAgentPrivateKey: requester.privateKey, servingAgentPrivateKey: server_.privateKey,
    aud: { profile: 'aps:audience-binding:v1', recipients: [`aps-tenant:${TENANT}`] },
  })
  const context = (receiptId: string) => getDB().prepare(`SELECT requesting_verified_public_key AS rk, requesting_verified_key_generation AS rg,
    serving_verified_public_key AS sk, serving_verified_key_generation AS sg FROM bilateral_receipts WHERE tenant_id = ? AND receipt_id = ?`).get(TENANT, receiptId) as any

  it('records each side that verified, with its own key and generation', async () => {
    const receipt = mint('b-both')
    const r = await post('/receipts/bilateral', { receipt })
    assert.equal(r.status, 201, await r.text())
    assert.deepEqual(context(String(receipt.receiptId)), { rk: requester.publicKey, rg: 2, sk: server_.publicKey, sg: 5 })
  })

  it('a side with no valid signature has no context', async () => {
    const receipt = { ...mint('b-one'), servingAgentSignature: '' }
    const r = await post('/receipts/bilateral', { receipt })
    assert.equal(r.status, 201, await r.text())
    assert.deepEqual(context(String(receipt.receiptId)), { rk: requester.publicKey, rg: 2, sk: null, sg: null })
  })
})
