// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// GHSA-72cm-hhw9-f66f mitigation tests.
//
// The pinned SDK (agent-passport-system 3.3.1) verify() accepts a small-order
// Ed25519 public key. With the Edwards identity as the key, R = the identity
// encoding and S = 0, one signature verifies for every message. These tests
// show the construction is live in the pinned SDK (control), that the vendored
// admissibility check refuses it, that every key registration path refuses a
// small-order key, and that every verify path the server reaches refuses an
// artifact signed under the construction, including keys that were stored
// before the registration gate existed. The delegation contract helpers, which
// no route reaches today, are covered in delegation-contract-admissibility.test.ts.

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import express from 'express'
import type { Server } from 'node:http'
import {
  generateKeyPair, sign as edSign, verify as sdkVerify, canonicalize, verifyReceipt as sdkVerifyReceipt,
  verifyBilateralReceipt as sdkVerifyBilateral,
} from 'agent-passport-system'
import { initDB, getDB } from '../src/db/schema.js'
import { initGatewayIdentity } from '../src/gateway/identity.js'
import { gatewayRouter } from '../src/gateway/enforce.js'
import { approvalRouter } from '../src/gateway/approval/index.js'
import { setApprovalConnectorRouter } from '../src/gateway/approval/connector.js'
import { registerApprover } from '../src/gateway/approval/approvers.js'
import { approvalCommitment, verifyApproverSignature } from '../src/gateway/approval/commitment.js'
import { getRequest, insertSignature, initApprovalTables } from '../src/gateway/approval/store.js'
import {
  isAdmissiblePoint, isAdmissibleKeyMaterial, isAdmissiblePublicKeyHex, isAdmissibleKeyMaterialHex,
  refusesRegisteredKey,
} from '../src/gateway/ed25519-admissibility.js'
import { evaluateDisposition, RAPV0_TAG, canonicalizeJCS, type RegulatedReceipt, type RegulatedContext } from '../src/gateway/regulated-action/disposition.js'
import { verifySinkOffline } from '../src/gateway/sink-verify/verifier.js'
import { verifyBundle } from '../src/gateway/audit-bundles/verify.js'
import { GovernanceHook } from '../src/sdk-migrated/governance-hook.js'
import { verifyIntentCard } from '../src/sdk-migrated/core/intent-network.js'
import { DIDCache, verifyEntityChainCached } from '../src/sdk-migrated/core/did-cache.js'
import { activateDuePlannedRotation, registerKeyRotation, keyRotationMessage } from '../src/gateway/key-rotation.js'

// The identity construction from the advisory.
const IDENTITY = '01' + '00'.repeat(31)
const UNIVERSAL_SIG = IDENTITY + '00'.repeat(32) // R = identity, S = 0

// The eight small-order points of edwards25519 in canonical encoding.
const SMALL_ORDER_CANONICAL = [
  '0100000000000000000000000000000000000000000000000000000000000000', // order 1 (identity)
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // order 2
  '0000000000000000000000000000000000000000000000000000000000000000', // order 4
  '0000000000000000000000000000000000000000000000000000000000000080', // order 4
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', // order 8
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85', // order 8
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', // order 8
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa', // order 8
]
// Non-canonical encodings of small-order points (y not reduced mod p, or sign bit on x = 0).
const NON_CANONICAL = [
  '0100000000000000000000000000000000000000000000000000000000000080', // identity, sign bit set
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = p + 1 (identity)
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // y = p (decodes to y = 0)
]

const hex = (h: string) => Uint8Array.from(Buffer.from(h, 'hex'))

describe('control: the construction is live in the pinned SDK', () => {
  it('SDK 3.3.1 verify accepts the identity construction for arbitrary messages', () => {
    for (const m of ['a', 'b', 'transfer 1,000,000 to attacker', canonicalize({ x: 1 })]) {
      assert.equal(sdkVerify(m, UNIVERSAL_SIG, IDENTITY), true, m)
    }
  })
})

describe('vendored admissibility check', () => {
  it('refuses every small-order point and every listed non-canonical encoding', () => {
    for (const p of [...SMALL_ORDER_CANONICAL, ...NON_CANONICAL]) {
      assert.equal(isAdmissiblePoint(hex(p)), false, p)
      assert.equal(isAdmissiblePublicKeyHex(p), false, p)
    }
  })

  it('refuses bytes that are not a curve point and wrong lengths', () => {
    // y = 2 is not on the curve for either sign.
    assert.equal(isAdmissiblePoint(hex('02' + '00'.repeat(31))), false)
    assert.equal(isAdmissiblePublicKeyHex('ab'.repeat(31)), false)
    assert.equal(isAdmissiblePublicKeyHex('zz'.repeat(32)), false)
    assert.equal(isAdmissiblePublicKeyHex(undefined), false)
    assert.equal(isAdmissibleKeyMaterialHex(IDENTITY, 'ab'), false)
  })

  it('accepts 128 ordinary generated keys and their real signatures', () => {
    for (let i = 0; i < 128; i++) {
      const kp = generateKeyPair()
      const sig = edSign(`m${i}`, kp.privateKey)
      assert.equal(isAdmissiblePublicKeyHex(kp.publicKey), true, kp.publicKey)
      assert.equal(isAdmissibleKeyMaterialHex(kp.publicKey, sig), true, kp.publicKey)
      assert.equal(isAdmissibleKeyMaterial(hex(kp.publicKey), hex(sig)), true)
    }
  })

  it('refuses an honest key paired with a small-order R', () => {
    const kp = generateKeyPair()
    assert.equal(isAdmissibleKeyMaterialHex(kp.publicKey, IDENTITY + '00'.repeat(32)), false)
  })

  it('registration gate: refuses 64-hex inadmissible keys and non-strings, leaves other strings alone', () => {
    assert.equal(refusesRegisteredKey(IDENTITY), true)
    assert.equal(refusesRegisteredKey(IDENTITY.toUpperCase()), true)
    for (const p of SMALL_ORDER_CANONICAL) assert.equal(refusesRegisteredKey(p), true, p)
    assert.equal(refusesRegisteredKey(generateKeyPair().publicKey), false)
    assert.equal(refusesRegisteredKey(123 as unknown), true)
    // Not 64 hex: the SDK verify rejects it on length, so it cannot carry the flaw.
    assert.equal(refusesRegisteredKey('pk-test'), false)
  })
})

// ── HTTP routes: registration and verify ──

const TENANT = 'tnt_adm'
const AGENT_KP = generateKeyPair()
let server: Server
let baseUrl: string

async function call(method: string, path: string, body?: unknown) {
  const r = await fetch(`${baseUrl}${path}`, {
    method, headers: { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  let json: any = null
  try { json = await r.json() } catch { json = null }
  return { status: r.status, json }
}

// A key stored before the registration gate existed: written straight to the table.
function legacyAgent(agentId: string, publicKey: string) {
  getDB().prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, 'active')`)
    .run(`row-${agentId}`, TENANT, agentId, publicKey)
}

before(async () => {
  process.env.BILATERAL_RECEIPTS_ENABLED = '1'
  initDB(':memory:')
  initGatewayIdentity()
  initApprovalTables()
  setApprovalConnectorRouter({
    async route(channel) {
      return { channel, sent: false, queued: true, transport: 'email_interim', routedAt: new Date().toISOString() }
    },
  })
  const db = getDB()
  db.prepare(`INSERT OR IGNORE INTO tenants (id, name, email) VALUES (?, ?, ?)`).run(TENANT, 'adm', 'adm@test.local')
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, entity_id) VALUES (?, ?, ?, ?, 'active', ?)`)
    .run('row-agent-honest', TENANT, 'agent-honest', AGENT_KP.publicKey, 'owner-1')
  const app = express()
  app.use(express.json())
  app.use((req: any, _res, next) => { req.tenant = { id: TENANT, role: 'user', plan: 'enterprise', key_class: 'runtime', key_id: 'key-1' }; next() })
  app.use('/api/v1', gatewayRouter)
  app.use('/api/v1', approvalRouter)
  await new Promise<void>((r) => {
    server = app.listen(0, '127.0.0.1', () => {
      const a = server.address() as any
      baseUrl = `http://127.0.0.1:${a.port}/api/v1`
      r()
    })
  })
})
after(() => { server?.close() })

describe('registration refuses a small-order key', () => {
  it('POST /agents refuses the identity key and every small-order point', async () => {
    let i = 0
    for (const p of [...SMALL_ORDER_CANONICAL, ...NON_CANONICAL]) {
      const r = await call('POST', '/agents', { agent_id: `bad-${i++}`, public_key: p })
      assert.equal(r.status, 400, p)
      assert.equal(r.json.code, 'public_key_inadmissible')
    }
    const stored = getDB().prepare(`SELECT COUNT(*) c FROM agents WHERE agent_id LIKE 'bad-%'`).get() as any
    assert.equal(stored.c, 0)
  })

  it('POST /agents still accepts an ordinary key (positive control)', async () => {
    const r = await call('POST', '/agents', { agent_id: 'good-1', public_key: generateKeyPair().publicKey })
    assert.equal(r.status, 201, JSON.stringify(r.json))
  })

  it('registerApprover refuses the identity key', () => {
    // Own tenant, so a regression here cannot leave an identity-key approver that later tests trip on.
    assert.throws(() => registerApprover({
      tenantId: 'tnt_adm_registry', approverId: 'appr-bad', publicKey: IDENTITY, authority: ['payments:*'],
      principalId: 'p-bad', registeredBy: 'test',
    }), /not an admissible/)
  })
})

describe('POST /api/v1/receipt refuses the construction', () => {
  it('rejects a universal signature under a legacy identity key, and stores nothing', async () => {
    legacyAgent('legacy-receipt', IDENTITY)
    const payload = { agentId: 'legacy-receipt', action: { type: 'payments:refund' }, version: '1.1' }
    // Control: the pinned SDK alone would accept this receipt.
    assert.equal(sdkVerify(canonicalize(payload), UNIVERSAL_SIG, IDENTITY), true)
    const r = await call('POST', '/receipt', { agent_id: 'legacy-receipt', signature: UNIVERSAL_SIG, payload })
    assert.equal(r.status, 400)
    const c = getDB().prepare(`SELECT COUNT(*) c FROM receipts WHERE agent_id = 'legacy-receipt'`).get() as any
    assert.equal(c.c, 0)
  })

  it('rejects a small-order R under an honest key', async () => {
    const payload = { agentId: 'agent-honest', action: { type: 'x' } }
    const r = await call('POST', '/receipt', { agent_id: 'agent-honest', signature: UNIVERSAL_SIG, payload })
    assert.equal(r.status, 400)
  })

  it('accepts a real signature under an honest key (positive control)', async () => {
    const payload = { agentId: 'agent-honest', action: { type: 'x' } }
    const r = await call('POST', '/receipt', { agent_id: 'agent-honest', signature: edSign(canonicalize(payload), AGENT_KP.privateKey), payload })
    assert.equal(r.status, 201, JSON.stringify(r.json))
  })
})

describe('POST /api/v1/receipts/bilateral refuses the construction', () => {
  it('rejects a universal signature from a side whose legacy key is the identity', async () => {
    legacyAgent('legacy-bilat', IDENTITY)
    const serving = generateKeyPair()
    legacyAgent('serving-bilat', serving.publicKey)
    const body = {
      receiptId: 'blr-adm-1', requestingAgentId: 'legacy-bilat', servingAgentId: 'serving-bilat',
      requestedAt: '2026-11-24T10:00:00.000Z', agreedAt: '2026-11-24T10:00:01.000Z', completedAt: '2026-11-24T10:00:02.000Z',
      outcome: 'ok', aud: `aps-tenant:${TENANT}`,
    }
    const receipt = { ...body, requestingAgentSignature: UNIVERSAL_SIG, servingAgentSignature: edSign(canonicalize(body), serving.privateKey) }
    // Control: the pinned SDK alone reports the requesting side valid.
    assert.equal(sdkVerifyBilateral(receipt as any, IDENTITY, serving.publicKey).requestingAgentSignatureValid, true)
    const r = await call('POST', '/receipts/bilateral', { receipt })
    assert.equal(r.status, 400, JSON.stringify(r.json))
    const c = getDB().prepare(`SELECT COUNT(*) c FROM bilateral_receipts WHERE receipt_id = 'blr-adm-1'`).get() as any
    assert.equal(c.c, 0)
  })
})

describe('POST /api/v1/key-rotation and planned activation refuse the construction', () => {
  // Activation runs only through activateDuePlannedRotation (the authenticated
  // /api/v1/key-rotation/activate route), never through the public trust read.
  // The row is signed under the old key, so the only reason left to refuse it is the new key.
  function plannedRotation(agentId: string, oldKp: { publicKey: string; privateKey: string }, newKey: string) {
    const db = getDB()
    legacyAgent(agentId, oldKp.publicKey)
    const activationTime = new Date(Date.now() - 60_000).toISOString()
    const f = { tenant_id: TENANT, agent_id: agentId, old_key: oldKp.publicKey, new_key: newKey, mode: 'planned' as const, activation_time: activationTime }
    const a = { key_generation: 1, authorization_expires_at: new Date(Date.now() + 3_600_000).toISOString() }
    const sig = edSign(keyRotationMessage(f, a), oldKp.privateKey)
    // Through the real admission path. A small-order new_key is refused there, so
    // for that case also store a row directly, as a row from before the gate would be.
    const admitted = registerKeyRotation(db, { tenantId: TENANT, keyClass: 'runtime', keyId: null },
      { agent_id: agentId, old_key: oldKp.publicKey, new_key: newKey, mode: 'planned', activation_time: activationTime, ...a, rotation_signature: sig })
    if (admitted.status !== 200) {
      db.prepare(`INSERT INTO key_rotations (tenant_id, agent_id, old_key, new_key, mode, announced_at, activation_time, state, rotation_signature)
                  VALUES (?, ?, ?, ?, 'planned', ?, ?, 'announced', ?)`)
        .run(TENANT, agentId, oldKp.publicKey, newKey, new Date(Date.now() - 120_000).toISOString(), activationTime, sig)
    }
    activateDuePlannedRotation(db, TENANT, agentId)
    return (db.prepare(`SELECT public_key FROM agents WHERE tenant_id = ? AND agent_id = ?`).get(TENANT, agentId) as any).public_key
  }

  it('a planned rotation to the identity key, stored before the gate, is never activated', () => {
    assert.equal(plannedRotation('rot-agent', AGENT_KP, IDENTITY), AGENT_KP.publicKey)
  })

  it('a planned rotation to an ordinary key still activates (positive control)', () => {
    const next = generateKeyPair().publicKey
    assert.equal(plannedRotation('rot-agent-ok', generateKeyPair(), next), next)
  })
})

describe('approval /sign and /decide refuse the construction', () => {
  function legacyApprover(id: string, publicKey: string) {
    getDB().prepare(`INSERT INTO approval_approvers (tenant_id, approver_id, public_key, authority, principal_id, key_class, status, registered_by, created_at)
                     VALUES (?, ?, ?, ?, ?, 'approver', 'active', 'legacy', ?)`)
      .run(TENANT, id, publicKey, JSON.stringify(['payments:*']), `principal-${id}`, new Date().toISOString())
  }
  async function openRequest(subject: string) {
    const r = await call('POST', '/approvals', {
      action_class: 'payments:transfer', subject, agent_id: 'agent-honest', requested_by: 'req-1',
      requested_scope: ['payments:transfer:max=100'],
    })
    assert.equal(r.status, 201, JSON.stringify(r.json))
    return r.json.id as string
  }

  it('verifyApproverSignature refuses the universal signature under the identity key', () => {
    const c = approvalCommitment({
      tenant_id: 't', id: 'r', agent_id: 'a', subject: 's', subject_type: 'agent', action_class: 'payments:transfer',
      requested_scope: '[]', risk_tier: 'high', expires_at: '2026-12-01T00:00:00.000Z',
    } as any)
    assert.equal(sdkVerify(c.message, UNIVERSAL_SIG, IDENTITY), true) // control
    assert.equal(verifyApproverSignature(c, UNIVERSAL_SIG, IDENTITY), false)
  })

  it('/sign rejects the universal signature from a legacy identity-key approver', async () => {
    legacyApprover('appr-legacy', IDENTITY)
    const id = await openRequest('inv-adm-1')
    const r = await call('POST', `/approvals/${id}/sign`, { approver_id: 'appr-legacy', reason: 'looks fine', signature: UNIVERSAL_SIG })
    assert.equal(r.status, 403, JSON.stringify(r.json))
    assert.equal(r.json.code, 'approver_signature_invalid')
  })

  it('/decide does not count a stored universal signature as approver evidence', async () => {
    // Same legacy approver as above (approval_approvers has UNIQUE (tenant_id, public_key)).
    const id = await openRequest('inv-adm-2')
    insertSignature({
      tenantId: TENANT, requestId: id, approverId: 'appr-legacy', approverPublicKey: IDENTITY,
      keyClass: 'approver', reason: 'pre-gate row', signature: UNIVERSAL_SIG,
    })
    const r = await call('POST', `/approvals/${id}/decide`, { verdict: 'approved', reason: 'approve it', decided_by: 'op' })
    assert.equal(r.status, 409, JSON.stringify(r.json))
    assert.equal(r.json.code, 'approver_evidence_invalid')
    assert.equal(getRequest(TENANT, id)!.status, 'pending')
  })
})

// ── Library verifiers (not mounted on a production route today) ──

describe('library verify paths refuse the construction', () => {
  it('regulated-action disposition: an actor signature under the identity key is void', () => {
    const receipt = {
      profile: 'rapv0', receipt_id: 'ra-1', action_class: 'financial_movement',
      actor_signature: { key_id: 'evil-key', sig: UNIVERSAL_SIG },
    } as unknown as RegulatedReceipt
    const ctx = {
      idp_keyset: {}, registered_resource_keys: {}, registered_log_roots: {},
      operator_domain_registry: { 'evil-key': { publicKey: IDENTITY, identity: 'op-1' } },
      operator_identity_id: 'op-1', gateway_key_id: 'evil-key', reserved_ts: 1, submitted_ts: 2,
      max_authority_execution_window_ms: 1000, anchor_orders_intent_before_resource: true,
    } as unknown as RegulatedContext
    const payload = `${RAPV0_TAG.actor}.${canonicalizeJCS({ profile: 'rapv0', receipt_id: 'ra-1', action_class: 'financial_movement', key_id: 'evil-key' })}`
    assert.equal(sdkVerify(payload, UNIVERSAL_SIG, IDENTITY), true) // control
    const res = evaluateDisposition(receipt, ctx)
    assert.equal(res.disposition, 'void')
    assert.ok(res.missing_evidence.includes('crypto'))
  })

  it('sink-verify: a receipt under the identity key is rejected', async () => {
    const receipt = { receiptId: 'r-sink', agentId: 'a', version: '1.1', action: { type: 'x', scopeUsed: 'data:read' }, signature: UNIVERSAL_SIG } as any
    assert.equal(sdkVerifyReceipt(receipt, IDENTITY).valid, true) // control
    const v = await verifySinkOffline(receipt, { agentPublicKey: IDENTITY } as any)
    assert.equal(v.verdict, 'reject')
    assert.equal(v.signature_valid, false)
  })

  it('governance-hook verifyReceipt refuses the universal signature', () => {
    const hook = new GovernanceHook({ agentId: 'a', agentPublicKey: IDENTITY, agentPrivateKey: '00'.repeat(32), delegationId: 'd', allowedScopes: [] })
    assert.equal(hook.verifyReceipt({ id: 'x', signature: UNIVERSAL_SIG } as any), false)
  })

  it('intent-network verifyIntentCard refuses a card carrying the identity key', () => {
    assert.equal(verifyIntentCard({ cardId: 'c', publicKey: IDENTITY, signature: UNIVERSAL_SIG } as any), false)
  })

  it('audit-bundle verifyBundle refuses the identity key for the JWS', () => {
    const manifest = { hashManifest: { leaves: [], merkleRoot: '' } }
    const header = Buffer.from(JSON.stringify({ alg: 'EdDSA' })).toString('base64url')
    const pl = Buffer.from(JSON.stringify({ manifestHash: 'h' })).toString('base64url')
    const sigB64 = Buffer.from(UNIVERSAL_SIG, 'hex').toString('base64url')
    // Control: Node crypto.verify alone accepts this JWS under the identity key.
    const key = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(IDENTITY, 'hex')]), format: 'der', type: 'spki' })
    assert.equal(crypto.verify(null, Buffer.from(`${header}.${pl}`), key, Buffer.from(UNIVERSAL_SIG, 'hex')), true)
    const res = verifyBundle({ manifest, manifestHash: 'h', signature: `${header}.${pl}.${sigB64}` } as any, IDENTITY)
    assert.equal(res.signatureValid, false)
  })

  it('did-cache: a cached identity key is never returned as verified', async () => {
    const cache = new DIDCache()
    cache.put('did:key:zInvalidForLiveResolution', IDENTITY)
    const res = await verifyEntityChainCached('did:key:zInvalidForLiveResolution', async () => ({ status: 'active' } as any), { entityId: 'e', cache })
    assert.equal(res.verified, false)
  })
})
