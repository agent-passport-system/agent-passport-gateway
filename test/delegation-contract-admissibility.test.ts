// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// GHSA-72cm-hhw9-f66f: the delegation contract helpers refuse the small-order construction.
// No route reaches these helpers today. They are checked so that a later caller inherits the gate.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPair, createDelegation, verify as sdkVerify, verifyReceipt as sdkVerifyReceipt, verifyDelegation as sdkVerifyDelegation } from 'agent-passport-system'
import { DelegationContract } from '../src/gateway/delegation-contracts/index.js'

const IDENTITY = '01' + '00'.repeat(31)
const UNIVERSAL_SIG = IDENTITY + '00'.repeat(32) // R = identity, S = 0

const principal = generateKeyPair()
const agent = generateKeyPair()
function contractWithIdentityOwner() {
  const delegation = createDelegation({ delegatedTo: agent.publicKey, delegatedBy: principal.publicKey, scope: ['data:read'], maxDepth: 1, privateKey: principal.privateKey })
  return DelegationContract.open({ delegation, owners: [{ role: 'business', name: 'B', publicKey: IDENTITY }] })
}

describe('delegation contract helpers refuse the construction', () => {
  it('an owner signature under the identity key is not counted', () => {
    const c = contractWithIdentityOwner()
    const bindingHash = c.bindingHash()
    assert.equal(sdkVerify(bindingHash, UNIVERSAL_SIG, IDENTITY), true) // control
    const sig = { role: 'business', name: 'B', publicKey: IDENTITY, version: 1, bindingHash, signature: UNIVERSAL_SIG, signedAt: new Date().toISOString() } as any
    assert.equal(c.verifyOwnerSignature(sig), false)
  })
  it('bindReceipt refuses an identity agent key or a universal receipt signature', () => {
    const c = contractWithIdentityOwner()
    const delegationId = (c as any)._delegation.delegationId
    const receipt = { receiptId: 'r-1', agentId: 'a', version: '1.1', delegationId, action: { type: 'x', target: 't', scopeUsed: 'data:read' }, signature: UNIVERSAL_SIG } as any
    assert.equal(sdkVerifyReceipt(receipt, IDENTITY).valid, true) // control: the SDK alone would bind it
    assert.throws(() => c.bindReceipt(receipt, IDENTITY), /inadmissible/)
    assert.throws(() => c.bindReceipt(receipt, agent.publicKey), /inadmissible/)
  })
  it('verify() refuses a delegation forged under the identity key, even when every owner signed', () => {
    const owner = generateKeyPair()
    const now = Date.now()
    const forged = {
      delegationId: 'del-forged', delegatedTo: agent.publicKey, delegatedBy: IDENTITY, scope: ['data:read'],
      expiresAt: new Date(now + 3_600_000).toISOString(), maxDepth: 1, currentDepth: 0,
      createdAt: new Date(now - 1000).toISOString(), signature: UNIVERSAL_SIG,
    } as any
    assert.equal(sdkVerifyDelegation(forged).valid, true) // control: the SDK alone accepts it
    const c = DelegationContract.open({ delegation: forged, owners: [{ role: 'business', name: 'B', publicKey: owner.publicKey }] })
    c.signAsOwner({ role: 'business', privateKey: owner.privateKey })
    assert.equal(c.isFullySigned(), true)
    const v = c.verify()
    assert.equal(v.valid, false)
    assert.ok(v.errors.some(e => /inadmissible/.test(e)))
  })
})
