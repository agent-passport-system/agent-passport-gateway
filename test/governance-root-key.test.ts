// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// The governance root private key must not be derivable from public data.
// An earlier version used sha256('gc2-governance-root:' + gateway public key),
// so anyone with the JWKS could compute it. It is now random per process.

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { publicKeyFromPrivate } from 'agent-passport-system'
import { initDB } from '../src/db/schema.js'
import { initGatewayIdentity, getGatewayIdentity } from '../src/gateway/identity.js'
import { ensureGovernanceRoot, getAutomationDelegation, _resetGovernanceForTest } from '../src/gateway/automations/governance-delegation.js'

before(() => {
  initDB(':memory:')
  initGatewayIdentity()
})

describe('governance root key', () => {
  it('differs from the value derived from the gateway public key', async () => {
    _resetGovernanceForTest()
    const root = await ensureGovernanceRoot()
    assert.ok(root, 'governance root created')
    const derivedPriv = createHash('sha256')
      .update('gc2-governance-root:' + getGatewayIdentity().publicKeyHex)
      .digest('hex')
    const derivedPub = publicKeyFromPrivate(derivedPriv)
    assert.match(root!.raw.delegatedBy, /^[0-9a-f]{64}$/)
    assert.notEqual(root!.raw.delegatedBy, derivedPub)
  })

  it('is fresh after a reset (random, not a function of the identity) and still anchors sub-delegations', async () => {
    _resetGovernanceForTest()
    const a = (await ensureGovernanceRoot())!.raw.delegatedBy
    _resetGovernanceForTest()
    const b = (await ensureGovernanceRoot())!.raw.delegatedBy
    assert.notEqual(a, b)
    const del = await getAutomationDelegation('alert_routing')
    assert.ok(del, 'sub-delegation still created and verified under the random root')
  })
})
