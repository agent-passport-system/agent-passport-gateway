// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// A payment incident freezes a wallet with its own hold. The tenant's wallet unfreeze lifts only the
// operator hold, so it never lifts an incident, and a restore thaw never does either.
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { initDB, getDB } from '../src/db/schema.js'
import { initLineageTables } from '../src/gateway/lineage.js'
import { initGatewayIdentity } from '../src/gateway/identity.js'
import { createTenant } from '../src/auth/api-keys.js'
import { panicFreeze, proposeThaw, addThawApproval, finalizeThaw, initFreezeTables } from '../src/gateway/revocation/freeze.js'
import { AgentWalletService } from '../src/payment-rails/wallet.js'
import { placeWalletHoldForWallet, activeWalletHolds } from '../src/payment-rails/wallet-holds.js'

let T = ''
const service = new AgentWalletService({ localWallet: {} as any })
before(() => {
  initDB(':memory:'); initLineageTables(); initGatewayIdentity(); initFreezeTables()
  T = createTenant({ name: 'incident-holds', email: `incident-${randomUUID()}@test.local` }).tenant.id
})
function agent(name: string) {
  getDB().prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, 'active')`).run(randomUUID(), T, name, `pk-${name}`)
  getDB().prepare(`INSERT INTO agent_wallets (id, tenant_id, agent_id, nano_address, wallet_index, status) VALUES (?, ?, ?, ?, 0, 'active')`).run(`w-${name}`, T, name, `nano_${name}`)
}
const status = (name: string) => (getDB().prepare(`SELECT status FROM agent_wallets WHERE id = ?`).get(`w-${name}`) as any).status
const holds = (name: string) => activeWalletHolds(getDB(), T, name).map(h => h.kind).sort()

describe('incident holds on the wallet lifecycle', () => {
  it('the tenant unfreeze does not lift an incident hold, before or after an operator hold', () => {
    agent('inc-a')
    assert.equal(placeWalletHoldForWallet(getDB(), 'w-inc-a', 'incident', 'incident:op-1'), true)
    service.freezeWallet(T, 'inc-a')
    assert.deepEqual(service.unfreezeWallet(T, 'inc-a'), { result: 'still_held', holds: ['incident'] })
    assert.equal(status('inc-a'), 'frozen')
  })
  it('a restore thaw does not lift an incident hold', () => {
    agent('inc-b')
    panicFreeze({ tenantId: T, agentId: 'inc-b', mode: 'read_only', frozenBy: 'admin-a' })
    placeWalletHoldForWallet(getDB(), 'w-inc-b', 'incident', 'incident:op-2')
    const thaw = proposeThaw({ tenantId: T, agentId: 'inc-b', kind: 'restore', requiredQuorum: 2, proposedBy: 'admin-a' })
    addThawApproval({ thawId: thaw.thawId, signer: 'admin-a' }); addThawApproval({ thawId: thaw.thawId, signer: 'admin-b' })
    finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' })
    assert.equal(status('inc-b'), 'frozen'); assert.deepEqual(holds('inc-b'), ['incident'])
  })
})
