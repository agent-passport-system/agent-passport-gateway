// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// Freeze and thaw lifecycle for 0.5.3:
//   - A panic freeze is one transaction. A failure leaves no epoch bump, status change, wallet hold
//     or freeze record, and emits nothing.
//   - A thaw that fails after its epoch bump rolls the bump back and emits nothing.
//   - A destroy resolves an existing revocation. It never completes for an agent that is not revoked.
//   - A restore resolves the freeze it is bound to and the earlier ones it supersedes. It lifts a
//     wallet hold only if one of those freezes set it. An operator's wallet hold stays.
//   - Freezes are ordered by the epoch each one set, not by insertion order.
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { initDB, getDB } from '../src/db/schema.js'
import { initLineageTables } from '../src/gateway/lineage.js'
import { initGatewayIdentity } from '../src/gateway/identity.js'
import { getEventBus } from '../src/gateway/events.js'
import { getCurrentEpoch } from '../src/gateway/revocation/epochs.js'
import { panicFreeze, proposeThaw, addThawApproval, finalizeThaw, getThaw, initFreezeTables } from '../src/gateway/revocation/freeze.js'
import { AgentWalletService } from '../src/payment-rails/wallet.js'
import { activeWalletHolds } from '../src/payment-rails/wallet-holds.js'
import { createTenant } from '../src/auth/api-keys.js'

let TENANT = ''
const events: string[] = []
const onEvent = (e: any) => { events.push(e.type) }

before(() => {
  initDB(':memory:')
  initLineageTables()
  initGatewayIdentity()
  initFreezeTables()
  TENANT = createTenant({ name: 'freeze-lifecycle', email: 'freeze-lifecycle@test.local' }).tenant.id
  getEventBus().subscribe(TENANT, onEvent)
})
after(() => { getEventBus().unsubscribe(TENANT, onEvent) })

function agentWithWallet(agentId: string, status = 'active') {
  const db = getDB()
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, ?)`)
    .run(`id-${agentId}`, TENANT, agentId, `pk-${agentId}`, status)
  db.prepare(`INSERT INTO agent_wallets (id, tenant_id, agent_id, nano_address, wallet_index, status) VALUES (?, ?, ?, ?, 0, 'active')`)
    .run(`w-${agentId}`, TENANT, agentId, `nano_${agentId}`)
}
const status = (agentId: string) =>
  (getDB().prepare(`SELECT status FROM agents WHERE tenant_id = ? AND agent_id = ?`).get(TENANT, agentId) as any).status
// The wallet's status and its active holds, as kind or kind:source for a panic freeze.
const wallet = (agentId: string) => ({
  status: (getDB().prepare(`SELECT status FROM agent_wallets WHERE tenant_id = ? AND agent_id = ?`).get(TENANT, agentId) as any).status,
  holds: activeWalletHolds(getDB(), TENANT, agentId).map(h => h.source_id ? `${h.kind}:${h.source_id}` : h.kind),
})
const activeFreezes = (agentId: string) =>
  (getDB().prepare(`SELECT COUNT(*) AS c FROM agent_freezes WHERE tenant_id = ? AND agent_id = ? AND active = 1`).get(TENANT, agentId) as any).c
const epoch = (agentId: string) => getCurrentEpoch(TENANT, 'agent', agentId)

function approvedThaw(agentId: string, kind: 'restore' | 'destroy') {
  const thaw = proposeThaw({ tenantId: TENANT, agentId, kind, requiredQuorum: kind === 'destroy' ? 3 : 2, proposedBy: 'admin-a' })
  for (const signer of kind === 'destroy' ? ['admin-a', 'admin-b', 'admin-c'] : ['admin-a', 'admin-b']) addThawApproval({ thawId: thaw.thawId, signer })
  return thaw
}

function withTrigger<T>(sql: string, name: string, fn: () => T): T {
  getDB().exec(sql)
  try { return fn() } finally { getDB().exec(`DROP TRIGGER IF EXISTS ${name}`) }
}

describe('panic freeze is one transaction', () => {
  it('a failure writing the freeze record leaves nothing behind and emits nothing', () => {
    agentWithWallet('pf-fail')
    const epochBefore = epoch('pf-fail')
    events.length = 0
    assert.throws(() => withTrigger(
      `CREATE TRIGGER fail_freeze_insert BEFORE INSERT ON agent_freezes BEGIN SELECT RAISE(ABORT, 'injected'); END`,
      'fail_freeze_insert',
      () => panicFreeze({ tenantId: TENANT, agentId: 'pf-fail', mode: 'read_only', frozenBy: 'admin-a' })), /injected/)
    assert.equal(epoch('pf-fail'), epochBefore)
    assert.equal(status('pf-fail'), 'active')
    assert.deepEqual(wallet('pf-fail'), { status: 'active', holds: [] })
    assert.equal(activeFreezes('pf-fail'), 0)
    assert.deepEqual(events, [])
  })

  it('a committed freeze tags the wallet hold and emits the bump and the freeze after the commit', () => {
    agentWithWallet('pf-ok')
    events.length = 0
    const record = panicFreeze({ tenantId: TENANT, agentId: 'pf-ok', mode: 'read_only', frozenBy: 'admin-a' })
    assert.equal(status('pf-ok'), 'frozen')
    assert.deepEqual(wallet('pf-ok'), { status: 'frozen', holds: [`panic_freeze:${record.freezeId}`] })
    assert.equal(record.epochAfterFreeze, epoch('pf-ok'))
    assert.deepEqual(events, ['epoch_bump', 'panic_freeze'])
  })
})

describe('a thaw that fails after its epoch bump rolls everything back', () => {
  it('nothing persists and nothing is emitted, and a retry completes once', () => {
    agentWithWallet('rb')
    panicFreeze({ tenantId: TENANT, agentId: 'rb', mode: 'read_only', frozenBy: 'admin-a' })
    const thaw = approvedThaw('rb', 'restore')
    const epochBefore = epoch('rb')
    const walletBefore = wallet('rb')
    events.length = 0
    // The completion is the last write, after the bump, the status change and the wallet lift.
    assert.throws(() => withTrigger(
      `CREATE TRIGGER fail_thaw_complete BEFORE UPDATE ON agent_thaws WHEN NEW.state = 'complete' BEGIN SELECT RAISE(ABORT, 'injected'); END`,
      'fail_thaw_complete',
      () => finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' })), /injected/)
    assert.equal(epoch('rb'), epochBefore)
    assert.equal(status('rb'), 'frozen')
    assert.deepEqual(wallet('rb'), walletBefore)
    assert.equal(activeFreezes('rb'), 1)
    assert.equal(getThaw(thaw.thawId)!.state, 'collecting')
    assert.deepEqual(events, [])

    finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' })
    assert.equal(epoch('rb'), epochBefore + 1)
    assert.equal(status('rb'), 'active')
    assert.deepEqual(events, ['epoch_bump', 'multisig_thaw'])
    finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' })
    assert.deepEqual(events, ['epoch_bump', 'multisig_thaw'])
  })
})

describe('destroy resolves an existing revocation', () => {
  it('a destroy never completes for a frozen agent', () => {
    agentWithWallet('d-frozen')
    panicFreeze({ tenantId: TENANT, agentId: 'd-frozen', mode: 'read_only', frozenBy: 'admin-a' })
    const thaw = approvedThaw('d-frozen', 'destroy')
    const epochBefore = epoch('d-frozen')
    assert.throws(() => finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' }), /cannot destroy: agent is frozen, revoke it first/)
    assert.equal(status('d-frozen'), 'frozen')
    assert.equal(activeFreezes('d-frozen'), 1)
    assert.equal(epoch('d-frozen'), epochBefore)
    assert.equal(getThaw(thaw.thawId)!.state, 'collecting')
  })

  it('a destroy never completes for an active agent', () => {
    agentWithWallet('d-active')
    const thaw = approvedThaw('d-active', 'destroy')
    assert.throws(() => finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' }), /cannot destroy: agent is active/)
    assert.equal(status('d-active'), 'active')
  })

  it('a destroy completes for an agent revoked by a zero_authority freeze, and it stays revoked', () => {
    agentWithWallet('d-revoked')
    panicFreeze({ tenantId: TENANT, agentId: 'd-revoked', mode: 'zero_authority', frozenBy: 'admin-a' })
    const thaw = approvedThaw('d-revoked', 'destroy')
    assert.equal(finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' }).state, 'complete')
    assert.equal(status('d-revoked'), 'revoked')
    assert.equal(activeFreezes('d-revoked'), 0)
    assert.equal(wallet('d-revoked').status, 'frozen')
  })
})

describe('a restore lifts only the wallet holds its freezes set', () => {
  const service = new AgentWalletService({ localWallet: {} as any })

  it('a hold set only by the freeze is lifted', () => {
    agentWithWallet('w-own')
    panicFreeze({ tenantId: TENANT, agentId: 'w-own', mode: 'read_only', frozenBy: 'admin-a' })
    finalizeThaw({ thawId: approvedThaw('w-own', 'restore').thawId, finalizedBy: 'admin-a' })
    assert.deepEqual(wallet('w-own'), { status: 'active', holds: [] })
  })

  it('an operator hold set before the freeze stays', () => {
    agentWithWallet('w-before')
    service.freezeWallet(TENANT, 'w-before')
    panicFreeze({ tenantId: TENANT, agentId: 'w-before', mode: 'read_only', frozenBy: 'admin-a' })
    finalizeThaw({ thawId: approvedThaw('w-before', 'restore').thawId, finalizedBy: 'admin-a' })
    assert.equal(status('w-before'), 'active')
    assert.deepEqual(wallet('w-before'), { status: 'frozen', holds: ['operator'] })
  })

  it('an operator hold set after the freeze stays', () => {
    agentWithWallet('w-after')
    panicFreeze({ tenantId: TENANT, agentId: 'w-after', mode: 'read_only', frozenBy: 'admin-a' })
    service.freezeWallet(TENANT, 'w-after')
    finalizeThaw({ thawId: approvedThaw('w-after', 'restore').thawId, finalizedBy: 'admin-a' })
    assert.deepEqual(wallet('w-after'), { status: 'frozen', holds: ['operator'] })
  })

  it('the wallet unfreeze path cannot lift a hold while its freeze is active', () => {
    agentWithWallet('w-unfreeze')
    panicFreeze({ tenantId: TENANT, agentId: 'w-unfreeze', mode: 'read_only', frozenBy: 'admin-a' })
    assert.deepEqual(service.unfreezeWallet(TENANT, 'w-unfreeze'), { result: 'still_held', holds: ['panic_freeze'] })
    assert.equal(wallet('w-unfreeze').status, 'frozen')
    // An operator hold with no freeze behind it still unfreezes as before.
    agentWithWallet('w-plain')
    service.freezeWallet(TENANT, 'w-plain')
    assert.deepEqual(service.unfreezeWallet(TENANT, 'w-plain'), { result: 'unfrozen', holds: [] })
    assert.equal(service.unfreezeWallet(TENANT, 'w-plain').result, 'not_frozen')
  })

  it('a restore bound to the newest freeze resolves the earlier one it supersedes, and lifts both holds', () => {
    agentWithWallet('w-supersede')
    const first = panicFreeze({ tenantId: TENANT, agentId: 'w-supersede', mode: 'read_only', frozenBy: 'admin-a' })
    panicFreeze({ tenantId: TENANT, agentId: 'w-supersede', mode: 'read_only', frozenBy: 'admin-b' })
    assert.equal(wallet('w-supersede').holds.length, 2)
    assert.ok(wallet('w-supersede').holds.includes(`panic_freeze:${first.freezeId}`))
    finalizeThaw({ thawId: approvedThaw('w-supersede', 'restore').thawId, finalizedBy: 'admin-a' })
    assert.equal(activeFreezes('w-supersede'), 0)
    assert.deepEqual(wallet('w-supersede'), { status: 'active', holds: [] })
  })
})

describe('freezes are ordered by the epoch each one set', () => {
  const insertFreeze = (agentId: string, freezeId: string, generation: number) =>
    getDB().prepare(`INSERT INTO agent_freezes (freeze_id, tenant_id, agent_id, mode, frozen_by, epoch_after_freeze, record_signature, active)
      VALUES (?, ?, ?, 'read_only', 'test', ?, 'sig', 1)`).run(freezeId, TENANT, agentId, generation)

  it('the newest freeze is the highest epoch even when it was inserted first', () => {
    agentWithWallet('ord')
    insertFreeze('ord', 'ord-high', 1000)
    panicFreeze({ tenantId: TENANT, agentId: 'ord', mode: 'read_only', frozenBy: 'admin-a' })
    const thaw = proposeThaw({ tenantId: TENANT, agentId: 'ord', kind: 'restore', requiredQuorum: 2, proposedBy: 'admin-a' })
    assert.equal(thaw.freezeId, 'ord-high')
  })

  it('a second active freeze at the same epoch refuses the restore', () => {
    agentWithWallet('tie')
    const f = panicFreeze({ tenantId: TENANT, agentId: 'tie', mode: 'read_only', frozenBy: 'admin-a' })
    const thaw = approvedThaw('tie', 'restore')
    insertFreeze('tie', 'tie-twin', f.epochAfterFreeze)
    assert.throws(() => finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' }), /a newer freeze is active/)
    assert.equal(status('tie'), 'frozen')
  })
})
