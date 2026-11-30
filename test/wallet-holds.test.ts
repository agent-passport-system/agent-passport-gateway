// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// Each restriction on a wallet is its own hold, and lifting one never lifts another. A wallet
// becomes active only when no hold remains and its agent can hold an active wallet. Covered for
// both orders of acquisition and release of every pair of panic freeze (P), operator hold (O) and
// revocation (R), for all three together, for destroy, and for a wallet frozen before the upgrade.
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { unlinkSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import type { Server } from 'node:http'
import express from 'express'
import { initDB, getDB } from '../src/db/schema.js'
import { initLineageTables } from '../src/gateway/lineage.js'
import { initGatewayIdentity } from '../src/gateway/identity.js'
import { authMiddleware, createTenant } from '../src/auth/api-keys.js'
import { gatewayRouter } from '../src/gateway/enforce.js'
import { panicFreeze, proposeThaw, addThawApproval, finalizeThaw, initFreezeTables } from '../src/gateway/revocation/freeze.js'
import { AgentWalletService } from '../src/payment-rails/wallet.js'
import { activeWalletHolds, backfillLegacyWalletHolds } from '../src/payment-rails/wallet-holds.js'

let dbPath: string
let server: Server
let baseUrl: string
const service = new AgentWalletService({ localWallet: {} as any })

before(async () => {
  dbPath = join(tmpdir(), `wallet-holds-${randomUUID()}.db`)
  initDB(dbPath)
  initLineageTables()
  initGatewayIdentity()
  initFreezeTables()
  const app = express()
  app.use(express.json())
  app.use('/api/v1', authMiddleware, gatewayRouter)
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => { baseUrl = `http://127.0.0.1:${(server.address() as any).port}`; resolve() })
  })
})
after(() => {
  server?.close()
  try { getDB().close() } catch {}
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) { try { unlinkSync(f) } catch {} }
})

// A fresh tenant per scenario, so the revoke rate limit never applies across scenarios.
function scenario(name: string, walletStatus = 'active') {
  const { tenant, apiKey } = createTenant({ name, email: `${name}-${randomUUID()}@test.local` })
  const agent = `agent-${name}`
  getDB().prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, 'active')`).run(randomUUID(), tenant.id, agent, `pk-${agent}`)
  getDB().prepare(`INSERT INTO agent_wallets (id, tenant_id, agent_id, nano_address, wallet_index, status) VALUES (?, ?, ?, ?, 0, ?)`).run(randomUUID(), tenant.id, agent, `nano_${name}`, walletStatus)
  const t = tenant.id
  const status = () => (getDB().prepare(`SELECT status FROM agent_wallets WHERE tenant_id = ? AND agent_id = ?`).get(t, agent) as any).status
  const holds = () => activeWalletHolds(getDB(), t, agent).map(h => h.kind).sort()
  const P = () => panicFreeze({ tenantId: t, agentId: agent, mode: 'read_only', frozenBy: 'admin-a' })
  const releaseP = () => {
    const thaw = proposeThaw({ tenantId: t, agentId: agent, kind: 'restore', requiredQuorum: 2, proposedBy: 'admin-a' })
    addThawApproval({ thawId: thaw.thawId, signer: 'admin-a' })
    addThawApproval({ thawId: thaw.thawId, signer: 'admin-b' })
    return finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' })
  }
  const O = () => service.freezeWallet(t, agent)
  const releaseO = () => service.unfreezeWallet(t, agent)
  const R = async () => {
    const r = await fetch(`${baseUrl}/api/v1/revoke`, { method: 'POST', headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
      body: JSON.stringify({ target_type: 'agent', target_id: agent }) })
    assert.equal(r.status, 200, await r.text())
  }
  return { t, agent, status, holds, P, releaseP, O, releaseO, R }
}

describe('panic freeze and operator hold, every order', () => {
  it('P, O, release P, release O', () => {
    const s = scenario('po-pp'); s.P(); s.O()
    s.releaseP()
    assert.equal(s.status(), 'frozen'); assert.deepEqual(s.holds(), ['operator'])
    assert.equal(s.releaseO().result, 'unfrozen'); assert.equal(s.status(), 'active')
  })
  it('P, O, release O, release P', () => {
    const s = scenario('po-oo'); s.P(); s.O()
    assert.deepEqual(s.releaseO(), { result: 'still_held', holds: ['panic_freeze'] }); assert.equal(s.status(), 'frozen')
    s.releaseP(); assert.equal(s.status(), 'active'); assert.deepEqual(s.holds(), [])
  })
  it('O, P, release P, release O', () => {
    const s = scenario('op-pp'); s.O(); s.P()
    s.releaseP(); assert.equal(s.status(), 'frozen'); assert.deepEqual(s.holds(), ['operator'])
    s.releaseO(); assert.equal(s.status(), 'active')
  })
  it('O, P, release O, release P', () => {
    const s = scenario('op-oo'); s.O(); s.P()
    assert.equal(s.releaseO().result, 'still_held'); assert.equal(s.status(), 'frozen')
    s.releaseP(); assert.equal(s.status(), 'active')
  })
})

describe('revocation is terminal for the wallet', () => {
  it('P then R: the restore is refused and the wallet stays frozen', async () => {
    const s = scenario('pr'); s.P(); await s.R()
    assert.throws(() => s.releaseP(), /only a frozen agent can be restored/)
    assert.equal(s.status(), 'frozen'); assert.deepEqual(s.holds(), ['panic_freeze', 'revocation'])
  })
  it('R then P: the wallet stays frozen', async () => {
    const s = scenario('rp'); await s.R(); s.P()
    assert.throws(() => s.releaseP(), /only a frozen agent can be restored/)
    assert.equal(s.status(), 'frozen')
  })
  it('O then R, and R then O: the operator release never activates the wallet', async () => {
    const a = scenario('or'); a.O(); await a.R()
    assert.deepEqual(a.releaseO(), { result: 'still_held', holds: ['revocation'] }); assert.equal(a.status(), 'frozen')
    const b = scenario('ro'); await b.R(); b.O()
    assert.equal(b.releaseO().result, 'still_held'); assert.equal(b.status(), 'frozen')
  })
  it('all three: no single release activates the wallet', async () => {
    const s = scenario('por'); s.P(); s.O(); await s.R()
    assert.equal(s.releaseO().result, 'still_held')
    assert.throws(() => s.releaseP())
    assert.equal(s.status(), 'frozen'); assert.deepEqual(s.holds(), ['panic_freeze', 'revocation'])
  })
  it('destroy after a zero_authority freeze releases the freeze hold and keeps the revocation hold', () => {
    const s = scenario('destroy')
    panicFreeze({ tenantId: s.t, agentId: s.agent, mode: 'zero_authority', frozenBy: 'admin-a' })
    const thaw = proposeThaw({ tenantId: s.t, agentId: s.agent, kind: 'destroy', requiredQuorum: 3, proposedBy: 'admin-a' })
    for (const signer of ['admin-a', 'admin-b', 'admin-c']) addThawApproval({ thawId: thaw.thawId, signer })
    assert.equal(finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' }).state, 'complete')
    assert.equal(s.status(), 'frozen'); assert.deepEqual(s.holds(), ['revocation'])
    assert.equal(s.releaseO().result, 'still_held')
  })
  it('a hold released while its agent is revoked never activates the wallet', async () => {
    const s = scenario('no-holds-revoked'); s.O(); await s.R()
    getDB().prepare(`UPDATE wallet_holds SET released_at = datetime('now') WHERE tenant_id = ? AND kind = 'revocation'`).run(s.t)
    assert.deepEqual(s.releaseO(), { result: 'agent_not_eligible', holds: [] })
    assert.equal(s.status(), 'frozen')
  })
})

describe('a wallet frozen before holds were recorded', () => {
  it('gets a legacy hold on upgrade, which the operator release lifts', () => {
    const s = scenario('legacy', 'frozen')
    backfillLegacyWalletHolds(getDB())
    assert.deepEqual(s.holds(), ['legacy'])
    assert.equal(s.releaseO().result, 'unfrozen'); assert.equal(s.status(), 'active')
  })
})
