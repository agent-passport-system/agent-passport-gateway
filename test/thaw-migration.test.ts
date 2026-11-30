// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// Upgrade from a database written before 0.5.3: agent_thaws has no freeze_id column and holds an
// unbound restore proposal that already has its quorum. After the upgrade that proposal must not
// restore anything. A new proposal binds to the existing freeze and works. A wallet frozen before
// the upgrade becomes a legacy hold, which the restore does not lift: the operator does.
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { unlinkSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { initDB, getDB } from '../src/db/schema.js'
import { initLineageTables } from '../src/gateway/lineage.js'
import { initGatewayIdentity } from '../src/gateway/identity.js'
import { createTenant } from '../src/auth/api-keys.js'
import { getCurrentEpoch } from '../src/gateway/revocation/epochs.js'
import { initFreezeTables, proposeThaw, addThawApproval, finalizeThaw, getThaw } from '../src/gateway/revocation/freeze.js'
import { backfillLegacyWalletHolds, activeWalletHolds } from '../src/payment-rails/wallet-holds.js'

const dbPath = join(tmpdir(), `thaw-migration-${randomUUID()}.db`)
let tenantId = ''

before(() => {
  initDB(dbPath)
  initLineageTables()
  initGatewayIdentity()
  tenantId = createTenant({ name: 'thaw-migration', email: 'thaw-migration@test.local' }).tenant.id
  const db = getDB()
  // The freeze and thaw tables exactly as 0.5.2 created them.
  db.exec(`
    CREATE TABLE agent_freezes (
      freeze_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, mode TEXT NOT NULL,
      frozen_by TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', epoch_after_freeze INTEGER NOT NULL,
      record_signature TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
      frozen_at TEXT NOT NULL DEFAULT (datetime('now')), thawed_at TEXT);
    CREATE TABLE agent_thaws (
      thaw_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, kind TEXT NOT NULL,
      required_quorum INTEGER NOT NULL, proposed_by TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '',
      state TEXT NOT NULL DEFAULT 'proposed', created_at TEXT NOT NULL DEFAULT (datetime('now')), completed_at TEXT);
    CREATE TABLE agent_thaw_approvals (
      id TEXT PRIMARY KEY, thaw_id TEXT NOT NULL, signer TEXT NOT NULL, signature TEXT NOT NULL,
      approved_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE(thaw_id, signer));
  `)
  // A frozen agent, its active freeze and wallet hold, and an unbound restore proposal at quorum.
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES ('a1', ?, 'old-agent', 'pk', 'frozen')`).run(tenantId)
  db.prepare(`INSERT INTO agent_wallets (id, tenant_id, agent_id, nano_address, wallet_index, status) VALUES ('w1', ?, 'old-agent', 'nano_old', 0, 'frozen')`).run(tenantId)
  db.prepare(`INSERT INTO gateway_config (key, value) VALUES (?, '1')`).run(`epoch:agent:${tenantId}:old-agent`)
  db.prepare(`INSERT INTO agent_freezes (freeze_id, tenant_id, agent_id, mode, frozen_by, epoch_after_freeze, record_signature) VALUES ('old-freeze', ?, 'old-agent', 'read_only', 'admin-a', 1, 'sig')`).run(tenantId)
  db.prepare(`INSERT INTO agent_thaws (thaw_id, tenant_id, agent_id, kind, required_quorum, proposed_by, state) VALUES ('old-thaw', ?, 'old-agent', 'restore', 2, 'admin-a', 'collecting')`).run(tenantId)
  db.prepare(`INSERT INTO agent_thaw_approvals (id, thaw_id, signer, signature) VALUES ('ap1', 'old-thaw', 'admin-a', 's'), ('ap2', 'old-thaw', 'admin-b', 's')`).run()
  initFreezeTables()
  // initDB runs this on startup. The 0.5.2 state above was written after initDB, so run it again.
  backfillLegacyWalletHolds(getDB())
})

after(() => {
  try { getDB().close() } catch {}
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) { try { unlinkSync(f) } catch {} }
})

const status = () => (getDB().prepare(`SELECT status FROM agents WHERE tenant_id = ? AND agent_id = 'old-agent'`).get(tenantId) as any).status
const walletStatus = () => (getDB().prepare(`SELECT status FROM agent_wallets WHERE tenant_id = ? AND agent_id = 'old-agent'`).get(tenantId) as any).status
const freezeActive = () => (getDB().prepare(`SELECT active FROM agent_freezes WHERE freeze_id = 'old-freeze'`).get() as any).active

describe('upgrading a 0.5.2 freeze and thaw database', () => {
  it('adds freeze_id and keeps the existing proposal unbound', () => {
    const columns = (getDB().prepare(`PRAGMA table_info(agent_thaws)`).all() as any[]).map(c => c.name)
    assert.ok(columns.includes('freeze_id'))
    assert.equal(getThaw('old-thaw')!.freezeId, undefined)
  })

  it('the unbound proposal at quorum restores nothing', () => {
    assert.throws(() => finalizeThaw({ thawId: 'old-thaw', finalizedBy: 'admin-a' }), /not bound to a freeze/)
    assert.equal(status(), 'frozen')
    assert.equal(freezeActive(), 1)
    assert.equal(getCurrentEpoch(tenantId, 'agent', 'old-agent'), 1)
    assert.equal(getThaw('old-thaw')!.state, 'collecting')
  })

  it('a new proposal binds to the existing freeze and restores, and the legacy wallet hold stays', () => {
    const thaw = proposeThaw({ tenantId, agentId: 'old-agent', kind: 'restore', requiredQuorum: 2, proposedBy: 'admin-a' })
    assert.equal(thaw.freezeId, 'old-freeze')
    addThawApproval({ thawId: thaw.thawId, signer: 'admin-a' })
    addThawApproval({ thawId: thaw.thawId, signer: 'admin-b' })
    assert.equal(finalizeThaw({ thawId: thaw.thawId, finalizedBy: 'admin-a' }).state, 'complete')
    assert.equal(status(), 'active')
    assert.equal(freezeActive(), 0)
    assert.equal(walletStatus(), 'frozen')
    assert.deepEqual(activeWalletHolds(getDB(), tenantId, 'old-agent').map(h => h.kind), ['legacy'])
  })
})
