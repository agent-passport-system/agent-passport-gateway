// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
/**
 * Wallet holds: each restriction on an agent's wallet is its own record.
 *
 * Several parties can stop a wallet for different reasons, each with its own way to lift it:
 *   panic_freeze  set by panicFreeze, lifted only by the restore thaw that resolves that freeze
 *   operator      set by POST /wallets/:agentId/freeze, lifted by POST /wallets/:agentId/unfreeze
 *   revocation    set when the agent is revoked, never lifted (revocation is terminal)
 *   legacy        a wallet already frozen before holds were recorded, lifted like an operator hold
 *   incident      set when a payment operation needs investigation (wallet-reconcile.ts), lifted by
 *                 the gateway operator only
 * Lifting one hold never lifts another. agent_wallets.status is derived from them: a wallet is
 * frozen while any hold is active, and becomes active again only when no hold remains and its agent
 * can hold an active wallet (the agent exists and is neither revoked nor frozen). A revoked wallet
 * stays revoked. No hold remaining is necessary for a payment, never sufficient: the send path makes
 * its own authorization decision.
 */
import type Database from 'better-sqlite3'
import { randomUUID } from 'node:crypto'

export type WalletHoldKind = 'panic_freeze' | 'operator' | 'revocation' | 'legacy' | 'incident'

/** Place a hold (idempotent per tenant, agent, kind and source) and freeze the agent's wallet. */
export function placeWalletHold(db: Database.Database, o: {
  tenantId: string; agentId: string; kind: WalletHoldKind; sourceId?: string | null; reason?: string | null
}): void {
  const source = o.sourceId ?? ''
  db.prepare(`INSERT OR IGNORE INTO wallet_holds (id, tenant_id, agent_id, kind, source_id, reason) VALUES (?, ?, ?, ?, ?, ?)`)
    .run(randomUUID(), o.tenantId, o.agentId, o.kind, source, o.reason ?? null)
  db.prepare(`UPDATE agent_wallets SET status = 'frozen' WHERE tenant_id = ? AND agent_id = ? AND status = 'active'`)
    .run(o.tenantId, o.agentId)
}

/** placeWalletHold for a wallet named by its row id. Returns false when no such wallet exists. */
export function placeWalletHoldForWallet(db: Database.Database, walletId: string, kind: WalletHoldKind, reason: string): boolean {
  const w = db.prepare(`SELECT tenant_id, agent_id FROM agent_wallets WHERE id = ?`).get(walletId) as { tenant_id: string; agent_id: string } | undefined
  if (!w) return false
  placeWalletHold(db, { tenantId: w.tenant_id, agentId: w.agent_id, kind, sourceId: walletId, reason })
  return true
}

/** Release the active holds of one kind (and, when given, only those sources). Returns how many. */
export function releaseWalletHolds(db: Database.Database, o: {
  tenantId: string; agentId: string; kinds: WalletHoldKind[]; sourceIds?: string[]
}): number {
  let released = 0
  const release = db.prepare(`UPDATE wallet_holds SET released_at = datetime('now')
    WHERE tenant_id = ? AND agent_id = ? AND kind = ? AND source_id = ? AND released_at IS NULL`)
  const releaseKind = db.prepare(`UPDATE wallet_holds SET released_at = datetime('now')
    WHERE tenant_id = ? AND agent_id = ? AND kind = ? AND released_at IS NULL`)
  for (const kind of o.kinds) {
    if (o.sourceIds) for (const s of o.sourceIds) released += release.run(o.tenantId, o.agentId, kind, s).changes
    else released += releaseKind.run(o.tenantId, o.agentId, kind).changes
  }
  return released
}

export function activeWalletHolds(db: Database.Database, tenantId: string, agentId: string): { kind: WalletHoldKind; source_id: string }[] {
  return db.prepare(`SELECT kind, source_id FROM wallet_holds WHERE tenant_id = ? AND agent_id = ? AND released_at IS NULL ORDER BY created_at, kind`)
    .all(tenantId, agentId) as { kind: WalletHoldKind; source_id: string }[]
}

/**
 * Set the wallet's status from its holds and its agent. Frozen while any hold is active. Active only
 * when no hold remains and the agent exists and is neither revoked nor frozen. A revoked wallet is
 * never changed. Returns the wallet's status afterwards, or null when the agent has no wallet.
 */
export function settleWalletStatus(db: Database.Database, tenantId: string, agentId: string): string | null {
  const wallet = db.prepare(`SELECT status FROM agent_wallets WHERE tenant_id = ? AND agent_id = ?`).get(tenantId, agentId) as { status: string } | undefined
  if (!wallet) return null
  if (wallet.status === 'revoked') return 'revoked'
  const held = activeWalletHolds(db, tenantId, agentId).length > 0
  const agent = db.prepare(`SELECT status FROM agents WHERE tenant_id = ? AND agent_id = ?`).get(tenantId, agentId) as { status: string } | undefined
  const eligible = !!agent && agent.status !== 'revoked' && agent.status !== 'frozen'
  const next = !held && eligible ? 'active' : 'frozen'
  if (next !== wallet.status) db.prepare(`UPDATE agent_wallets SET status = ? WHERE tenant_id = ? AND agent_id = ?`).run(next, tenantId, agentId)
  return next
}

/**
 * Upgrade step: a wallet already frozen with no active hold gets a legacy hold, so its status is
 * explained by a record and the operator unfreeze path can still lift it. Idempotent.
 */
export function backfillLegacyWalletHolds(db: Database.Database): number {
  const rows = db.prepare(`SELECT w.tenant_id, w.agent_id FROM agent_wallets w WHERE w.status = 'frozen'
    AND NOT EXISTS (SELECT 1 FROM wallet_holds h WHERE h.tenant_id = w.tenant_id AND h.agent_id = w.agent_id AND h.released_at IS NULL)`)
    .all() as { tenant_id: string; agent_id: string }[]
  for (const r of rows) placeWalletHold(db, { tenantId: r.tenant_id, agentId: r.agent_id, kind: 'legacy', reason: 'frozen before wallet holds were recorded' })
  return rows.length
}
