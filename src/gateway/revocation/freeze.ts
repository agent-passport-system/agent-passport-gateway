// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
/**
 * Asymmetric panic-freeze and multi-signature thaw.
 *
 * Stopping is cheap and unilateral; restoring is expensive and quorate.
 *
 *  - Panic-freeze: any single authenticated admin (or a pre-authorized
 *    automation actor) can immediately freeze an agent to a safe state
 *    (read-only or zero-authority). One signer, one call, takes effect at once
 *    by bumping the agent epoch (every live token at the prior epoch is then
 *    stale at the sink) and freezing the agent record + wallet.
 *
 *  - Quorum thaw / destroy: restoring authority, or resolving a permanent
 *    revocation, requires approvals from a quorum of distinct signer names. A
 *    single name cannot thaw. The thaw is a state machine modeled on the
 *    existing key_rotations lifecycle (proposed -> collecting -> complete).
 *
 * Who approved: each approval records a signer name supplied by the caller,
 * signed by the gateway's own key. That signature attests that the gateway
 * recorded the approval. It is not the administrator's signature, so the
 * quorum is only as independent as the caller's authentication of each signer.
 * No route in this gateway calls these functions. A caller that exposes them
 * must authenticate every signer as a distinct authorized administrator first.
 *
 * Thin-gateway note: the freeze acts by bumping the epoch (the source of truth
 * the sink reads) and flipping the agent/wallet status. The gateway is not the
 * place the freeze is "enforced"; the sink denies stale-epoch tokens. The
 * gateway records freeze state and coordinates the quorum.
 *
 * In-flight actions: a freeze does not retroactively undo committed effects. It
 * bumps the epoch so that any in-flight token minted before the freeze is
 * denied at the sink on its next use, and it freezes the wallet so no new value
 * leaves. Effects already settled are out of scope for freeze; they are
 * cascade-preview and obligation concerns.
 */

import { randomUUID } from 'node:crypto'
import { getDB } from '../../db/schema.js'
import { getGatewayIdentity } from '../identity.js'
import { removeAgent } from '../wallet-reverse-index.js'
import { bumpEpochInTransaction } from './epochs.js'
import { placeWalletHold, releaseWalletHolds, settleWalletStatus } from '../../payment-rails/wallet-holds.js'
import { emitRevocationEvent } from './sinks.js'

export type FreezeMode = 'read_only' | 'zero_authority'
export type ThawState = 'proposed' | 'collecting' | 'complete' | 'rejected'
export type ThawKind = 'restore' | 'destroy'

export interface FreezeRecord {
  type: 'panic_freeze'
  freezeId: string
  tenantId: string
  agentId: string
  mode: FreezeMode
  frozenBy: string
  reason: string
  epochAfterFreeze: number
  frozenAt: string
  signature: string
}

export interface ThawProposal {
  thawId: string
  tenantId: string
  agentId: string
  kind: ThawKind
  requiredQuorum: number
  proposedBy: string
  reason: string
  state: ThawState
  approvals: ThawApproval[]
  createdAt: string
  completedAt?: string
  /**
   * The agent's newest active freeze when the proposal was made. A restore resolves that freeze and
   * the earlier freezes it supersedes, and refuses while a newer freeze is active.
   */
  freezeId?: string
}

export interface ThawApproval {
  signer: string
  approvedAt: string
  signature: string
}

/**
 * Initialize freeze / thaw tables. Idempotent. Mirrors the key_rotations
 * lifecycle shape (a state column with a small fixed vocabulary).
 */
export function initFreezeTables(): void {
  const db = getDB()
  db.exec(`
    CREATE TABLE IF NOT EXISTS agent_freezes (
      freeze_id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      mode TEXT NOT NULL,
      frozen_by TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '',
      epoch_after_freeze INTEGER NOT NULL,
      record_signature TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1,
      frozen_at TEXT NOT NULL DEFAULT (datetime('now')),
      thawed_at TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_agent_freezes_tenant
      ON agent_freezes(tenant_id, agent_id, active);

    CREATE TABLE IF NOT EXISTS agent_thaws (
      thaw_id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      agent_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      required_quorum INTEGER NOT NULL,
      proposed_by TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '',
      state TEXT NOT NULL DEFAULT 'proposed',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      completed_at TEXT
    );

    CREATE TABLE IF NOT EXISTS agent_thaw_approvals (
      id TEXT PRIMARY KEY,
      thaw_id TEXT NOT NULL,
      signer TEXT NOT NULL,
      signature TEXT NOT NULL,
      approved_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(thaw_id, signer)
    );
  `)
  // A thaw proposal names the freeze it resolves. Added to existing databases here, and checked
  // afterwards rather than assumed, so a failed migration stops startup instead of leaving every
  // restore unbound.
  const thawColumns = (db.prepare(`PRAGMA table_info(agent_thaws)`).all() as any[]).map(c => c.name)
  if (!thawColumns.includes('freeze_id')) db.exec(`ALTER TABLE agent_thaws ADD COLUMN freeze_id TEXT`)
  const after = (db.prepare(`PRAGMA table_info(agent_thaws)`).all() as any[]).map(c => c.name)
  if (!after.includes('freeze_id')) throw new Error('agent_thaws.freeze_id migration failed')
}

/**
 * Panic-freeze an agent. Single authenticated actor, immediate. Returns a
 * signed freeze record. Idempotent-ish: a second freeze re-bumps the epoch
 * (still monotonic) and records a new freeze row, which is the safe direction.
 */
export function panicFreeze(opts: {
  tenantId: string
  agentId: string
  mode: FreezeMode
  frozenBy: string
  reason?: string
}): FreezeRecord {
  const { tenantId, agentId, mode } = opts
  const frozenBy = opts.frozenBy
  const reason = opts.reason ?? 'panic freeze'
  if (!frozenBy) throw new Error('panicFreeze requires an authenticated frozenBy actor')

  const db = getDB()
  const freezeId = randomUUID()
  const frozenAt = new Date().toISOString()

  // Every database write of the freeze shares one IMMEDIATE transaction: the epoch bump (the
  // propagation primitive, every token minted at the prior epoch is stale at the sink), the agent
  // status, the wallet hold and the signed freeze record. A failure leaves none of them. The events
  // and the in-memory wallet index change only after the commit.
  const { record, bump } = db.transaction(() => {
    const bump = bumpEpochInTransaction(tenantId, 'agent', agentId, { reason: `panic_freeze: ${reason}`, bumpedBy: frozenBy })

    // Flip agent status. zero_authority -> revoked; read_only -> frozen.
    // R4-3 CROSS-POINT: 'revoked' and 'frozen' are part of the agents.status domain pinned by the
    // check_agents_status_insert/update trigger in src/db/schema.ts. Changing these values requires
    // updating that trigger too (and the posture route enum in enforce.ts).
    // Revocation is terminal for the agent: a freeze never moves a revoked agent to frozen, which a
    // later restore could then lift. The epoch bump, wallet hold and freeze record still apply.
    const newStatus = mode === 'zero_authority' ? 'revoked' : 'frozen'
    db.prepare(`UPDATE agents SET status = ? WHERE tenant_id = ? AND agent_id = ? AND status <> 'revoked'`)
      .run(newStatus, tenantId, agentId)

    // Freeze the wallet so no new value leaves, with a hold that names this freeze. Only the restore
    // that resolves this freeze lifts it, and lifting it lifts no other hold. A zero_authority freeze
    // revokes the agent, so it also places the terminal revocation hold.
    placeWalletHold(db, { tenantId, agentId, kind: 'panic_freeze', sourceId: freezeId, reason })
    if (mode === 'zero_authority') placeWalletHold(db, { tenantId, agentId, kind: 'revocation', reason: `panic_freeze ${freezeId}` })

    const unsigned = {
      type: 'panic_freeze' as const,
      freezeId,
      tenantId,
      agentId,
      mode,
      frozenBy,
      reason,
      epochAfterFreeze: bump.record.newEpoch,
      frozenAt,
    }
    const signature = getGatewayIdentity().sign(unsigned)
    db.prepare(
      `INSERT INTO agent_freezes
         (freeze_id, tenant_id, agent_id, mode, frozen_by, reason, epoch_after_freeze, record_signature, active, frozen_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
    ).run(freezeId, tenantId, agentId, mode, frozenBy, reason, bump.record.newEpoch, signature, frozenAt)
    return { record: { ...unsigned, signature } as FreezeRecord, bump }
  }).immediate()

  // After the commit only: drop the agent from the wallet reverse index (through the shared helper
  // rather than the index map), then publish the epoch bump and the freeze.
  removeAgent(tenantId, agentId)
  bump.publish()
  emitRevocationEvent(
    tenantId,
    'panic_freeze',
    { freezeId, agentId, mode, frozenBy, reason, epochAfterFreeze: record.epochAfterFreeze },
    agentId,
  )

  return record
}

/** Is the agent currently under an active freeze? */
export function isFrozen(tenantId: string, agentId: string): boolean {
  const db = getDB()
  const row = db.prepare(
    `SELECT 1 FROM agent_freezes WHERE tenant_id = ? AND agent_id = ? AND active = 1 LIMIT 1`,
  ).get(tenantId, agentId)
  return !!row
}

/**
 * Propose a thaw (restore) or destroy. Records the proposal in 'proposed'
 * state with a required quorum. The proposer's own approval is NOT auto-added;
 * approvals (including the proposer's, if they choose) are collected via
 * addThawApproval. A quorum of distinct signers is required to complete.
 *
 * The proposal is bound to the agent's newest active freeze. A restore needs one.
 * It resolves that freeze and the earlier freezes it supersedes, never a later
 * one, so approvals collected for an earlier freeze never lift a freeze set
 * afterwards. A destroy resolves an existing revocation and needs no freeze.
 */
export function proposeThaw(opts: {
  tenantId: string
  agentId: string
  kind: ThawKind
  requiredQuorum: number
  proposedBy: string
  reason?: string
}): ThawProposal {
  const { tenantId, agentId, kind, proposedBy } = opts
  // The quorum floor is asymmetric by kind. A 'destroy' (zero_authority,
  // terminal) is irreversible, so it is forced to at least 3 distinct signers;
  // a 'restore' is recoverable and is forced to at least 2. A caller may raise
  // the quorum above the floor but never below it.
  const floor = kind === 'destroy' ? 3 : 2
  const requiredQuorum = Math.max(floor, Math.floor(opts.requiredQuorum))
  const reason = opts.reason ?? `${kind} proposal`
  if (!proposedBy) throw new Error('proposeThaw requires an authenticated proposedBy actor')

  const db = getDB()
  const freeze = newestActiveFreeze(tenantId, agentId)
  if (kind === 'restore' && !freeze) throw new Error(`proposeThaw: agent ${agentId} has no active freeze to restore`)
  const thawId = randomUUID()
  db.prepare(
    `INSERT INTO agent_thaws (thaw_id, tenant_id, agent_id, kind, required_quorum, proposed_by, reason, state, freeze_id)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'proposed', ?)`,
  ).run(thawId, tenantId, agentId, kind, requiredQuorum, proposedBy, reason, freeze ? freeze.freeze_id : null)

  return getThaw(thawId)!
}

/**
 * Record one approval of a thaw proposal under the given signer name. Distinct
 * names only (a UNIQUE(thaw_id, signer) constraint ignores a repeated name, so
 * one name cannot fill a quorum twice). The stored signature is the gateway's,
 * over the approval record. It does not establish who the signer is: the caller
 * must have authenticated the signer as an authorized administrator. Does NOT
 * complete the thaw; the caller completes via finalizeThaw once quorum is reached.
 */
export function addThawApproval(opts: {
  thawId: string
  signer: string
}): { thawId: string; approvals: number; requiredQuorum: number; quorumReached: boolean } {
  const { thawId, signer } = opts
  if (!signer) throw new Error('addThawApproval requires an authenticated signer')

  const db = getDB()
  const thaw = getThaw(thawId)
  if (!thaw) throw new Error(`thaw ${thawId} not found`)
  if (thaw.state === 'complete' || thaw.state === 'rejected') {
    throw new Error(`thaw ${thawId} already ${thaw.state}`)
  }

  const approvedAt = new Date().toISOString()
  const signature = getGatewayIdentity().sign({
    type: 'thaw_approval',
    thawId,
    tenantId: thaw.tenantId,
    agentId: thaw.agentId,
    signer,
    approvedAt,
  })

  // Distinct signer enforcement: UNIQUE(thaw_id, signer). A repeat signer is a
  // no-op, not a second vote toward quorum.
  db.prepare(
    `INSERT OR IGNORE INTO agent_thaw_approvals (id, thaw_id, signer, signature, approved_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(randomUUID(), thawId, signer, signature, approvedAt)

  // Move proposed -> collecting on first approval.
  db.prepare(`UPDATE agent_thaws SET state = 'collecting' WHERE thaw_id = ? AND state = 'proposed'`)
    .run(thawId)

  const approvals = countApprovals(thawId)
  return {
    thawId,
    approvals,
    requiredQuorum: thaw.requiredQuorum,
    quorumReached: approvals >= thaw.requiredQuorum,
  }
}

/**
 * Finalize a thaw once a distinct-signer quorum is reached. A single signer can
 * never reach this: requiredQuorum is forced >= 2 for a 'restore' and >= 3 for
 * a 'destroy' (terminal, irreversible), and approvals are distinct.
 *
 *  - kind 'restore': bumps the agent epoch (new live epoch for fresh tokens),
 *    sets the agent status back to active and marks the bound freeze and the
 *    earlier freezes it supersedes resolved. It releases those freezes' wallet
 *    holds and no other (wallet-holds.ts), so an operator hold stays.
 *  - kind 'destroy': resolves an existing permanent revocation. The agent must
 *    already be revoked when the destroy commits. It bumps the epoch, marks the
 *    active freeze rows resolved and leaves the agent revoked. It never revokes
 *    by itself.
 *
 * Throws if quorum is not yet reached, so a single-signer call cannot thaw.
 *
 * The whole decision is made inside one IMMEDIATE transaction: the proposal and
 * its state, the approval count, the freeze it is bound to, the agent's status,
 * the epoch bump and every write. A restore resolves the freeze it was proposed
 * for and the earlier ones it supersedes, only while that freeze is active and no
 * newer freeze is. Freezes are ordered by epoch_after_freeze, the epoch each one
 * set. It never lifts a revocation. A refusal throws and the transaction rolls
 * back, so it changes nothing, and events are published only after the commit.
 * Finalizing a completed thaw again returns it without a second epoch bump,
 * write or event.
 */
export function finalizeThaw(opts: {
  thawId: string
  finalizedBy: string
}): ThawProposal {
  const { thawId, finalizedBy } = opts
  const db = getDB()
  const completedAt = new Date().toISOString()
  const outcome = db.transaction((): { completedNow: false } | {
    completedNow: true; thaw: ThawProposal; approvals: number; newEpoch: number; publishBump: () => void
  } => {
    const thaw = getThaw(thawId)
    if (!thaw) throw new Error(`thaw ${thawId} not found`)
    if (thaw.state === 'complete') return { completedNow: false }
    if (thaw.state === 'rejected') throw new Error(`thaw ${thawId} was rejected`)

    const approvals = countApprovals(thawId)
    if (approvals < thaw.requiredQuorum) {
      throw new Error(
        `thaw quorum not reached: ${approvals}/${thaw.requiredQuorum} distinct approvals`,
      )
    }

    if (thaw.kind === 'restore') {
      if (!thaw.freezeId) {
        throw new Error(`thaw ${thawId} cannot restore: it is not bound to a freeze, propose a new restore`)
      }
      const bound = db.prepare(
        `SELECT epoch_after_freeze AS generation, active FROM agent_freezes WHERE freeze_id = ? AND tenant_id = ? AND agent_id = ?`,
      ).get(thaw.freezeId, thaw.tenantId, thaw.agentId) as any
      if (!bound || bound.active !== 1) {
        throw new Error(`thaw ${thawId} cannot restore: the freeze it was proposed for is no longer active`)
      }
      // Any other active freeze at the same or a later epoch is newer. A tie refuses: it can only come
      // from records not written by panicFreeze's single transaction, and refusing is the safe side.
      const newer = db.prepare(
        `SELECT 1 FROM agent_freezes WHERE tenant_id = ? AND agent_id = ? AND active = 1 AND freeze_id <> ? AND epoch_after_freeze >= ? LIMIT 1`,
      ).get(thaw.tenantId, thaw.agentId, thaw.freezeId, bound.generation)
      if (newer) {
        throw new Error(`thaw ${thawId} cannot restore: a newer freeze is active, propose a restore for it`)
      }
      // A restore lifts a freeze. It never lifts a revocation: the agent must be frozen when the
      // restore commits. A revoked agent stays revoked, whether /revoke, the IdP bridge or a
      // zero_authority freeze revoked it.
      const agent = db.prepare(`SELECT status FROM agents WHERE tenant_id = ? AND agent_id = ?`)
        .get(thaw.tenantId, thaw.agentId) as any
      if (!agent || agent.status !== 'frozen') {
        throw new Error(`thaw ${thawId} cannot restore: agent is ${agent ? agent.status : 'missing'}, only a frozen agent can be restored`)
      }
    } else {
      // A destroy resolves an existing permanent revocation. It does not revoke by itself, so the
      // agent must already be revoked when it commits.
      const agent = db.prepare(`SELECT status FROM agents WHERE tenant_id = ? AND agent_id = ?`)
        .get(thaw.tenantId, thaw.agentId) as any
      if (!agent || agent.status !== 'revoked') {
        throw new Error(`thaw ${thawId} cannot destroy: agent is ${agent ? agent.status : 'missing'}, revoke it first`)
      }
    }
    // The freezes this thaw resolves: the bound one and the earlier ones it supersedes for a restore
    // (a newer one refused above), every active one for a destroy.
    const resolved = (db.prepare(`SELECT freeze_id FROM agent_freezes WHERE tenant_id = ? AND agent_id = ? AND active = 1`)
      .all(thaw.tenantId, thaw.agentId) as { freeze_id: string }[]).map(r => r.freeze_id)
    const bump = bumpEpochInTransaction(thaw.tenantId, 'agent', thaw.agentId, {
      reason: `multisig_thaw:${thaw.kind}`,
      bumpedBy: finalizedBy,
    })

    if (thaw.kind === 'restore') {
      db.prepare(`UPDATE agents SET status = 'active' WHERE tenant_id = ? AND agent_id = ? AND status = 'frozen'`)
        .run(thaw.tenantId, thaw.agentId)
    }
    // Release the wallet holds of the freezes this thaw resolves, and no other hold. The wallet is
    // active again only if no hold remains and the agent can hold an active wallet, so a destroy
    // (agent revoked) leaves it frozen, and so does an operator hold.
    releaseWalletHolds(db, { tenantId: thaw.tenantId, agentId: thaw.agentId, kinds: ['panic_freeze'], sourceIds: resolved })
    if (thaw.kind === 'destroy') placeWalletHold(db, { tenantId: thaw.tenantId, agentId: thaw.agentId, kind: 'revocation', reason: `destroy ${thawId}` })
    settleWalletStatus(db, thaw.tenantId, thaw.agentId)

    const resolve = db.prepare(`UPDATE agent_freezes SET active = 0, thawed_at = ? WHERE freeze_id = ? AND active = 1`)
    for (const freezeId of resolved) resolve.run(completedAt, freezeId)
    const done = db.prepare(`UPDATE agent_thaws SET state = 'complete', completed_at = ? WHERE thaw_id = ? AND state IN ('proposed', 'collecting')`)
      .run(completedAt, thawId)
    if (done.changes !== 1) throw new Error(`thaw ${thawId} changed state while finalizing`)
    return { completedNow: true, thaw, approvals, newEpoch: bump.record.newEpoch, publishBump: bump.publish }
  }).immediate()

  // After the commit only.
  if (outcome.completedNow) {
    const { thaw, approvals, newEpoch } = outcome
    outcome.publishBump()
    emitRevocationEvent(
      thaw.tenantId,
      'multisig_thaw',
      {
        thawId,
        agentId: thaw.agentId,
        kind: thaw.kind,
        approvals,
        requiredQuorum: thaw.requiredQuorum,
        epochAfterThaw: newEpoch,
      },
      thaw.agentId,
    )
  }

  return getThaw(thawId)!
}

/** Read a thaw proposal and its approvals. */
export function getThaw(thawId: string): ThawProposal | null {
  const db = getDB()
  const row = db.prepare(`SELECT * FROM agent_thaws WHERE thaw_id = ?`).get(thawId) as any
  if (!row) return null
  const approvals = (db.prepare(
    `SELECT signer, signature, approved_at FROM agent_thaw_approvals WHERE thaw_id = ? ORDER BY approved_at ASC`,
  ).all(thawId) as any[]).map((a) => ({
    signer: a.signer,
    signature: a.signature,
    approvedAt: a.approved_at,
  }))
  return {
    thawId: row.thaw_id,
    tenantId: row.tenant_id,
    agentId: row.agent_id,
    kind: row.kind,
    requiredQuorum: row.required_quorum,
    proposedBy: row.proposed_by,
    reason: row.reason,
    state: row.state,
    approvals,
    createdAt: row.created_at,
    completedAt: row.completed_at ?? undefined,
    freezeId: row.freeze_id ?? undefined,
  }
}

// The agent's newest active freeze: the one that set the highest epoch.
function newestActiveFreeze(tenantId: string, agentId: string): { freeze_id: string } | undefined {
  return getDB().prepare(
    `SELECT freeze_id FROM agent_freezes WHERE tenant_id = ? AND agent_id = ? AND active = 1 ORDER BY epoch_after_freeze DESC, rowid DESC LIMIT 1`,
  ).get(tenantId, agentId) as { freeze_id: string } | undefined
}

function countApprovals(thawId: string): number {
  const db = getDB()
  const row = db.prepare(
    `SELECT COUNT(*) AS c FROM agent_thaw_approvals WHERE thaw_id = ?`,
  ).get(thawId) as { c: number }
  return row.c
}
