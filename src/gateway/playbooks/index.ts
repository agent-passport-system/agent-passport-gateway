// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
/**
 * G-C2 layer (c): incident playbooks as customer pre-signed delegations.
 *
 * Settled-decision constraint C1, made concrete:
 *
 *  - A hosted incident response is authorized ONLY by a playbook the CUSTOMER
 *    pre-signed. The playbook is a scoped delegation: it names the exact trigger,
 *    the exact emergency responses it authorizes, and the scopes those responses
 *    may exercise. There is no free-form autonomous incident response outside a
 *    signed playbook; an uncovered high-risk action is blocked by the layer (a)
 *    guard, never improvised.
 *
 *  - The delegation is NARROWED, NON-WIDEABLE, short-TTL, and bound to a SPECIFIC
 *    delegation epoch. Narrowing and non-wideability come from APS monotonic
 *    narrowing (SDK subDelegate from the customer root, scope only ever shrinks).
 *    The epoch binding is the B2 surface: the playbook records the epoch it was
 *    signed at, and the kill is the sink denying any token stamped at a stale
 *    epoch (B2 tokenEpochGuard, offline).
 *
 *  - The CUSTOMER can kill a hosted playbook UNILATERALLY, and the kill is
 *    SINK-ENFORCED OFFLINE through the epoch check, with NO AEOESS action in the
 *    kill path. We model this exactly: the kill bumps the customer-subject epoch
 *    (B2 bumpEpoch, authenticated bumpedBy = the customer), and from that moment
 *    every token stamped at the playbook's signed epoch is stale at the sink. The
 *    gateway is not consulted at enforcement time; the sink decides offline.
 *
 *  - Root rotation cascade-revokes stale playbooks via the B2 GEMS engine: a root
 *    epoch bump makes every playbook signed under the prior epoch stale at the
 *    sink. We surface that here through the same epoch check.
 *
 *  - Every fired playbook carries MANDATORY POST-REVIEW. A fire is recorded with
 *    review_state = 'pending_review'; it is never auto-closed. Closing requires
 *    an explicit human review action.
 *
 * Thin-gateway note: the gateway stores the registry and checks-before; it holds
 * NO kill switch of its own. The customer holds the kill (epoch bump), the sink
 * holds enforcement (offline epoch check). The gateway only records and coordinates.
 */

import { randomUUID, createHash } from 'node:crypto'
import { getDB } from '../../db/schema.js'
import { getGatewayIdentity } from '../identity.js'
import { getEventBus } from '../events.js'
import { actingAgentPostureDenial, checkBoundAuthorityChain } from '../enforce.js'

// ── B2 revocation engine (NOT merged into this base). Read-only public surface
//    at gw-b2-revocation/src/gateway/revocation/index.ts. We depend
//    on its PUBLIC interface only, and stub the actual import behind a typed seam.
//    When B2 merges, replace the local shim with the real import.
//
// TODO(G-B2 / gw-b2-revocation): import { getCurrentEpoch, bumpEpoch, tokenEpochGuard,
//   type EpochSubjectKind } from '../revocation/index.js' (or '../revocation/epochs.js').
//   Until merged, the typed seam below mirrors that surface against gateway_config,
//   which is the same source-of-truth table B2 epochs.ts reads/writes. The shim is
//   intentionally epoch-compatible: it reads/writes the identical gateway_config keys
//   B2 uses, so behavior is continuous when the real module lands.
import {
  getCurrentEpochSeam,
  bumpEpochSeam,
  tokenEpochGuardSeam,
  type EpochSubjectKindSeam,
} from './b2-seam.js'

// ── SDK Wave 2 (pin ^2.6.0-alpha.3; W2 surface NOT installed) ──
// The pre-signed scoped epoch-bound playbook delegation is built on the SDK
// createDelegation / subDelegate / verifyDelegation primitives. The ephemeral
// token signature + epoch binding is SDK Wave 2.
//
// TODO(W2-B3): SDK ephemeral-token signature + epoch binding. Today the playbook
//   records the customer-signed delegation id and the signed epoch; the
//   ephemeral token minted for a fired response is stamped with that epoch and
//   verified at the sink. When W2-B3 lands, the ephemeral-token sig/expiry is
//   layered in front of the exact-epoch check (matches B2 tokenEpochGuard marker).

export type PlaybookReviewState = 'pending_review' | 'reviewed_ok' | 'reviewed_action_taken'
export type PlaybookSubjectKind = EpochSubjectKindSeam // 'agent' | 'delegation'

/**
 * A customer pre-signed incident playbook. The scoped, epoch-bound delegation is
 * the unit of authority; this row is the gateway's registry record of it.
 */
export interface SignedPlaybook {
  playbookId: string
  tenantId: string
  /** Human label, e.g. 'credential-leak-containment'. */
  name: string
  /** The exact trigger this playbook responds to, e.g. 'integration_health:degraded'. */
  trigger: string
  /** The exact scoped emergency responses authorized. Each names a scope it may exercise. */
  authorizedResponses: PlaybookResponse[]
  /** Customer-signed delegation id (SDK). Authority flows from here, not from the gateway. */
  delegationId: string
  /** Subject the epoch binding keys off (the customer root delegation/agent). */
  subjectKind: PlaybookSubjectKind
  subjectId: string
  /** The delegation epoch the playbook was signed at. The kill is "current epoch > this". */
  signedEpoch: number
  /** TTL: the playbook is inert after this instant even without an epoch bump. */
  expiresAt: string
  /** Gateway record signature (EdDSA JWS) over the registry row, for audit. */
  recordSignature: string
  /** Lifecycle: 'live' | 'killed' | 'expired'. Derived; killed/expired are sink-enforced too. */
  status: 'live' | 'killed' | 'expired'
  createdAt: string
}

export interface PlaybookResponse {
  /** Stable id of the response within the playbook, referenced when firing. */
  responseId: string
  /** What the response does, e.g. 'route_alert', 'open_ticket', 'recommend_freeze'. */
  action: string
  /** The single scope this response may exercise. Non-wideable: only ever narrows. */
  scope: string
}

export interface PlaybookFireRecord {
  fireId: string
  tenantId: string
  playbookId: string
  responseId: string
  /** Trigger payload digest, for audit; never the raw payload. */
  triggerDigest: string
  /** The epoch the fired response's ephemeral token was stamped at (== signedEpoch). */
  stampedEpoch: number
  /** Whether the sink would currently honor this fire (epoch still live). */
  sinkAllowedAtFire: boolean
  reviewState: PlaybookReviewState
  firedAt: string
  reviewedAt: string | null
  reviewedBy: string | null
}

/** The SDK-backed scope matcher /evaluate uses (enforce.ts getScopeAuthorizes). */
export type ScopeAuthorizes = (scopes: string[], required: string) => boolean

/** A registration or fire refused because the authority the playbook names does not hold. */
export class PlaybookAuthorityError extends Error {
  readonly code: string
  constructor(code: string, message: string) {
    super(message)
    this.name = 'PlaybookAuthorityError'
    this.code = code
  }
}

// The delegation ids and agent ids on a delegation's bound path, from the delegation up to its
// origination row. Only called after checkBoundAuthorityChain accepted the chain, so the walk ends.
// The cap mirrors that checker's hop limit.
function boundPath(tenantId: string, delegationId: string): { delegationIds: Set<string>; agentIds: Set<string> } {
  const db = getDB()
  const delegationIds = new Set<string>()
  const agentIds = new Set<string>()
  let currentId: string | null = delegationId
  let first = true
  while (currentId && delegationIds.size < 64) {
    const row = db.prepare(
      `SELECT id, parent_agent_id, child_agent_id, parent_delegation_id FROM delegations WHERE tenant_id = ? AND id = ?`,
    ).get(tenantId, currentId) as any
    if (!row || delegationIds.has(row.id)) break
    delegationIds.add(row.id)
    if (first) { agentIds.add(row.child_agent_id); first = false }
    agentIds.add(row.parent_agent_id)
    currentId = row.parent_delegation_id || null
  }
  return { delegationIds, agentIds }
}

/**
 * Why the delegated authority a playbook names cannot back these response scopes now, or null
 * when it can. Runs inside the caller's transaction. The playbook's delegation must be a
 * delegation row of this tenant, active, on a live bound chain (checkBoundAuthorityChain, the
 * checker /evaluate uses), and must grant every scope under the SDK scope matcher
 * (scopeAuthorizes), comparing scope with scope. The playbook's subject must be on that
 * delegation's bound path: the delegation or one of its bound ancestors for a delegation subject,
 * its child agent or one of the chain's grantors for an agent subject. The delegation's child is
 * the agent that exercises the responses, so its posture must allow every scope.
 *
 * This is authority to act. It is not permission to waive the high-risk guard (guard-waiver.ts).
 */
export function playbookAuthorityProblem(
  tenantId: string,
  pb: { delegationId: string; subjectKind: PlaybookSubjectKind; subjectId: string },
  scopes: string[],
  scopeAuthorizes: ScopeAuthorizes,
): { code: string; reason: string } | null {
  const db = getDB()
  const delegation = db.prepare(
    `SELECT id, child_agent_id, scope, status FROM delegations WHERE tenant_id = ? AND id = ?`,
  ).get(tenantId, pb.delegationId) as any
  if (!delegation) {
    return { code: 'playbook_delegation_not_found', reason: `Delegation "${pb.delegationId}" is not a delegation of this tenant` }
  }
  if (delegation.status !== 'active') {
    return { code: 'playbook_delegation_inactive', reason: `Delegation "${pb.delegationId}" is ${delegation.status}` }
  }
  const chain = checkBoundAuthorityChain(db, tenantId, delegation.id)
  if (!chain.ok) {
    return { code: 'playbook_chain_invalid', reason: `Delegation authority chain is invalid (code=${chain.code}, hop=${chain.hop})` }
  }
  const path = boundPath(tenantId, delegation.id)
  const onPath = pb.subjectKind === 'agent' ? path.agentIds.has(pb.subjectId) : path.delegationIds.has(pb.subjectId)
  if (!onPath) {
    return { code: 'playbook_subject_off_chain', reason: `Subject ${pb.subjectKind} "${pb.subjectId}" is not on the bound path of delegation "${pb.delegationId}"` }
  }
  const granted = String(delegation.scope || '').split(',').map((s: string) => s.trim()).filter(Boolean)
  for (const scope of scopes) {
    if (!scopeAuthorizes(granted, scope)) {
      return { code: 'playbook_scope_not_delegated', reason: `Scope "${scope}" is not granted by delegation "${pb.delegationId}"` }
    }
  }
  const actor = db.prepare(`SELECT status, restricted_scopes FROM agents WHERE tenant_id = ? AND agent_id = ?`)
    .get(tenantId, delegation.child_agent_id) as any
  for (const scope of scopes) {
    const denial = actingAgentPostureDenial(actor, scope)
    if (denial) {
      return { code: 'playbook_agent_posture', reason: `Acting agent "${delegation.child_agent_id}" (${denial.code}): ${denial.reason}` }
    }
  }
  return null
}

function validResponses(responses: unknown): responses is PlaybookResponse[] {
  return Array.isArray(responses) && responses.length > 0 && responses.every((r: any) =>
    r && typeof r.responseId === 'string' && r.responseId !== '' &&
    typeof r.action === 'string' && r.action !== '' &&
    typeof r.scope === 'string' && r.scope.trim() !== '')
}

/** Initialize playbook registry tables. Idempotent; call once at startup. */
export function initPlaybookTables(): void {
  const db = getDB()
  db.exec(`
    CREATE TABLE IF NOT EXISTS gc2_playbooks (
      playbook_id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      name TEXT NOT NULL,
      trigger TEXT NOT NULL,
      authorized_responses TEXT NOT NULL,
      delegation_id TEXT NOT NULL,
      subject_kind TEXT NOT NULL,
      subject_id TEXT NOT NULL,
      signed_epoch INTEGER NOT NULL,
      expires_at TEXT NOT NULL,
      record_signature TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'live',
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_gc2_playbooks_tenant ON gc2_playbooks(tenant_id, status);
    CREATE INDEX IF NOT EXISTS idx_gc2_playbooks_trigger ON gc2_playbooks(tenant_id, trigger);

    CREATE TABLE IF NOT EXISTS gc2_playbook_fires (
      fire_id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      playbook_id TEXT NOT NULL,
      response_id TEXT NOT NULL,
      trigger_digest TEXT NOT NULL,
      stamped_epoch INTEGER NOT NULL,
      sink_allowed_at_fire INTEGER NOT NULL,
      review_state TEXT NOT NULL DEFAULT 'pending_review',
      fired_at TEXT NOT NULL DEFAULT (datetime('now')),
      reviewed_at TEXT,
      reviewed_by TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_gc2_fires_tenant ON gc2_playbook_fires(tenant_id, review_state);
  `)
}

/**
 * Register a customer pre-signed playbook. The caller has already created the
 * scoped delegation via the SDK (createDelegation/subDelegate from the customer
 * root); this records it and binds it to the CURRENT subject epoch.
 *
 * We never widen: the named delegation must be a live delegation of this tenant that
 * grants every authorized response scope, with the subject on its bound path and its
 * acting agent's posture allowing each scope (playbookAuthorityProblem). The check and
 * the insert share one IMMEDIATE transaction. Registration is a record, not an
 * authority grant, and it does not waive the high-risk guard (guard-waiver.ts).
 * Throws PlaybookAuthorityError when the responses or the authority do not hold.
 */
export function registerPlaybook(opts: {
  tenantId: string
  name: string
  trigger: string
  authorizedResponses: PlaybookResponse[]
  delegationId: string
  subjectKind: PlaybookSubjectKind
  subjectId: string
  /** TTL in hours; the playbook is inert after this even with no epoch bump. */
  ttlHours: number
  /** The SDK-backed scope matcher, used to check the delegation grants every response scope. */
  scopeAuthorizes: ScopeAuthorizes
}): SignedPlaybook {
  if (!validResponses(opts.authorizedResponses)) {
    throw new PlaybookAuthorityError('playbook_responses_invalid',
      'authorized_responses must be a non-empty array of { responseId, action, scope } with non-empty strings')
  }
  const db = getDB()
  return db.transaction((): SignedPlaybook => {
    const problem = playbookAuthorityProblem(opts.tenantId, opts, opts.authorizedResponses.map(r => r.scope), opts.scopeAuthorizes)
    if (problem) throw new PlaybookAuthorityError(problem.code, problem.reason)
    const playbookId = randomUUID()
    const createdAt = new Date().toISOString()
    const expiresAt = new Date(Date.now() + opts.ttlHours * 3600_000).toISOString()

    // Bind to the CURRENT epoch of the customer subject. The kill is a future
    // epoch bump making this signed epoch stale at the sink.
    const signedEpoch = getCurrentEpochSeam(opts.tenantId, opts.subjectKind, opts.subjectId)

    const unsigned = {
      playbookId,
      tenantId: opts.tenantId,
      name: opts.name,
      trigger: opts.trigger,
      authorizedResponses: opts.authorizedResponses,
      delegationId: opts.delegationId,
      subjectKind: opts.subjectKind,
      subjectId: opts.subjectId,
      signedEpoch,
      expiresAt,
      createdAt,
    }
    // Gateway record signature is for AUDIT of the registry row only. It is NOT the
    // authority: authority is the customer-signed delegation (opts.delegationId).
    const recordSignature = getGatewayIdentity().sign(unsigned)

    db.prepare(`
      INSERT INTO gc2_playbooks
        (playbook_id, tenant_id, name, trigger, authorized_responses, delegation_id,
         subject_kind, subject_id, signed_epoch, expires_at, record_signature, status, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'live', ?)
    `).run(
      playbookId, opts.tenantId, opts.name, opts.trigger,
      JSON.stringify(opts.authorizedResponses), opts.delegationId,
      opts.subjectKind, opts.subjectId, signedEpoch, expiresAt, recordSignature, createdAt,
    )

    return { ...unsigned, recordSignature, status: 'live' }
  }).immediate()
}

function rowToPlaybook(row: any): SignedPlaybook {
  return {
    playbookId: row.playbook_id,
    tenantId: row.tenant_id,
    name: row.name,
    trigger: row.trigger,
    authorizedResponses: JSON.parse(row.authorized_responses),
    delegationId: row.delegation_id,
    subjectKind: row.subject_kind,
    subjectId: row.subject_id,
    signedEpoch: row.signed_epoch,
    expiresAt: row.expires_at,
    recordSignature: row.record_signature,
    status: row.status,
    createdAt: row.created_at,
  }
}

/**
 * Is a playbook LIVE at the sink right now? This is the offline-style check the
 * gateway uses for "checks-before" coordination; the AUTHORITATIVE version is the
 * sink running B2 tokenEpochGuard against the response's ephemeral token. The two
 * agree by construction: both compare the stamped epoch to the current epoch.
 *
 * Live iff: not past TTL AND the signed epoch is still current (no kill, no root
 * rotation bumped the subject past it). Pure read; no mutation.
 */
export function isPlaybookLive(pb: SignedPlaybook, now: number = Date.now()): {
  live: boolean
  reason: string
} {
  const expiresAt = Date.parse(pb.expiresAt)
  if (!Number.isFinite(expiresAt)) {
    return { live: false, reason: 'playbook expiry unreadable' }
  }
  if (expiresAt <= now) {
    return { live: false, reason: 'playbook expired (past TTL)' }
  }
  // Sink-style epoch check via the B2 seam. A stale signed epoch means the
  // customer killed it (epoch bump) or a root rotation cascaded past it.
  const guard = tokenEpochGuardSeam({
    tenantId: pb.tenantId,
    subjectKind: pb.subjectKind,
    subjectId: pb.subjectId,
    epoch: pb.signedEpoch,
  })
  if (!guard.allowed) {
    return { live: false, reason: `sink would deny: ${guard.reason}` }
  }
  return { live: true, reason: 'live' }
}

/**
 * Find a live registry entry for the given (trigger, scope). Returns the oldest
 * readable live playbook with a response for that scope, or null. A registry
 * lookup only: it does not check the delegated authority the playbook names and
 * is not an authorization decision. fireResponse makes that decision, and no
 * registry entry waives the high-risk guard (guard-waiver.ts).
 */
export function findAuthorizingPlaybook(
  tenantId: string,
  trigger: string,
  scope: string,
  now: number = Date.now(),
): { playbook: SignedPlaybook; response: PlaybookResponse } | null {
  return livePlaybooksFor(tenantId, trigger, scope, now)[0] ?? null
}

// Every live registry entry for (trigger, scope), oldest first. Registry facts only: the
// authority each one names is checked separately by playbookAuthorityProblem.
function livePlaybooksFor(
  tenantId: string,
  trigger: string,
  scope: string,
  now: number,
): Array<{ playbook: SignedPlaybook; response: PlaybookResponse }> {
  const db = getDB()
  const rows = db.prepare(
    `SELECT * FROM gc2_playbooks WHERE tenant_id = ? AND trigger = ? AND status = 'live' ORDER BY created_at ASC, playbook_id ASC`,
  ).all(tenantId, trigger) as any[]
  const out: Array<{ playbook: SignedPlaybook; response: PlaybookResponse }> = []
  for (const row of rows) {
    const pb = readablePlaybook(row)
    if (!pb || !isPlaybookLive(pb, now).live) continue
    const resp = pb.authorizedResponses.find(r => r.scope === scope)
    if (resp) out.push({ playbook: pb, response: resp })
  }
  return out
}

// A stored row as a playbook, or null when it cannot be read: its responses do not parse or do not
// have the shape registration requires. Checked before any response is searched, so one unreadable
// row never stops the others from being considered.
function readablePlaybook(row: any): SignedPlaybook | null {
  let pb: SignedPlaybook
  try { pb = rowToPlaybook(row) } catch { return null }
  return validResponses(pb.authorizedResponses) ? pb : null
}

/**
 * Does ANY live playbook cover this scope for this tenant, under any trigger?
 * A registry fact only. It is not a guard waiver: the pre-flight guard resolves
 * `coveredBySignedPlaybook` through playbookWaivesHighRiskGuard (guard-waiver.ts),
 * which no registry entry satisfies in this release. Pure read.
 */
export function scopeCoveredByLivePlaybook(
  tenantId: string,
  scope: string,
  now: number = Date.now(),
): boolean {
  const db = getDB()
  const rows = db.prepare(
    `SELECT * FROM gc2_playbooks WHERE tenant_id = ? AND status = 'live'`,
  ).all(tenantId) as any[]
  for (const row of rows) {
    const pb = readablePlaybook(row)
    if (!pb || !isPlaybookLive(pb, now).live) continue
    for (const resp of pb.authorizedResponses) {
      if (resp.scope === scope) return true
    }
  }
  return false
}

/**
 * Fire a pre-authorized response from a live playbook. This is the ONLY way a
 * hosted emergency response runs, and it fires ONLY a response the customer
 * pre-signed. A fire:
 *
 *  1. requires a LIVE playbook that authorizes (trigger, response). If none, it
 *     refuses - there is no free-form incident response.
 *  2. stamps the response's ephemeral token at the playbook's signed epoch
 *     (TODO(W2-B3) for the SDK ephemeral-token signature; the epoch is real now).
 *  3. records the fire with review_state = 'pending_review' - MANDATORY POST-
 *     REVIEW. The fire is never auto-closed.
 *  4. emits a 'playbook_triggered' event.
 *
 * It does NOT, by itself, perform a high-risk side effect. A response whose
 * action is high-risk (e.g. 'recommend_freeze') produces a RECOMMENDATION routed
 * through layer (b); it never silently revokes or freezes. The customer kill and
 * the sink epoch check remain the only authority that stops in-flight tokens.
 */
export function fireResponse(opts: {
  tenantId: string
  trigger: string
  responseScope: string
  triggerPayload: unknown
  now?: number
  /** The SDK-backed scope matcher, used to recheck the delegation grants every response scope. */
  scopeAuthorizes: ScopeAuthorizes
}): { fired: boolean; reason: string; code?: string; record?: PlaybookFireRecord } {
  const db = getDB()
  const triggerDigest = createHash('sha256')
    .update(JSON.stringify(opts.triggerPayload ?? null))
    .digest('hex')

  // The playbook is selected, the authority it names is rechecked and the fire is recorded in one
  // IMMEDIATE transaction, so a revocation, suspension, restriction or kill that commits first is
  // part of the decision. The clock is read under the write lock, so a playbook whose TTL passes
  // while the fire waits for the lock does not fire. Every candidate is checked as it stands now,
  // with the same checks registration applies to all its responses, including playbooks stored
  // before registration checked anything.
  type FireOutcome =
    | { fired: false; reason: string; code?: string }
    | { fired: true; record: PlaybookFireRecord; playbook: SignedPlaybook; response: PlaybookResponse }
  const outcome = db.transaction((): FireOutcome => {
    const now = opts.now ?? Date.now()
    const candidates = livePlaybooksFor(opts.tenantId, opts.trigger, opts.responseScope, now)
    if (candidates.length === 0) {
      return {
        fired: false,
        reason:
          'no live signed playbook authorizes this (trigger, scope). ' +
          'No free-form incident response exists outside a signed playbook.',
      }
    }
    let firstProblem: { code: string; reason: string } | null = null
    let match: { playbook: SignedPlaybook; response: PlaybookResponse } | null = null
    for (const candidate of candidates) {
      // Candidates are readable by construction (readablePlaybook), so every stored scope is a string.
      const stored = candidate.playbook.authorizedResponses
      const problem = playbookAuthorityProblem(opts.tenantId, candidate.playbook, stored.map(r => r.scope), opts.scopeAuthorizes)
      if (!problem) { match = candidate; break }
      if (!firstProblem) firstProblem = problem
    }
    if (!match) {
      return {
        fired: false,
        code: firstProblem!.code,
        reason: `no live playbook for this (trigger, scope) has valid delegated authority: ${firstProblem!.reason}`,
      }
    }
    const { playbook, response } = match

    // Stamp the ephemeral token at the playbook's signed epoch and confirm the
    // sink would honor it RIGHT NOW (it will, since the candidates are already
    // filtered to live; we re-check to record the sink verdict in the fire row).
    const stampedEpoch = playbook.signedEpoch
    const sinkGuard = tokenEpochGuardSeam({
      tenantId: playbook.tenantId,
      subjectKind: playbook.subjectKind,
      subjectId: playbook.subjectId,
      epoch: stampedEpoch,
    })

    const fireId = randomUUID()
    const firedAt = new Date(now).toISOString()

    const record: PlaybookFireRecord = {
      fireId,
      tenantId: playbook.tenantId,
      playbookId: playbook.playbookId,
      responseId: response.responseId,
      triggerDigest,
      stampedEpoch,
      sinkAllowedAtFire: sinkGuard.allowed,
      reviewState: 'pending_review',
      firedAt,
      reviewedAt: null,
      reviewedBy: null,
    }

    db.prepare(`
      INSERT INTO gc2_playbook_fires
        (fire_id, tenant_id, playbook_id, response_id, trigger_digest, stamped_epoch,
         sink_allowed_at_fire, review_state, fired_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'pending_review', ?)
    `).run(
      fireId, playbook.tenantId, playbook.playbookId, response.responseId,
      triggerDigest, stampedEpoch, sinkGuard.allowed ? 1 : 0, firedAt,
    )
    return { fired: true, record, playbook, response }
  }).immediate()

  if (outcome.fired === false) {
    return { fired: false, reason: outcome.reason, ...(outcome.code ? { code: outcome.code } : {}) }
  }
  const { record, playbook, response } = outcome
  try {
    getEventBus().emit(playbook.tenantId, {
      type: 'playbook_triggered',
      data: {
        playbook_id: playbook.playbookId,
        response_id: response.responseId,
        action: response.action,
        scope: response.scope,
        stamped_epoch: record.stampedEpoch,
        sink_allowed: record.sinkAllowedAtFire,
        review_state: 'pending_review',
      },
    })
  } catch { /* event emit must not break a fire */ }

  return { fired: true, reason: 'fired pre-authorized response (post-review pending)', record }
}

/**
 * Customer kill: bump the customer-subject epoch so every playbook signed at the
 * prior epoch is stale at the SINK. This is the C1 unilateral kill. Crucially:
 *
 *  - the kill is the CUSTOMER's action (bumpedBy = the authenticated customer),
 *  - enforcement is OFFLINE at the sink (epoch check), NOT a gateway call,
 *  - there is NO AEOESS action in the kill path: AEOESS does not approve, gate,
 *    or relay. The gateway merely records that the registry rows are now stale.
 *
 * After this returns, isPlaybookLive() and the sink agree the killed playbooks
 * are dead, because both read the bumped epoch.
 */
export function customerKillPlaybooks(opts: {
  tenantId: string
  subjectKind: PlaybookSubjectKind
  subjectId: string
  /** The AUTHENTICATED customer principal performing the kill. Required. */
  killedBy: string
  reason?: string
}): { newEpoch: number; killedPlaybookIds: string[] } {
  if (!opts.killedBy) {
    throw new Error('customerKillPlaybooks requires an authenticated killedBy (the customer)')
  }
  // The epoch bump IS the kill. B2 owns the epoch logic; we call the seam with
  // the customer as the actor. No gateway-side enforcement decision is taken.
  const bump = bumpEpochSeam(opts.tenantId, opts.subjectKind, opts.subjectId, {
    reason: `customer_kill: ${opts.reason ?? 'unilateral playbook kill'}`,
    bumpedBy: opts.killedBy,
  })

  // Mark the now-stale registry rows. This is bookkeeping only; the SINK already
  // denies them via the epoch check. We do NOT touch the customer's delegation.
  const db = getDB()
  const stale = db.prepare(
    `SELECT playbook_id FROM gc2_playbooks
     WHERE tenant_id = ? AND subject_kind = ? AND subject_id = ?
       AND status = 'live' AND signed_epoch < ?`,
  ).all(opts.tenantId, opts.subjectKind, opts.subjectId, bump.newEpoch) as any[]
  const killedPlaybookIds = stale.map(r => r.playbook_id)
  if (killedPlaybookIds.length > 0) {
    const placeholders = killedPlaybookIds.map(() => '?').join(',')
    db.prepare(
      `UPDATE gc2_playbooks SET status = 'killed' WHERE playbook_id IN (${placeholders})`,
    ).run(...killedPlaybookIds)
  }

  return { newEpoch: bump.newEpoch, killedPlaybookIds }
}

/**
 * Record the MANDATORY post-review of a fired playbook response. A fire is never
 * auto-closed; a human must review it. `actionTaken` distinguishes a review that
 * found the response correct from one that required follow-up. Returns false if
 * the fire is unknown or already reviewed.
 */
export function reviewFire(opts: {
  tenantId: string
  fireId: string
  reviewedBy: string
  actionTaken: boolean
  notes?: string
}): { reviewed: boolean; reason: string } {
  if (!opts.reviewedBy) return { reviewed: false, reason: 'reviewedBy required' }
  const db = getDB()
  const row = db.prepare(
    `SELECT review_state FROM gc2_playbook_fires WHERE tenant_id = ? AND fire_id = ?`,
  ).get(opts.tenantId, opts.fireId) as any
  if (!row) return { reviewed: false, reason: 'fire not found' }
  if (row.review_state !== 'pending_review') {
    return { reviewed: false, reason: `already ${row.review_state}` }
  }
  const newState: PlaybookReviewState = opts.actionTaken ? 'reviewed_action_taken' : 'reviewed_ok'
  db.prepare(
    `UPDATE gc2_playbook_fires SET review_state = ?, reviewed_at = ?, reviewed_by = ?
     WHERE tenant_id = ? AND fire_id = ?`,
  ).run(newState, new Date().toISOString(), opts.reviewedBy, opts.tenantId, opts.fireId)
  return { reviewed: true, reason: newState }
}

/** Fires still awaiting the mandatory post-review. Surfaced for the dashboard. */
export function pendingReviews(tenantId: string): PlaybookFireRecord[] {
  const db = getDB()
  const rows = db.prepare(
    `SELECT * FROM gc2_playbook_fires WHERE tenant_id = ? AND review_state = 'pending_review'
     ORDER BY fired_at ASC`,
  ).all(tenantId) as any[]
  return rows.map(r => ({
    fireId: r.fire_id,
    tenantId: r.tenant_id,
    playbookId: r.playbook_id,
    responseId: r.response_id,
    triggerDigest: r.trigger_digest,
    stampedEpoch: r.stamped_epoch,
    sinkAllowedAtFire: !!r.sink_allowed_at_fire,
    reviewState: r.review_state,
    firedAt: r.fired_at,
    reviewedAt: r.reviewed_at,
    reviewedBy: r.reviewed_by,
  }))
}

export function getPlaybook(tenantId: string, playbookId: string): SignedPlaybook | null {
  const db = getDB()
  const row = db.prepare(
    `SELECT * FROM gc2_playbooks WHERE tenant_id = ? AND playbook_id = ?`,
  ).get(tenantId, playbookId) as any
  return row ? rowToPlaybook(row) : null
}
