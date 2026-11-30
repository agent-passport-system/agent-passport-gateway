// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
/**
 * The effective admission decision, recorded as its own fact, for every policy evaluation the
 * gateway records. Requests refused before a policy evaluation (input validation, an unknown or
 * inactive agent, a billing limit, an internal error) have neither.
 *
 * /evaluate produces two facts. The policy assessment (policy_evaluations and the evaluation
 * receipt) says what the delegation and the policy allow: the raw verdict. The admission decision
 * says what the gateway let happen: the enforcement mode applied to that verdict, the effective
 * verdict the caller was told, and the amount debited. A mode can turn a raw permit into a block,
 * or let a raw deny through in observe, so the two can differ, and the receipt keeps its meaning.
 *
 * The admission row is written inside the transaction that decides the debit, so the recorded
 * outcome and the budget change commit together or not at all. It records the workflow the request
 * named and both configured modes that applied (the tenant floor and the workflow mode), so the mode
 * that decided can be traced to its configuration.
 *
 * What the fields establish, and what they do not:
 *   record_digest      a sha256 over the canonical form of the recorded fields. It shows the row was
 *                      not changed by itself. It does not authenticate the row: whoever can rewrite
 *                      the database can rewrite the row and its digest together. A signed export is
 *                      separate work.
 *   action_commitment  a sha256 over the action type, target and required scope. It does not bind
 *                      every parameter of an action executed outside the gateway.
 *   decided_at         the gateway's own clock at the decision.
 *
 * Contract for a recorded policy evaluation (raw verdict, mode result, effective verdict, debit):
 *   permit, allowed          -> permit, debit if chargeable
 *   permit, blocked          -> deny, no debit
 *   deny,   let through      -> permit (observe and warn record it), no debit
 *   deny,   blocked          -> deny, no debit
 *   either, config error     -> deny, no debit (mode_error set)
 *   mandatory denial         -> deny, no debit (posture, entity, retired key, pre-flight guard)
 * A raw deny let through in observe is evidence only. It does not authorize or account for an
 * action executed outside the gateway.
 */
import { createHash } from 'node:crypto'
import { canonicalize } from 'agent-passport-system'
import { getDB } from '../db/schema.js'

export { ADMISSION_DECISIONS_DDL } from '../db/schema.js'


export interface AdmissionDecision {
  evaluationId: string
  tenantId: string
  agentId: string
  actionType: string
  actionTarget: string
  scopeRequired: string
  rawVerdict: 'permit' | 'deny'
  /** The workflow_id the request named, or null. */
  workflowId: string | null
  /** The tenant's configured mode or the default, the floor. Null when not resolved. */
  tenantMode: string | null
  tenantModeSource: string | null
  /** The mode configured for the named workflow, or null when it has none. */
  workflowMode: string | null
  /** The mode whose decision applied. */
  mode: string | null
  modeSource: string | null
  modeError: string | null
  risk: string | null
  effect: 'permit' | 'warn' | 'approval_required' | 'block' | 'mandatory_deny'
  effectiveVerdict: 'permit' | 'deny'
  policyReason: string
  modeReason: string | null
  delegationId: string | null
  debitAmount: number
  debitCents: number
  decidedAt: string
}

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')

/** A commitment to the action an evaluation was about. */
export function actionCommitment(actionType: string, actionTarget: string, scopeRequired: string): string {
  return sha256(canonicalize({ action_type: actionType, action_target: actionTarget, scope_required: scopeRequired }))
}

/** The canonical record a digest commits to. Field names match the table columns. */
export function admissionRecord(d: AdmissionDecision) {
  return {
    evaluation_id: d.evaluationId,
    tenant_id: d.tenantId,
    agent_id: d.agentId,
    action_commitment: actionCommitment(d.actionType, d.actionTarget, d.scopeRequired),
    action_type: d.actionType,
    action_target: d.actionTarget,
    scope_required: d.scopeRequired,
    raw_verdict: d.rawVerdict,
    workflow_id: d.workflowId,
    tenant_mode: d.tenantMode,
    tenant_mode_source: d.tenantModeSource,
    workflow_mode: d.workflowMode,
    mode: d.mode,
    mode_source: d.modeSource,
    mode_error: d.modeError,
    risk: d.risk,
    effect: d.effect,
    effective_verdict: d.effectiveVerdict,
    policy_reason: d.policyReason,
    mode_reason: d.modeReason,
    delegation_id: d.delegationId,
    debit_amount: d.debitAmount,
    debit_cents: d.debitCents,
    decided_at: d.decidedAt,
  }
}

export const admissionDigest = (record: ReturnType<typeof admissionRecord>) => sha256(canonicalize(record))

/**
 * Write the admission decision. Must run inside the transaction that decides the debit (or, for a
 * mandatory denial, the one that writes its policy evaluation), so both commit together.
 */
export function recordAdmissionDecision(d: AdmissionDecision): string {
  const db = getDB()
  if (!db.inTransaction) throw new Error('recordAdmissionDecision must run inside the deciding transaction')
  const record = admissionRecord(d)
  const digest = admissionDigest(record)
  db.prepare(`INSERT INTO admission_decisions (evaluation_id, tenant_id, agent_id, action_commitment, action_type, action_target,
      scope_required, raw_verdict, workflow_id, tenant_mode, tenant_mode_source, workflow_mode, mode, mode_source, mode_error, risk,
      effect, effective_verdict, policy_reason, mode_reason, delegation_id, debit_amount, debit_cents, decided_at, record_digest)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(record.evaluation_id, record.tenant_id, record.agent_id, record.action_commitment, record.action_type, record.action_target,
      record.scope_required, record.raw_verdict, record.workflow_id, record.tenant_mode, record.tenant_mode_source, record.workflow_mode,
      record.mode, record.mode_source, record.mode_error, record.risk, record.effect,
      record.effective_verdict, record.policy_reason, record.mode_reason, record.delegation_id, record.debit_amount, record.debit_cents,
      record.decided_at, digest)
  return digest
}

/**
 * A mandatory denial returned before the decision transaction (arrival posture, entity binding,
 * retired key, pre-flight guard): its policy evaluation and its admission decision in one
 * transaction. Returns the admission digest.
 */
export function recordMandatoryDenial(o: {
  evaluationId: string; tenantId: string; agentId: string; actionType: string; actionTarget: string
  scopeRequired: string; reason: string; code: string; durationMs: number; taskClass: string; workflowId?: string | null
}): string {
  const db = getDB()
  return db.transaction(() => {
    db.prepare(`INSERT INTO policy_evaluations (id, tenant_id, agent_id, action_type, action_target, scope_required, verdict, reason, duration_ms, task_class) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(o.evaluationId, o.tenantId, o.agentId, o.actionType, o.actionTarget, o.scopeRequired, 'deny', o.reason, o.durationMs, o.taskClass)
    return recordAdmissionDecision(mandatoryDenialDecision(o))
  }).immediate()
}

export function mandatoryDenialDecision(o: {
  evaluationId: string; tenantId: string; agentId: string; actionType: string; actionTarget: string
  scopeRequired: string; reason: string; code: string; workflowId?: string | null
}): AdmissionDecision {
  // A mandatory denial applies before any mode, so no mode is recorded. The named workflow is.
  return {
    evaluationId: o.evaluationId, tenantId: o.tenantId, agentId: o.agentId,
    actionType: o.actionType, actionTarget: o.actionTarget, scopeRequired: o.scopeRequired,
    rawVerdict: 'deny', workflowId: o.workflowId ?? null, tenantMode: null, tenantModeSource: null, workflowMode: null, mode: null, modeSource: null, modeError: null, risk: null,
    effect: 'mandatory_deny', effectiveVerdict: 'deny', policyReason: o.reason, modeReason: o.code,
    delegationId: null, debitAmount: 0, debitCents: 0, decidedAt: new Date().toISOString(),
  }
}

/** Read one admission decision of a tenant and check its digest against the stored fields. */
export function getAdmissionDecision(tenantId: string, evaluationId: string) {
  const row = getDB().prepare(`SELECT * FROM admission_decisions WHERE tenant_id = ? AND evaluation_id = ?`).get(tenantId, evaluationId) as any
  if (!row) return null
  const { record_digest, ...fields } = row
  return { ...fields, record_digest, digest_matches: admissionDigest(fields) === record_digest }
}
