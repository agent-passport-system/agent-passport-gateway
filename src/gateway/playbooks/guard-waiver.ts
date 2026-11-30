// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
/**
 * Whether a registered playbook waives the pre-flight high-risk guard for one request.
 *
 * In this release no playbook does. Waiving the guard needs evidence that the customer approved
 * that waiver for this acting agent and its delegation, checked when the action is admitted. The
 * registry cannot supply that evidence: registration verifies no customer signature (see
 * TODO(W2-B3) in ./index.ts), and a valid delegation is authority to act, not permission to waive
 * a high-risk guard. Until a waiver can be verified and bound to the acting agent, its delegation
 * and the admission transaction, every high-risk scope stays blocked pre-flight. Playbooks
 * registered before this release get no exception either.
 *
 * This module has no imports, so enforce.ts can call it without importing the playbook registry,
 * which imports enforce.ts for its authority checks.
 */
export function playbookWaivesHighRiskGuard(_request: {
  tenantId: string
  agentId: string
  scope: string
}): { waived: boolean; reason: string } {
  return { waived: false, reason: 'playbook_waiver_unverifiable' }
}
