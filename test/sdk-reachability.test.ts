// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// GHSA-r2fw-x6mg-f6h8 (agent-passport-system < 6.0.0, the gateway pins 3.3.1) lists 65 TypeScript
// surfaces whose verification results could succeed without the trust, linkage, context or time
// conditions they implied. The gateway's assessment: no route passes a caller-controlled artifact to
// one of them in a way that changes an authorization result. This test keeps the facts that
// assessment rests on true, and fails when code changes them so the assessment is redone.
//
// Assumptions, stated so they can be checked:
//   - Reachability is static: every relative import (static, re-export or dynamic with a literal
//     path) from src/server.ts. Code loaded another way is not seen.
//   - A surface counts as reached when its name appears anywhere in a reached file, comments included,
//     so the test errs toward flagging.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, existsSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'

const SRC = resolve('src')
const AFFECTED = 'activateEscalation activateKeyRotation addApprovalSignature addToFleet assignRole checkArtifactCitations checkEscalatedAction checkPassportGate checkTermsCompliance computeEvidenceAge createApprovalRequest createDelegation createExecutionAttestation createPresentation createVerifiablePresentation createVerifiedGovernanceCredential delegationToVC deriveSAO evaluateApprovalRequest evaluateIBACTuples floorAttestationToVC governIBACIntent importOAuthToken isEscalationActive isExpired isFrameExpired isGovernanceBlockExpired isKeyActive isPassportValid isRetentionExpired isSAOExpired lintTaskFeasibility negotiateCommonGround normalizeTimestamp passportToVC passportToVerifiableCredential receiptToVC resolveVerificationMethod scheduleNextRecurrence validateCredentialLifecycle validateTemporalRights verifyAttestation verifyAttributionConsent verifyChallenge verifyCredentialResponse verifyCrossChainPermit verifyDecisionArtifact verifyDelegation verifyEndorsement verifyEscrowHold verifyExecutionAttestation verifyExecutionEnvelope verifyExecutionReceipt verifyGovernanceArtifact verifyGovernanceCredential verifyPassport verifyPolicyDecision verifyPolicyReceipt verifyPolicyReceiptEnvelope verifyPresentation verifyReceiptContext verifyRuntimeAttestation verifyVC verifyVerifiableCredential verifyVerifiablePresentation'.split(' ')

// Every affected name reached today, and why it does not change an authorization result.
const ASSESSED: Record<string, string> = {
  addApprovalSignature: 'named in a comment in approval/index.ts only',
  checkTermsCompliance: 'named in a comment in destinations/destination-policy.ts only',
  computeEvidenceAge: 'freshness gate: called only with a strict RFC 3339 validAt (parseRfc3339Instant), and the descriptor is caller-asserted',
  createApprovalRequest: 'creates approval requests: the advisory defect is only that timeouts past year 9999 are not refused',
  createDelegation: 'governance delegations the gateway signs itself in memory: only durations past year 9999 are not refused',
  verifyDelegation: 'governance delegations the gateway itself signs with toISOString times, and revocation/inbound.ts, which no route calls',
}

// Modules that import affected surfaces with authorization meaning and must stay unreached.
const MUST_STAY_UNREACHED = [
  'sdk-migrated/core/proxy-gateway.ts', 'sdk-migrated/core/commerce-preflight.ts', 'sdk-migrated/core/context.ts',
  'sdk-migrated/core/data-settlement.ts', 'sdk-migrated/core/data-enforcement.ts', 'gateway/delegation-contracts/contract.ts',
]

function reachable(): Set<string> {
  const pattern = /(?:import|export)\s[^'"]*?from\s+['"](\.[^'"]+)['"]|import\(\s*['"](\.[^'"]+)['"]\s*\)|import\s+['"](\.[^'"]+)['"]/g
  const seen = new Set<string>()
  const stack = [join(SRC, 'server.ts')]
  while (stack.length) {
    const file = stack.pop()!
    if (seen.has(file)) continue
    seen.add(file)
    for (const m of readFileSync(file, 'utf8').matchAll(pattern)) {
      const spec = m[1] ?? m[2] ?? m[3]
      const base = resolve(dirname(file), spec)
      const target = [base.replace(/\.js$/, '.ts'), `${base}.ts`, join(base, 'index.ts')].find(c => c.endsWith('.ts') && existsSync(c))
      if (target && !seen.has(target)) stack.push(target)
    }
  }
  return seen
}

describe('GHSA-r2fw reachability assumptions', () => {
  const files = reachable()
  const text = [...files].map(f => readFileSync(f, 'utf8')).join('\n')

  it('the walk reaches the server and the evaluate route', () => {
    assert.ok(files.has(join(SRC, 'gateway/enforce.ts')))
    assert.ok(files.size > 50, `only ${files.size} files reached, the walk is broken`)
  })

  it('every affected surface the server reaches has a recorded assessment', () => {
    const reached = AFFECTED.filter(name => new RegExp(`\\b${name}\\b`).test(text)).sort()
    assert.deepEqual(reached, Object.keys(ASSESSED).sort(), 'reassess GHSA-r2fw exposure for the changed names')
  })

  it('modules with authorization uses of affected surfaces stay unreached', () => {
    for (const rel of MUST_STAY_UNREACHED) assert.ok(!files.has(join(SRC, rel)), `${rel} is now reachable from server.ts`)
  })
})
