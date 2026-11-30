// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// G-C2 layer (c): customer pre-signed incident playbooks (constraint C1).
//
// Tests: a playbook fires ONLY pre-authorized actions; post-review is enforced;
// a high-risk action is blocked when no signed playbook covers it; the customer
// kill denies the playbook AT THE SINK (offline epoch check) with no gateway
// call in the kill path; root-rotation cascade-revokes stale playbooks.
//
// 0.5.3: a playbook names a real delegation of the tenant. Registration and every
// fire check that delegation, its bound chain, its grant of the response scope, the
// subject's place on its bound path and the acting agent's posture. No registered
// playbook waives the high-risk guard (guard-waiver.ts).

import { describe, it, before, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import { initDB, getDB } from '../src/db/schema.js'
import { initLineageTables } from '../src/gateway/lineage.js'
import { initGatewayIdentity } from '../src/gateway/identity.js'
import { createTenant } from '../src/auth/api-keys.js'
import { getScopeAuthorizes } from '../src/gateway/enforce.js'
import { playbookWaivesHighRiskGuard } from '../src/gateway/playbooks/guard-waiver.js'
import {
  initPlaybookTables,
  registerPlaybook,
  fireResponse,
  PlaybookAuthorityError,
  type ScopeAuthorizes,
  customerKillPlaybooks,
  reviewFire,
  pendingReviews,
  isPlaybookLive,
  scopeCoveredByLivePlaybook,
  findAuthorizingPlaybook,
  type PlaybookResponse,
} from '../src/gateway/playbooks/index.js'
import {
  getCurrentEpochSeam,
  tokenEpochGuardSeam,
} from '../src/gateway/playbooks/b2-seam.js'
import {
  evaluateGuards,
  isScopeHighRisk,
  DEFAULT_HIGH_RISK_SCOPES,
  type GuardContext,
} from '../src/gateway/guards/index.js'

let TENANT = ''
let scopeAuthorizes: ScopeAuthorizes
// owner --SUBJECT--> ops --DELEGATION--> responder. The subject is the customer root
// delegation, an ancestor on DELEGATION's bound path. The responder exercises the responses.
const SUBJECT = 'customer-root-delegation-1'
const DELEGATION = 'cust-signed-delegation-abc'
const OWNER = 'customer-owner'
const OPS = 'customer-ops'
const RESPONDER = 'hosted-responder'
const FIXTURE_SCOPE = 'governance:route_alert,governance:recommend,revocation:execute'

const RESPONSES: PlaybookResponse[] = [
  { responseId: 'r1', action: 'route_alert', scope: 'governance:route_alert' },
  { responseId: 'r2', action: 'recommend_freeze', scope: 'governance:recommend' },
]

before(async () => {
  initDB(':memory:')
  initLineageTables()
  initGatewayIdentity()
  initPlaybookTables()
  TENANT = createTenant({ name: 'playbook-test', email: 'playbook-test@test.local' }).tenant.id
  scopeAuthorizes = await getScopeAuthorizes()
  const db = getDB()
  for (const a of [OWNER, OPS, RESPONDER]) {
    db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, is_root) VALUES (?, ?, ?, ?, 'active', ?)`)
      .run(`row-${a}`, TENANT, a, `pk-${a}`, a === OWNER ? 1 : 0)
  }
  db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status) VALUES (?, ?, ?, ?, ?, 'active')`)
    .run(SUBJECT, TENANT, OWNER, OPS, 'governance:route_alert,governance:recommend,revocation:execute')
  db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status, parent_delegation_id) VALUES (?, ?, ?, ?, ?, 'active', ?)`)
    .run(DELEGATION, TENANT, OPS, RESPONDER, 'governance:route_alert,governance:recommend,revocation:execute', SUBJECT)
})

beforeEach(() => {
  const db = getDB()
  db.exec(`DELETE FROM gc2_playbooks; DELETE FROM gc2_playbook_fires;`)
  // Reset the customer-subject epoch counter so kill tests start clean.
  db.prepare(`DELETE FROM gateway_config WHERE key LIKE 'epoch:delegation:%'`).run()
  // Restore the authority fixtures a test may have changed.
  db.prepare(`UPDATE agents SET status = 'active', restricted_scopes = NULL WHERE tenant_id = ?`).run(TENANT)
  db.prepare(`UPDATE delegations SET status = 'active', revoked_at = NULL, scope = ? WHERE tenant_id = ?`).run(FIXTURE_SCOPE, TENANT)
})

function fire(responseScope: string, trigger = 'integration_health:degraded', triggerPayload: unknown = null) {
  return fireResponse({ tenantId: TENANT, trigger, responseScope, triggerPayload, scopeAuthorizes })
}

function register(ttlHours = 24) {
  return registerPlaybook({
    tenantId: TENANT,
    name: 'incident-containment',
    trigger: 'integration_health:degraded',
    authorizedResponses: RESPONSES,
    delegationId: DELEGATION,
    subjectKind: 'delegation',
    subjectId: SUBJECT,
    ttlHours,
    scopeAuthorizes,
  })
}

describe('G-C2 playbooks - registration binds to the current epoch', () => {
  it('records the signed epoch and is live at registration', () => {
    const pb = register()
    assert.equal(pb.status, 'live')
    assert.equal(pb.signedEpoch, getCurrentEpochSeam(TENANT, 'delegation', SUBJECT))
    assert.equal(isPlaybookLive(pb).live, true)
    assert.ok(pb.recordSignature.length > 0)
  })
})

describe('G-C2 playbooks - fires ONLY pre-authorized actions', () => {
  it('fires a pre-authorized response', () => {
    register()
    const r = fire('governance:route_alert', 'integration_health:degraded', { detail: 'x' })
    assert.equal(r.fired, true)
    assert.equal(r.record?.reviewState, 'pending_review')
    assert.equal(r.record?.sinkAllowedAtFire, true)
  })

  it('REFUSES a response that is not in the signed playbook (no free-form response)', () => {
    register()
    const r = fire('revocation:execute') // not an authorized response scope
    assert.equal(r.fired, false)
    assert.match(r.reason, /no live signed playbook/)
  })

  it('REFUSES a response under a trigger no playbook is registered for', () => {
    register()
    const r = fire('governance:route_alert', 'some_other_trigger')
    assert.equal(r.fired, false)
  })
})

describe('G-C2 playbooks - high-risk blocked when no signed playbook covers it', () => {
  it('scopeCoveredByLivePlaybook is false for an uncovered high-risk scope', () => {
    register() // covers governance:route_alert + governance:recommend, NOT revocation:execute
    assert.equal(scopeCoveredByLivePlaybook(TENANT, 'revocation:execute'), false)
  })
  it('scopeCoveredByLivePlaybook is true for a covered scope', () => {
    register()
    assert.equal(scopeCoveredByLivePlaybook(TENANT, 'governance:route_alert'), true)
  })
})

describe('G-C2 playbooks - mandatory post-review enforced', () => {
  it('a fire starts pending_review and must be reviewed', () => {
    register()
    const r = fire('governance:route_alert')
    const fireId = r.record!.fireId
    assert.equal(pendingReviews(TENANT).length, 1)

    const reviewed = reviewFire({ tenantId: TENANT, fireId, reviewedBy: 'ops@customer', actionTaken: false })
    assert.equal(reviewed.reviewed, true)
    assert.equal(reviewed.reason, 'reviewed_ok')
    assert.equal(pendingReviews(TENANT).length, 0)
  })

  it('a fire cannot be reviewed twice', () => {
    register()
    const r = fire('governance:route_alert')
    const fireId = r.record!.fireId
    reviewFire({ tenantId: TENANT, fireId, reviewedBy: 'ops', actionTaken: true })
    const again = reviewFire({ tenantId: TENANT, fireId, reviewedBy: 'ops', actionTaken: true })
    assert.equal(again.reviewed, false)
    assert.match(again.reason, /already/)
  })

  it('review requires a reviewer principal', () => {
    register()
    const r = fire('governance:route_alert')
    const bad = reviewFire({ tenantId: TENANT, fireId: r.record!.fireId, reviewedBy: '', actionTaken: false })
    assert.equal(bad.reviewed, false)
  })
})

describe('G-C2 playbooks - customer kill is SINK-ENFORCED OFFLINE, no AEOESS in the path', () => {
  it('killing bumps the epoch so the signed epoch is stale at the sink', () => {
    const pb = register()
    // Before kill: the sink would honor the playbook's stamped epoch.
    assert.equal(tokenEpochGuardSeam({ tenantId: TENANT, subjectKind: 'delegation', subjectId: SUBJECT, epoch: pb.signedEpoch }).allowed, true)

    // The CUSTOMER kills, authenticated as themselves. No gateway approval, no
    // AEOESS actor: killedBy is the customer principal.
    const kill = customerKillPlaybooks({ tenantId: TENANT, subjectKind: 'delegation', subjectId: SUBJECT, killedBy: 'customer-admin@acme', reason: 'incident over' })
    assert.ok(kill.killedPlaybookIds.includes(pb.playbookId))

    // After kill: the SINK (offline epoch check) now denies the stamped epoch.
    // This is the enforcement point - no gateway call is needed for the sink to
    // deny; tokenEpochGuardSeam reads only the epoch counter.
    const sink = tokenEpochGuardSeam({ tenantId: TENANT, subjectKind: 'delegation', subjectId: SUBJECT, epoch: pb.signedEpoch })
    assert.equal(sink.allowed, false)
    assert.match(sink.reason, /stale epoch/)
  })

  it('a killed playbook can no longer fire and is not live', () => {
    const pb = register()
    customerKillPlaybooks({ tenantId: TENANT, subjectKind: 'delegation', subjectId: SUBJECT, killedBy: 'customer-admin@acme' })

    // The registry row is marked killed AND the live check (sink-style) fails.
    const live = isPlaybookLive({ ...pb })
    assert.equal(live.live, false)

    const r = fire('governance:route_alert')
    assert.equal(r.fired, false, 'a killed playbook must not fire')
  })

  it('refuses a kill with no authenticated customer actor', () => {
    register()
    assert.throws(() => customerKillPlaybooks({ tenantId: TENANT, subjectKind: 'delegation', subjectId: SUBJECT, killedBy: '' }))
  })
})

describe('G-C2 playbooks - root rotation cascade-revokes stale playbooks', () => {
  it('a later epoch bump (root rotation) makes a prior-epoch playbook stale at the sink', () => {
    const pb = register()
    // Simulate a root rotation: an authenticated actor bumps the subject epoch
    // (this is what the B2 GEMS engine does on root rotation). The playbook was
    // signed at the prior epoch and is now stale.
    customerKillPlaybooks({ tenantId: TENANT, subjectKind: 'delegation', subjectId: SUBJECT, killedBy: 'root-rotation-actor', reason: 'root rotated' })
    assert.equal(findAuthorizingPlaybook(TENANT, 'integration_health:degraded', 'governance:route_alert'), null)
    assert.equal(isPlaybookLive(pb).live, false)
  })
})

describe('G-C2 layers (a)+(c) integration - no registered playbook waives the high-risk guard', () => {
  // This mirrors EXACTLY what enforce.ts does pre-flight: resolve high-risk,
  // resolve the waiver through playbookWaivesHighRiskGuard, then run the compiled guard.
  function guardForHighRiskScope(scope: string): GuardContext {
    const isHighRisk = isScopeHighRisk(scope, DEFAULT_HIGH_RISK_SCOPES)
    const covered = isHighRisk ? playbookWaivesHighRiskGuard({ tenantId: TENANT, agentId: RESPONDER, scope }).waived : false
    return {
      agentStatus: 'active',
      scopeRequired: scope,
      actionType: scope,
      estimatedCost: 0,
      isHighRisk,
      coveredBySignedPlaybook: covered,
      costCeiling: 0,
    }
  }

  it('a high-risk action is BLOCKED pre-flight when no signed playbook covers it', () => {
    // A playbook covering only governance scopes does NOT cover revocation:execute.
    registerPlaybook({
      tenantId: TENANT, name: 'pb', trigger: 'integration_health:degraded',
      authorizedResponses: RESPONSES, delegationId: DELEGATION, subjectKind: 'delegation', subjectId: SUBJECT, ttlHours: 24, scopeAuthorizes,
    })
    const decision = evaluateGuards(guardForHighRiskScope('revocation:execute'))
    assert.equal(decision.verdict, 'block')
    assert.equal(decision.code, 'guard_high_risk_unsigned')
  })

  it('the same high-risk action stays BLOCKED when a live, validly registered playbook covers its scope', () => {
    // A playbook whose authorized response covers revocation:execute, backed by a live delegation.
    registerPlaybook({
      tenantId: TENANT, name: 'pb-revoke', trigger: 'breach:confirmed',
      authorizedResponses: [{ responseId: 'r', action: 'execute_revocation', scope: 'revocation:execute' }],
      delegationId: DELEGATION, subjectKind: 'delegation', subjectId: SUBJECT, ttlHours: 24, scopeAuthorizes,
    })
    // The registry covers the scope, but registration does not establish approval to waive the guard.
    assert.equal(scopeCoveredByLivePlaybook(TENANT, 'revocation:execute'), true)
    assert.equal(playbookWaivesHighRiskGuard({ tenantId: TENANT, agentId: RESPONDER, scope: 'revocation:execute' }).waived, false)
    const decision = evaluateGuards(guardForHighRiskScope('revocation:execute'))
    assert.equal(decision.verdict, 'block')
    assert.equal(decision.code, 'guard_high_risk_unsigned')
  })

  it('a playbook row stored without registration checks does not waive the guard either', () => {
    getDB().prepare(`INSERT INTO gc2_playbooks (playbook_id, tenant_id, name, trigger, authorized_responses, delegation_id, subject_kind, subject_id, signed_epoch, expires_at, record_signature, status) VALUES ('legacy-1', ?, 'legacy', 'breach:confirmed', ?, 'no-such-delegation', 'delegation', 'x', 0, ?, 'sig', 'live')`)
      .run(TENANT, JSON.stringify([{ responseId: 'r', action: 'execute_revocation', scope: 'revocation:execute' }]), new Date(Date.now() + 3600_000).toISOString())
    assert.equal(evaluateGuards(guardForHighRiskScope('revocation:execute')).verdict, 'block')
  })
})

describe('0.5.3 playbooks - registration requires the delegated authority it names', () => {
  function attempt(over: Partial<Parameters<typeof registerPlaybook>[0]>): string {
    try {
      registerPlaybook({
        tenantId: TENANT, name: 'pb', trigger: 'integration_health:degraded',
        authorizedResponses: RESPONSES, delegationId: DELEGATION, subjectKind: 'delegation', subjectId: SUBJECT,
        ttlHours: 24, scopeAuthorizes, ...over,
      })
      return 'registered'
    } catch (e) {
      assert.ok(e instanceof PlaybookAuthorityError, String(e))
      return (e as PlaybookAuthorityError).code
    }
  }
  const rows = () => (getDB().prepare(`SELECT COUNT(*) AS n FROM gc2_playbooks WHERE tenant_id = ?`).get(TENANT) as any).n

  it('refuses a delegation that does not exist in the tenant', () => {
    assert.equal(attempt({ delegationId: 'no-such-delegation' }), 'playbook_delegation_not_found')
    assert.equal(rows(), 0)
  })
  it('refuses a revoked delegation', () => {
    getDB().prepare(`UPDATE delegations SET status = 'revoked' WHERE id = ?`).run(DELEGATION)
    assert.equal(attempt({}), 'playbook_delegation_inactive')
    assert.equal(rows(), 0)
  })
  it('refuses a dead bound chain (suspended grantor)', () => {
    getDB().prepare(`UPDATE agents SET status = 'suspended' WHERE tenant_id = ? AND agent_id = ?`).run(TENANT, OWNER)
    assert.equal(attempt({}), 'playbook_chain_invalid')
  })
  it('refuses a subject that is not on the delegation\'s bound path', () => {
    assert.equal(attempt({ subjectId: 'unrelated-delegation' }), 'playbook_subject_off_chain')
    assert.equal(attempt({ subjectKind: 'agent', subjectId: 'unrelated-agent' }), 'playbook_subject_off_chain')
  })
  it('accepts an agent subject on the bound path (child or grantor)', () => {
    assert.equal(attempt({ subjectKind: 'agent', subjectId: RESPONDER }), 'registered')
    assert.equal(attempt({ subjectKind: 'agent', subjectId: OWNER }), 'registered')
  })
  it('refuses a response scope the delegation does not grant', () => {
    assert.equal(attempt({ authorizedResponses: [{ responseId: 'r', action: 'a', scope: 'commerce:send' }] }), 'playbook_scope_not_delegated')
  })
  it('refuses when the acting agent is suspended or restricted on a response scope', () => {
    getDB().prepare(`UPDATE agents SET status = 'suspended' WHERE tenant_id = ? AND agent_id = ?`).run(TENANT, RESPONDER)
    assert.equal(attempt({}), 'playbook_agent_posture')
    getDB().prepare(`UPDATE agents SET status = 'restricted', restricted_scopes = ? WHERE tenant_id = ? AND agent_id = ?`).run(JSON.stringify(['governance:recommend']), TENANT, RESPONDER)
    assert.equal(attempt({}), 'playbook_agent_posture')
    assert.equal(rows(), 0)
  })
  it('uses the SDK scope matcher: an exact hierarchical grant covers itself, a wildcard name segment does not', () => {
    getDB().prepare(`UPDATE delegations SET scope = ? WHERE id = ?`).run('tool:fs:read:/workspace/**', DELEGATION)
    assert.equal(attempt({ authorizedResponses: [{ responseId: 'r', action: 'a', scope: 'tool:fs:read:/workspace/**' }] }), 'registered')
    getDB().prepare(`UPDATE delegations SET scope = ? WHERE id = ?`).run('tool:*:read', DELEGATION)
    assert.equal(attempt({ authorizedResponses: [{ responseId: 'r', action: 'a', scope: 'tool:filesystem:read' }] }), 'playbook_scope_not_delegated')
  })
  it('refuses a delegation that belongs to another tenant', () => {
    const other = createTenant({ name: 'playbook-other', email: 'playbook-other@test.local' }).tenant.id
    const db = getDB()
    db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, is_root) VALUES ('row-other-root', ?, 'other-root', 'pk', 'active', 1)`).run(other)
    db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES ('row-other-child', ?, 'other-child', 'pk', 'active')`).run(other)
    db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status) VALUES ('other-delegation', ?, 'other-root', 'other-child', ?, 'active')`).run(other, FIXTURE_SCOPE)
    assert.equal(attempt({ delegationId: 'other-delegation', subjectId: 'other-delegation' }), 'playbook_delegation_not_found')
  })
  it('refuses malformed responses', () => {
    assert.equal(attempt({ authorizedResponses: [] }), 'playbook_responses_invalid')
    assert.equal(attempt({ authorizedResponses: [{ responseId: 'r', action: 'a' } as any] }), 'playbook_responses_invalid')
  })
})

describe('0.5.3 playbooks - unreadable stored rows are skipped before matching', () => {
  function storeRaw(id: string, responses: string, expiresAt: string) {
    getDB().prepare(`INSERT INTO gc2_playbooks (playbook_id, tenant_id, name, trigger, authorized_responses, delegation_id, subject_kind, subject_id, signed_epoch, expires_at, record_signature, status, created_at) VALUES (?, ?, 'raw', 'integration_health:degraded', ?, ?, 'delegation', ?, 0, ?, 'sig', 'live', '2000-01-01T00:00:00.000Z')`)
      .run(id, TENANT, responses, DELEGATION, SUBJECT, expiresAt)
  }
  const later = () => new Date(Date.now() + 3600_000).toISOString()

  it('rows with unparsable, non-array or shapeless responses, or an unreadable expiry, do not stop a valid playbook', () => {
    storeRaw('raw-json', '{not json', later())
    storeRaw('raw-object', JSON.stringify({ scope: 'governance:route_alert' }), later())
    storeRaw('raw-shapeless', JSON.stringify([{ scope: 'governance:route_alert' }, null]), later())
    storeRaw('raw-expiry', JSON.stringify(RESPONSES), 'not a time')
    const pb = register()
    assert.equal(findAuthorizingPlaybook(TENANT, 'integration_health:degraded', 'governance:route_alert')?.playbook.playbookId, pb.playbookId)
    assert.equal(scopeCoveredByLivePlaybook(TENANT, 'governance:route_alert'), true)
    const r = fire('governance:route_alert')
    assert.equal(r.fired, true)
    assert.equal(r.record?.playbookId, pb.playbookId)
  })

  it('with only unreadable rows, nothing fires and nothing throws', () => {
    storeRaw('raw-json-2', '{not json', later())
    storeRaw('raw-expiry-2', JSON.stringify(RESPONSES), 'not a time')
    assert.equal(scopeCoveredByLivePlaybook(TENANT, 'governance:route_alert'), false)
    const r = fire('governance:route_alert')
    assert.equal(r.fired, false)
    assert.match(r.reason, /no live signed playbook/)
  })

  it('an unreadable expiry is not live', () => {
    const pb = register()
    assert.equal(isPlaybookLive({ ...pb, expiresAt: 'not a time' }).live, false)
  })
})

describe('0.5.3 playbooks - a fire rechecks the authority as it stands now', () => {
  it('refuses to fire after the delegation is revoked, and fires again once it is restored', () => {
    register()
    getDB().prepare(`UPDATE delegations SET status = 'revoked' WHERE id = ?`).run(DELEGATION)
    const refused = fire('governance:route_alert')
    assert.equal(refused.fired, false)
    assert.equal(refused.code, 'playbook_delegation_inactive')
    getDB().prepare(`UPDATE delegations SET status = 'active' WHERE id = ?`).run(DELEGATION)
    assert.equal(fire('governance:route_alert').fired, true)
  })
  it('refuses to fire when the acting agent is suspended, frozen, revoked or restricted on the scope', () => {
    register()
    for (const [status, scopes] of [['suspended', null], ['frozen', null], ['revoked', null], ['restricted', '["governance:route_alert"]']] as const) {
      getDB().prepare(`UPDATE agents SET status = ?, restricted_scopes = ? WHERE tenant_id = ? AND agent_id = ?`).run(status, scopes, TENANT, RESPONDER)
      const r = fire('governance:route_alert')
      assert.equal(r.fired, false, status)
      assert.equal(r.code, 'playbook_agent_posture', status)
    }
    assert.equal(pendingReviews(TENANT).length, 0)
  })
  it('refuses to fire when the delegation no longer grants a sibling response, even if the fired one is granted', () => {
    register()
    getDB().prepare(`UPDATE delegations SET scope = ? WHERE id = ?`).run('governance:route_alert,revocation:execute', DELEGATION)
    const r = fire('governance:route_alert')
    assert.equal(r.fired, false)
    assert.equal(r.code, 'playbook_scope_not_delegated')
  })
  it('refuses to fire when a grantor on the chain is suspended', () => {
    register()
    getDB().prepare(`UPDATE agents SET status = 'suspended' WHERE tenant_id = ? AND agent_id = ?`).run(TENANT, OPS)
    const r = fire('governance:route_alert')
    assert.equal(r.fired, false)
    assert.equal(r.code, 'playbook_chain_invalid')
  })
  it('does not grandfather a stored row whose delegation does not exist', () => {
    getDB().prepare(`INSERT INTO gc2_playbooks (playbook_id, tenant_id, name, trigger, authorized_responses, delegation_id, subject_kind, subject_id, signed_epoch, expires_at, record_signature, status) VALUES ('legacy-2', ?, 'legacy', 'integration_health:degraded', ?, 'no-such-delegation', 'delegation', ?, 0, ?, 'sig', 'live')`)
      .run(TENANT, JSON.stringify(RESPONSES), SUBJECT, new Date(Date.now() + 3600_000).toISOString())
    const r = fire('governance:route_alert')
    assert.equal(r.fired, false)
    assert.equal(r.code, 'playbook_delegation_not_found')
  })
  it('skips an invalid older candidate and fires the valid one', () => {
    getDB().prepare(`INSERT INTO gc2_playbooks (playbook_id, tenant_id, name, trigger, authorized_responses, delegation_id, subject_kind, subject_id, signed_epoch, expires_at, record_signature, status, created_at) VALUES ('legacy-3', ?, 'legacy', 'integration_health:degraded', ?, 'no-such-delegation', 'delegation', ?, 0, ?, 'sig', 'live', '2000-01-01T00:00:00.000Z')`)
      .run(TENANT, JSON.stringify(RESPONSES), SUBJECT, new Date(Date.now() + 3600_000).toISOString())
    const pb = register()
    const r = fire('governance:route_alert')
    assert.equal(r.fired, true)
    assert.equal(r.record?.playbookId, pb.playbookId)
  })
})

describe('G-C2 playbooks - TTL expiry', () => {
  it('an expired playbook is not live even without an epoch bump', () => {
    const pb = register(1)
    // 2 hours past the 1-hour TTL.
    const future = Date.now() + 2 * 3600_000
    assert.equal(isPlaybookLive(pb, future).live, false)
  })
})
