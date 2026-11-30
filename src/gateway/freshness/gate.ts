// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
/**
 * Freshness gate (G-B3) - the thin adapter that the evaluate path calls.
 *
 * Responsibilities:
 *   1. Lazily load the SDK freshness primitives (consume, never reimplement),
 *      with the same lazy-import + fail-soft idiom the router already uses for
 *      scope and recovery.
 *   2. Parse the additive, backward-compatible request/contract freshness
 *      fields into an `AttestationFreshness` descriptor.
 *   3. Run the pure tier engine and return a gate result the router can fold
 *      into its existing `violations[]` / receipt flow.
 *   4. Hold the SDK Wave 2 integration stubs (M4 freshness recording; W2-B3
 *      revocation-mode evaluation) behind optional-import-returns-null guards,
 *      so the gateway never blocks on the SDK and falls through to the existing
 *      evaluate-only + SQL revocation behavior until Wave 2 lands.
 */

import type { AttestationFreshness } from 'agent-passport-system'
import {
  resolveRiskTier,
  evaluateFreshnessTier,
  coerceRiskTier,
  type RiskTier,
  type FreshnessTierResult,
} from './tier-engine.js'

// ── SDK freshness primitives (consume, do not reinvent) ──
// Mirror getScopeAuthorizes(): lazy import; on load failure, fail SOFT for the
// freshness math by treating evidence as not-confirmed-fresh, which makes the
// tier behavior conservative (higher tiers block) rather than silently passing.
type IsFresh = (f: AttestationFreshness, now?: Date) => boolean
type ComputeAge = (f: AttestationFreshness, now?: Date) => number

let _isFresh: IsFresh | null = null
let _computeAge: ComputeAge | null = null

async function getFreshnessFns(): Promise<{ isFresh: IsFresh; computeAge: ComputeAge }> {
  if (!_isFresh || !_computeAge) {
    try {
      const sdk: any = await import('agent-passport-system')
      _isFresh = sdk.isEvidenceFresh as IsFresh
      _computeAge = sdk.computeEvidenceAge as ComputeAge
    } catch (e) {
      // Fail conservative: unknown freshness => not fresh; age unknown.
      console.error('[freshness] Failed to load SDK freshness fns - evidence treated as not-fresh:', (e as Error).message)
      _isFresh = () => false
      _computeAge = () => 0
    }
  }
  return { isFresh: _isFresh, computeAge: _computeAge }
}

// ── Wave 2 stub: freshness RECORDING (SDK Wave 2 module M4) ──
// 2.6.0-alpha.3 exports freshness EVALUATION but no recording/emit primitive.
// Until M4 lands, we evaluate-only and persist the freshness verdict through
// the existing mintEvaluationReceipt path. This guard returns null today.
// TODO(W2-M4): replace stub with SDK freshness-recording primitive (recordFreshness).
let _recordFreshness: ((snapshot: unknown) => void) | null | undefined
async function getRecordFreshness(): Promise<((snapshot: unknown) => void) | null> {
  if (_recordFreshness === undefined) {
    try {
      const sdk: any = await import('agent-passport-system')
      _recordFreshness = typeof sdk.recordFreshness === 'function' ? sdk.recordFreshness : null
    } catch {
      _recordFreshness = null
    }
  }
  return _recordFreshness ?? null
}

// ── Wave 2 stub: revocation-MODE evaluation (SDK Wave 2 module W2-B3) ──
// The risk tier selects which credential-check mode / freshness window a tier
// enforces. The store-backed revocation-mode evaluator is not in alpha.3, so
// this guard returns null and the router falls through to its existing SQL
// revocation-state check. We surface the mode the tier WOULD select so the
// field is wired now (additive), and stub the live-mode enforcement.
// Never call core/delegation revoke*/cascade*/getRevocation - they throw MOVED.
// TODO(W2-B3): replace stub with SDK store-backed revocation-mode evaluator.
type RevocationModeEvaluator = (opts: unknown) => unknown
let _revocationModeEvaluator: RevocationModeEvaluator | null | undefined
async function getRevocationModeEvaluator(): Promise<RevocationModeEvaluator | null> {
  if (_revocationModeEvaluator === undefined) {
    try {
      const sdk: any = await import('agent-passport-system')
      _revocationModeEvaluator = typeof sdk.evaluateRevocationMode === 'function'
        ? sdk.evaluateRevocationMode
        : null
    } catch {
      _revocationModeEvaluator = null
    }
  }
  return _revocationModeEvaluator ?? null
}

/**
 * Credential-check mode a tier selects. This is the W2-B3 mode-selection
 * surface, wired now as an additive field. Tier 3 / Tier 2 demand the
 * strictest live check; tier 0 is on-accept (an acceptance stamp suffices).
 * The SELECTION is live; the live-mode ENFORCEMENT is stubbed (see above).
 */
export function selectRevocationMode(tier: RiskTier): 'on-accept' | 'on-process' | 'both' {
  switch (tier) {
    case 3:
    case 2:
      return 'both'
    case 1:
      return 'on-process'
    case 0:
    default:
      return 'on-accept'
  }
}

/** How far in the future a validAt may lie before it is refused, for clock skew. */
export const FRESHNESS_FUTURE_SKEW_MS = 5 * 60_000

/**
 * The instant an RFC 3339 date-time names, in milliseconds, or null. Strict on purpose: Date.parse
 * also accepts local times without an offset, free-form dates and impossible ones it silently moves
 * (2026-02-30 becomes 2026-03-02), so a value it reads is not thereby a valid timestamp. The SDK's
 * freshness functions in the pinned version (GHSA-r2fw-x6mg-f6h8) only ever see values this accepts.
 *
 * Accepted profile, narrower than RFC 3339: YYYY-MM-DDTHH:MM:SS with a four-digit year 0000 to 9999,
 * an uppercase T, an optional fraction of 1 to 9 digits (truncated to milliseconds), and Z or an
 * offset +HH:MM or -HH:MM in uppercase. Calendar dates are proleptic Gregorian (year 0000 is a leap
 * year). Seconds run 00 to 59: a leap second (60) is refused. Years are computed with
 * setUTCFullYear, not Date.UTC, which reads years 0 to 99 as 1900 to 1999.
 */
export function parseRfc3339Instant(value: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/.exec(value)
  if (!m) return null
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number)
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return null
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0
  const daysInMonth = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1]
  if (day < 1 || day > daysInMonth) return null
  let offsetMinutes = 0
  if (m[8] !== 'Z') {
    const oh = Number(m[8].slice(1, 3))
    const om = Number(m[8].slice(4, 6))
    if (oh > 23 || om > 59) return null
    offsetMinutes = (m[8][0] === '-' ? -1 : 1) * (oh * 60 + om)
  }
  const fraction = m[7] ? Number(m[7].slice(1, 4).padEnd(3, '0')) : 0
  const d = new Date(0)
  d.setUTCFullYear(year, month - 1, day)
  d.setUTCHours(hour, minute, second, fraction)
  const ms = d.getTime() - offsetMinutes * 60_000
  return Number.isFinite(ms) ? ms : null
}

/**
 * Parse the additive freshness fields from a request/contract into an
 * `AttestationFreshness` descriptor, or null when none was supplied.
 *
 * Trust boundary: the descriptor comes from the caller and is not signed or checked against its
 * source. The tier gate therefore stops an honest caller whose evidence is stale. It does not stop
 * a caller that misstates when its evidence was produced.
 *
 * Accepted shapes (all optional, backward-compatible):
 *   - `freshness`: a full `{ type, validAt, ttl?, maxAge? }` object, OR
 *   - `freshness_required` / loose fields: `{ type, valid_at|validAt, ttl, max_age|maxAge }`
 *
 * Anything malformed returns null (no descriptor); the tier engine then treats
 * the action as having no freshness evidence.
 */
export function parseFreshnessDescriptor(input: unknown, now: Date = new Date()): AttestationFreshness | null {
  if (!input || typeof input !== 'object') return null
  const raw = input as Record<string, unknown>

  const type = raw.type
  if (type !== 'snapshot' && type !== 'rotating' && type !== 'static') return null

  const validAt = (raw.validAt ?? raw.valid_at)
  if (typeof validAt !== 'string' || validAt.length === 0) return null
  // Reject a validAt that is not a strict RFC 3339 instant, or that lies in the future beyond skew.
  const validAtMs = parseRfc3339Instant(validAt)
  if (validAtMs === null) return null
  if (validAtMs > now.getTime() + FRESHNESS_FUTURE_SKEW_MS) return null

  // The SDK gets the instant this parser read, written out in one canonical form, so the validated
  // time and the time the SDK computes freshness from are the same.
  const out: AttestationFreshness = { type, validAt: new Date(validAtMs).toISOString() }

  const ttl = raw.ttl
  if (typeof ttl === 'number' && Number.isFinite(ttl) && ttl >= 0) out.ttl = ttl

  const maxAge = (raw.maxAge ?? raw.max_age)
  if (typeof maxAge === 'number' && Number.isFinite(maxAge) && maxAge >= 0) out.maxAge = maxAge

  return out
}

export interface FreshnessGateResult extends FreshnessTierResult {
  /** The credential-check mode the tier selected (W2-B3 wiring; enforcement stubbed). */
  revocationMode: 'on-accept' | 'on-process' | 'both'
  /** True when the M4 recording primitive was available and consumed (false today). */
  recordedViaSdk: boolean
}

/**
 * Run the freshness gate for one action. Consumes the SDK freshness primitives,
 * resolves the tier, evaluates, selects the revocation mode, and attempts the
 * M4 recording stub. Pure-ish: the only side effect is the best-effort M4
 * recording attempt (a no-op until Wave 2).
 */
export async function runFreshnessGate(opts: {
  taskClass: string
  /** Additive request field: per-action tier override. */
  requestTier?: unknown
  /** Additive contract field: per-delegation tier. */
  delegationTier?: unknown
  /** Raw freshness descriptor from the request body (or null). */
  freshnessInput?: unknown
  now?: Date
}): Promise<FreshnessGateResult> {
  const tier = resolveRiskTier({
    taskClass: opts.taskClass,
    explicitTier: opts.requestTier,
    delegationTier: opts.delegationTier,
  })

  const freshness = parseFreshnessDescriptor(opts.freshnessInput, opts.now)
  const { isFresh, computeAge } = await getFreshnessFns()

  const result = evaluateFreshnessTier({
    tier,
    freshness,
    isFresh,
    computeAge,
    now: opts.now,
  })

  const revocationMode = selectRevocationMode(tier)

  // W2-M4 recording stub: attempt to record the freshness snapshot via the SDK.
  // Returns null today; the verdict is persisted by the router via the receipt.
  let recordedViaSdk = false
  try {
    const record = await getRecordFreshness()
    if (record) {
      record({ tier, freshness, outcome: result.outcome, ageSeconds: result.ageSeconds })
      recordedViaSdk = true
    }
  } catch { /* recording is best-effort; never blocks the evaluation */ }

  // W2-B3 mode-enforcement stub: when the store-backed evaluator lands, the
  // selected mode would drive a live revocation check here. Today it is null,
  // so the router's existing SQL revocation-state check remains authoritative.
  try {
    const modeEval = await getRevocationModeEvaluator()
    if (modeEval) {
      // TODO(W2-B3): fold the store-backed revocation-mode verdict into the result.
      modeEval({ mode: revocationMode, tier })
    }
  } catch { /* mode evaluation is best-effort until W2-B3 */ }

  return { ...result, revocationMode, recordedViaSdk }
}

export { coerceRiskTier, resolveRiskTier, evaluateFreshnessTier }
export type { RiskTier, FreshnessTierResult }
