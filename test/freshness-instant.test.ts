// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// Freshness descriptors take a strict RFC 3339 validAt. Date.parse reads local times, free-form
// dates and impossible dates (2026-02-30 becomes 2026-03-02), so a value it reads is not a valid
// timestamp. The pinned SDK's freshness functions are affected by GHSA-r2fw-x6mg-f6h8 for values
// that are not RFC 3339 instants, so the gate must never hand them one.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { isEvidenceFresh, computeEvidenceAge } from 'agent-passport-system'
import { parseRfc3339Instant, parseFreshnessDescriptor, runFreshnessGate, FRESHNESS_FUTURE_SKEW_MS } from '../src/gateway/freshness/gate.js'

describe('parseRfc3339Instant', () => {
  it('reads RFC 3339 instants with Z, an offset or a fraction', () => {
    assert.equal(parseRfc3339Instant('2026-03-01T10:00:00Z'), Date.UTC(2026, 2, 1, 10))
    assert.equal(parseRfc3339Instant('2026-03-01T12:30:00+02:30'), Date.UTC(2026, 2, 1, 10))
    assert.equal(parseRfc3339Instant('2026-03-01T05:00:00-05:00'), Date.UTC(2026, 2, 1, 10))
    assert.equal(parseRfc3339Instant('2026-03-01T10:00:00.250Z'), Date.UTC(2026, 2, 1, 10, 0, 0, 250))
    assert.equal(parseRfc3339Instant('2024-02-29T00:00:00Z'), Date.UTC(2024, 1, 29))
  })

  it('reads years 0000 to 0099 as those years, not 1900 to 1999 (Date.UTC does)', () => {
    const at = (y: number, mo: number, d: number) => { const x = new Date(0); x.setUTCFullYear(y, mo - 1, d); return x.getTime() }
    assert.notEqual(Date.UTC(99, 0, 1), at(99, 1, 1), 'Date.UTC maps year 99 to 1999')
    assert.equal(parseRfc3339Instant('0099-01-01T00:00:00Z'), at(99, 1, 1))
    assert.equal(parseRfc3339Instant('0000-01-01T00:00:00Z'), at(0, 1, 1))
    assert.equal(new Date(parseRfc3339Instant('0050-06-15T12:00:00Z')!).toISOString(), '0050-06-15T12:00:00.000Z')
  })

  it('applies the Gregorian leap rule to every year, 0000 included', () => {
    assert.notEqual(parseRfc3339Instant('0000-02-29T00:00:00Z'), null)
    assert.notEqual(parseRfc3339Instant('2000-02-29T00:00:00Z'), null)
    assert.equal(parseRfc3339Instant('1900-02-29T00:00:00Z'), null)
    assert.equal(parseRfc3339Instant('0100-02-29T00:00:00Z'), null)
    assert.equal(parseRfc3339Instant('0099-02-29T00:00:00Z'), null)
  })

  it('truncates the fraction to milliseconds and refuses a leap second', () => {
    assert.equal(parseRfc3339Instant('2026-03-01T10:00:00.1239Z'), Date.UTC(2026, 2, 1, 10, 0, 0, 123))
    assert.equal(parseRfc3339Instant('2026-03-01T10:00:00.5Z'), Date.UTC(2026, 2, 1, 10, 0, 0, 500))
    assert.equal(parseRfc3339Instant('2016-12-31T23:59:60Z'), null)
  })

  it('refuses impossible dates that Date.parse moves to another day', () => {
    for (const v of ['2026-02-30T00:00:00Z', '2026-02-31T00:00:00Z', '2026-04-31T12:00:00Z', '2025-02-29T00:00:00Z', '2026-01-01T24:00:00Z']) {
      assert.ok(!Number.isNaN(Date.parse(v)), `Date.parse reads ${v}`)
      assert.equal(parseRfc3339Instant(v), null, v)
    }
  })

  it('refuses what is not an RFC 3339 instant', () => {
    for (const v of ['2026-01-01T00:00:00', '2026-01-01 00:00:00Z', '2026-01-01', 'Jan 1 3000', '1', '2026-13-01T00:00:00Z',
      '2026-01-01T23:59:60Z', '2026-01-01T00:00:00+24:00', '2026-01-01T00:00:00z', '']) {
      assert.equal(parseRfc3339Instant(v), null, JSON.stringify(v))
    }
  })
})

describe('parseFreshnessDescriptor with strict validAt', () => {
  const now = new Date(Date.UTC(2026, 2, 1, 12))
  it('refuses an impossible or zone-less validAt', () => {
    assert.equal(parseFreshnessDescriptor({ type: 'snapshot', validAt: '2026-02-30T00:00:00Z', maxAge: 1e9 }, now), null)
    assert.equal(parseFreshnessDescriptor({ type: 'snapshot', validAt: '2026-03-01T11:59:00', maxAge: 60 }, now), null)
  })
  it('refuses a validAt in the future beyond clock skew, and accepts one within it', () => {
    const later = new Date(now.getTime() + FRESHNESS_FUTURE_SKEW_MS + 1000).toISOString()
    const within = new Date(now.getTime() + 60_000).toISOString()
    assert.equal(parseFreshnessDescriptor({ type: 'rotating', validAt: later, ttl: 600 }, now), null)
    assert.ok(parseFreshnessDescriptor({ type: 'rotating', validAt: within, ttl: 600 }, now))
  })
})

describe('the SDK gets exactly the instant the gate validated', () => {
  it('an offset or a long fraction is passed on as the same instant in canonical form', () => {
    const now = new Date(Date.UTC(2026, 2, 1, 12))
    const d = parseFreshnessDescriptor({ type: 'snapshot', validAt: '2026-03-01T13:30:00.1239+02:00', maxAge: 600 }, now)!
    assert.equal(d.validAt, '2026-03-01T11:30:00.123Z')
    assert.equal(Date.parse(d.validAt), parseRfc3339Instant('2026-03-01T13:30:00.1239+02:00'))
    assert.equal(computeEvidenceAge(d as any, now), 1799)
  })
})

describe('the gate never treats an impossible date as fresh evidence', () => {
  it('a tier 2 action with an impossible validAt has no evidence and is denied', async () => {
    const now = new Date(Date.UTC(2026, 2, 2, 0, 0, 30))
    const r = await runFreshnessGate({ taskClass: 'send', now, freshnessInput: { type: 'snapshot', validAt: '2026-02-30T00:00:00Z', maxAge: 600 } })
    assert.equal(r.tier, 2)
    assert.equal(r.blocks, true)
    // The same instant written correctly is fresh, so the refusal comes from the spelling.
    const ok = await runFreshnessGate({ taskClass: 'send', now, freshnessInput: { type: 'snapshot', validAt: '2026-03-02T00:00:00Z', maxAge: 600 } })
    assert.equal(ok.blocks, false)
  })
})

describe('pinned SDK freshness functions (GHSA-r2fw-x6mg-f6h8 regression record)', () => {
  it('an unreadable validAt is not fresh and has no finite age', () => {
    assert.equal(isEvidenceFresh({ type: 'snapshot', validAt: 'garbage', maxAge: 60 } as any), false)
    assert.ok(!Number.isFinite(computeEvidenceAge({ type: 'snapshot', validAt: 'garbage', maxAge: 60 } as any)))
  })
  it('static evidence, and snapshot evidence without maxAge, are always fresh: the caller asserts them (gate.ts trust boundary)', () => {
    assert.equal(isEvidenceFresh({ type: 'static', validAt: '2000-01-01T00:00:00Z' } as any), true)
    assert.equal(isEvidenceFresh({ type: 'snapshot', validAt: '2000-01-01T00:00:00Z' } as any), true)
  })
})
