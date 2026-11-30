// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
/**
 * Agent key rotation: registration and planned activation.
 *
 * createKeyRotationRouter holds the two routes. server.ts mounts it, and the
 * tests mount the same router, because server.ts itself is not mountable in a
 * test (it listens on import).
 *
 * Rules:
 *  - Both modes: old_key must equal the agent's current agents.public_key in
 *    the authenticated tenant (else 409). An agent unknown in the tenant is 404.
 *  - planned: rotation_signature must verify under old_key over the canonical
 *    rotation message below (else 401). Activation happens later, only through
 *    activateDuePlannedRotation, which an authenticated route calls. The public
 *    trust read never activates.
 *  - emergency: only a tenant_admin key (else 403). A rotation_signature is not
 *    required, because the old key may be lost. A signature that is present must
 *    verify (else 401), so a client bug is not silently accepted.
 *  - The key class and key id that performed the rotation are stored on the row.
 *
 * Canonical rotation message (signed with the old key, Ed25519, hex signature):
 *
 *   canonicalize({
 *     domain: 'aeoess-gateway/key-rotation/v2',
 *     tenant_id, agent_id, old_key, new_key, mode, activation_time,
 *     key_generation, authorization_expires_at,
 *   })
 *
 * canonicalize is the agent-passport-system SDK function: keys sorted, values
 * JSON-encoded, no whitespace. String values are the exact strings sent in the
 * request. key_generation is the agent's current key generation, an integer
 * that starts at 1 and goes up by one every time agents.public_key changes, so
 * an authorization made under one period of a key never becomes valid again in
 * a later period, even if the same key comes back. authorization_expires_at is
 * the signed deadline for submitting the request, in Date.toISOString form,
 * after now and at most MAX_AUTHORIZATION_VALIDITY_MS ahead. It is a submission
 * deadline, checked again under the write lock at admission. It is not an
 * activation deadline: a planned rotation admitted before it may activate after it,
 * and an admitted pending rotation has no maximum lifetime. activation_time must
 * also be in Date.toISOString form, because it is signed.
 *
 * One signed authorization authorizes one rotation: authorization_id is the
 * sha256 of the message, stored with a unique index, so the same authorization
 * cannot be recorded twice however its signature is written. The signature is
 * checked with the GHSA-72cm-hhw9-f66f admissibility gate before the SDK verify
 * and stored in lower case.
 */

import type Database from 'better-sqlite3'
import { createHash } from 'node:crypto'
import { Router } from 'express'
import { canonicalize, verify as apsVerify } from 'agent-passport-system'
import { getDB } from '../db/schema.js'
import { authMiddleware } from '../auth/api-keys.js'
import { isAdmissibleKeyMaterialHex, isAdmissiblePublicKeyHex, INADMISSIBLE_KEY_ERROR } from './ed25519-admissibility.js'

export const KEY_ROTATION_DOMAIN = 'aeoess-gateway/key-rotation/v2'

/** How far ahead a signed authorization may set its submission deadline. */
export const MAX_AUTHORIZATION_VALIDITY_MS = 7 * 24 * 3600 * 1000

export const KEY_ROTATION_MESSAGE_HELP =
  'rotation_signature must be the hex Ed25519 signature, under old_key (the current key), of the SDK canonicalize() ' +
  `of {domain:"${KEY_ROTATION_DOMAIN}", tenant_id, agent_id, old_key, new_key, mode, activation_time, key_generation, authorization_expires_at}, ` +
  'string values the exact strings of this request, key_generation the agent\'s current key generation (an integer), ' +
  'authorization_expires_at a Date.toISOString() time after now and at most 7 days ahead'

export interface RotationFields {
  tenant_id: string
  agent_id: string
  old_key: string
  new_key: string
  mode: 'planned' | 'emergency'
  activation_time: string
}

/** What binds a signed authorization to one period of one key. */
export interface RotationAuthorization {
  key_generation: number
  authorization_expires_at: string
}

/** The exact bytes the old key signs. */
export function keyRotationMessage(f: RotationFields, a: RotationAuthorization): string {
  return canonicalize({
    domain: KEY_ROTATION_DOMAIN,
    tenant_id: f.tenant_id,
    agent_id: f.agent_id,
    old_key: f.old_key,
    new_key: f.new_key,
    mode: f.mode,
    activation_time: f.activation_time,
    key_generation: a.key_generation,
    authorization_expires_at: a.authorization_expires_at,
  })
}

/** sha256 hex of the signed message. Names the authorization, not its signature encoding. */
export function rotationAuthorizationId(f: RotationFields, a: RotationAuthorization): string {
  return createHash('sha256').update(keyRotationMessage(f, a), 'utf8').digest('hex')
}

/** Whether signature verifies under f.old_key over the rotation message. Fails closed. */
export function verifyRotationSignature(f: RotationFields, a: RotationAuthorization, signature: unknown): boolean {
  if (typeof signature !== 'string' || !/^[0-9a-fA-F]{128}$/.test(signature)) return false
  const sig = signature.toLowerCase()
  try {
    return isAdmissibleKeyMaterialHex(f.old_key, sig)
      && apsVerify(keyRotationMessage(f, a), sig, f.old_key)
  } catch {
    return false
  }
}

/** True only for a UTC time in exactly the form Date.toISOString writes. A string that
 *  matches the pattern but is not a real time (month 13, Feb 30) is refused, never thrown on. */
const isCanonicalIso = (v: unknown): v is string => {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(v)) return false
  const ms = Date.parse(v)
  return Number.isFinite(ms) && new Date(ms).toISOString() === v
}

/** Thrown inside a transaction to roll it back with a result for the caller. */
class Refusal extends Error {
  constructor(readonly result: RotationResult) { super('refused') }
}

export interface RotationCaller {
  tenantId: string
  keyClass: 'runtime' | 'tenant_admin'
  keyId: string | null
}

export interface RotationResult {
  status: number
  body: Record<string, unknown>
}

/**
 * Validate and record a key rotation. Emergency mode writes new_key to
 * agents.public_key in the same transaction.
 */
export function registerKeyRotation(db: Database.Database, caller: RotationCaller, b: any): RotationResult {
  b = b || {}
  for (const f of ['agent_id', 'old_key', 'new_key', 'mode', 'activation_time']) {
    if (!b[f]) return { status: 400, body: { error: `${f} required` } }
    if (typeof b[f] !== 'string') return { status: 400, body: { error: `${f} must be a string` } }
  }
  if (b.mode !== 'planned' && b.mode !== 'emergency') {
    return { status: 400, body: { error: 'mode must be planned or emergency' } }
  }
  const sigPresent = b.rotation_signature !== undefined && b.rotation_signature !== null && b.rotation_signature !== ''
  if (sigPresent && typeof b.rotation_signature !== 'string') {
    return { status: 400, body: { error: 'rotation_signature must be a string' } }
  }
  // activation_time is signed, so it must name one instant without interpretation:
  // the Date.toISOString form, UTC, no local time and no normalized impossible dates.
  if (!isCanonicalIso(b.activation_time)) {
    return { status: 400, body: { error: 'activation_time must be a Date.toISOString() timestamp, such as 2026-12-01T00:00:00.000Z', code: 'activation_time_invalid' } }
  }
  // A rotation must install a key that can verify: 64 hex, a valid point of large order. Unlike
  // agent registration, a placeholder is refused, and so is a small-order key (GHSA-72cm-hhw9-f66f).
  if (!isAdmissiblePublicKeyHex(b.new_key)) {
    return { status: 400, body: { error: INADMISSIBLE_KEY_ERROR.replace('public_key', 'new_key'), code: 'new_key_inadmissible' } }
  }
  if (b.new_key === b.old_key) {
    return { status: 400, body: { error: 'new_key must differ from old_key' } }
  }

  // Emergency rotation skips the old-key signature, so it needs the tenant's
  // administration credential. Checked before any agent lookup.
  if (b.mode === 'emergency' && caller.keyClass !== 'tenant_admin') {
    return {
      status: 403,
      body: {
        error: 'Emergency key rotation requires a tenant_admin key. Use mode "planned" with a rotation_signature under the current key, or issue a tenant_admin key.',
        code: 'tenant_admin_required',
      },
    }
  }

  // Authorization fields. Required for planned mode. In emergency mode they are
  // required only when a signature is sent, because the signature covers them.
  if (b.mode === 'planned' && !sigPresent) {
    return { status: 401, body: { error: `rotation_signature required for a planned rotation. ${KEY_ROTATION_MESSAGE_HELP}`, code: 'rotation_signature_required' } }
  }
  let auth: RotationAuthorization | null = null
  if (sigPresent) {
    if (!Number.isSafeInteger(b.key_generation) || b.key_generation < 1) {
      return { status: 400, body: { error: `key_generation (the agent's current key generation, an integer) required. ${KEY_ROTATION_MESSAGE_HELP}`, code: 'key_generation_required' } }
    }
    if (!isCanonicalIso(b.authorization_expires_at)) {
      return { status: 400, body: { error: 'authorization_expires_at must be a Date.toISOString() timestamp', code: 'authorization_expires_at_invalid' } }
    }
    const exp = Date.parse(b.authorization_expires_at)
    const nowMs = Date.now()
    if (exp <= nowMs) return { status: 401, body: { error: 'The signed authorization has expired', code: 'authorization_expired' } }
    if (exp > nowMs + MAX_AUTHORIZATION_VALIDITY_MS) {
      return { status: 400, body: { error: 'authorization_expires_at may be at most 7 days ahead', code: 'authorization_expires_at_too_far' } }
    }
    auth = { key_generation: b.key_generation, authorization_expires_at: b.authorization_expires_at }
  }

  const fields: RotationFields = {
    tenant_id: caller.tenantId, agent_id: b.agent_id, old_key: b.old_key, new_key: b.new_key,
    mode: b.mode, activation_time: b.activation_time,
  }
  let signatureVerified = false
  if (sigPresent) {
    signatureVerified = verifyRotationSignature(fields, auth!, b.rotation_signature)
    if (!signatureVerified) {
      return { status: 401, body: { error: `Invalid rotation_signature. ${KEY_ROTATION_MESSAGE_HELP}`, code: 'rotation_signature_invalid' } }
    }
  }
  const authorizationId = signatureVerified ? rotationAuthorizationId(fields, auth!) : null

  const state = b.mode === 'emergency' ? 'activated' : 'announced'

  // Everything that depends on the current key runs in one IMMEDIATE transaction,
  // which takes the write lock first, so no other connection can change the key
  // or record a rotation between the checks and the writes.
  const write = db.transaction(() => {
    // Admission time is taken under the write lock, and the signed submission deadline is
    // checked again here, so a request that waited for the lock past its deadline is refused.
    const announcedAt = new Date().toISOString()
    const completedAt = b.mode === 'emergency' ? announcedAt : null
    if (auth && Date.parse(auth.authorization_expires_at) <= Date.parse(announcedAt)) {
      throw new Refusal({ status: 401, body: { error: 'The signed authorization has expired', code: 'authorization_expired' } })
    }
    const agent = db.prepare(`SELECT public_key, key_generation FROM agents WHERE tenant_id = ? AND agent_id = ?`)
      .get(caller.tenantId, b.agent_id) as { public_key: string; key_generation: number } | undefined
    if (!agent) throw new Refusal({ status: 404, body: { error: 'Agent not found in this tenant', code: 'agent_not_found' } })
    if (agent.public_key !== b.old_key) {
      throw new Refusal({ status: 409, body: { error: 'old_key does not match the agent\'s current public key', code: 'old_key_mismatch', current_key_generation: agent.key_generation } })
    }
    if (auth && auth.key_generation !== agent.key_generation) {
      throw new Refusal({ status: 409, body: { error: 'key_generation does not match the agent\'s current key generation', code: 'key_generation_mismatch', current_key_generation: agent.key_generation } })
    }
    if (authorizationId && db.prepare(`SELECT 1 FROM key_rotations WHERE authorization_id = ?`).get(authorizationId)) {
      throw new Refusal({ status: 409, body: { error: 'This signed authorization was already used', code: 'authorization_replayed' } })
    }
    if (b.mode === 'emergency') {
      const upd = db.prepare(`UPDATE agents SET public_key = ?, key_generation = key_generation + 1
                              WHERE tenant_id = ? AND agent_id = ? AND public_key = ? AND key_generation = ?`)
        .run(b.new_key, caller.tenantId, b.agent_id, b.old_key, agent.key_generation)
      if (upd.changes !== 1) throw new Refusal({ status: 409, body: { error: 'The agent key changed during the rotation', code: 'old_key_mismatch' } })
    }
    const info = db.prepare(`
      INSERT INTO key_rotations (
        tenant_id, agent_id, old_key, new_key, mode,
        announced_at, activation_time, state, completed_at, rotation_signature,
        performed_by_key_class, performed_by_key_id, signature_verified,
        key_generation, authorization_id, authorization_expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      caller.tenantId, b.agent_id, b.old_key, b.new_key, b.mode,
      announcedAt, b.activation_time, state, completedAt, sigPresent ? String(b.rotation_signature).toLowerCase() : '',
      caller.keyClass, caller.keyId, signatureVerified ? 1 : 0,
      agent.key_generation, authorizationId, auth ? auth.authorization_expires_at : null,
    )
    return { info, generation: agent.key_generation, announcedAt }
  })
  let out: { info: Database.RunResult; generation: number; announcedAt: string }
  try {
    out = write.immediate()
  } catch (e: any) {
    if (e instanceof Refusal) return e.result
    if (String(e?.code || '').startsWith('SQLITE_CONSTRAINT') && /authorization_id/.test(String(e?.message))) {
      return { status: 409, body: { error: 'This signed authorization was already used', code: 'authorization_replayed' } }
    }
    throw e
  }

  return {
    status: 200,
    body: {
      ok: true,
      rotation_id: out.info.lastInsertRowid,
      state,
      mode: b.mode,
      announced_at: out.announcedAt,
      activation_time: b.activation_time,
      performed_by_key_class: caller.keyClass,
      signature_verified: signatureVerified,
      key_generation: b.mode === 'emergency' ? out.generation + 1 : out.generation,
    },
  }
}

export interface ActivationResult {
  activated: boolean
  /** Why nothing was activated, when activated is false. */
  reason?: 'agent_not_found' | 'no_pending_rotation' | 'not_authorized' | 'not_due' | 'new_key_inadmissible'
    | 'old_key_mismatch' | 'key_generation_mismatch' | 'rotation_signature_invalid'
  rotation_id?: number
  public_key?: string
}

/** The latest rotation row for an agent. Activation and the public trust read use this same order. */
export const LATEST_ROTATION_SQL =
  `SELECT * FROM key_rotations WHERE tenant_id = ? AND agent_id = ? ORDER BY id DESC LIMIT 1`

/**
 * Activate the agent's latest rotation if it is a planned rotation in state
 * 'announced' that was admitted under the authorization rules and whose
 * activation_time has passed. Call only from an authenticated path of the
 * agent's tenant. Never call from a public read.
 *
 * The whole check and write run in one IMMEDIATE transaction, so the latest row
 * is chosen and re-checked under the write lock. The row must carry
 * signature_verified = 1 and an authorization_id, so a row written before
 * rotations were authorized is never activated however good its fields look.
 * The agent's key and key generation must still be the ones the authorization
 * was made under. Both updates must change exactly one row, or nothing changes.
 */
export function activateDuePlannedRotation(
  db: Database.Database, tenantId: string, agentId: string, now: Date = new Date(),
): ActivationResult {
  const run = db.transaction((): ActivationResult => {
    const agent = db.prepare(`SELECT public_key, key_generation FROM agents WHERE tenant_id = ? AND agent_id = ?`)
      .get(tenantId, agentId) as { public_key: string; key_generation: number } | undefined
    if (!agent) return { activated: false, reason: 'agent_not_found' }
    const r = db.prepare(LATEST_ROTATION_SQL).get(tenantId, agentId) as any
    if (!r || r.mode !== 'planned' || r.state !== 'announced') return { activated: false, reason: 'no_pending_rotation' }
    const rid = Number(r.id)
    if (r.signature_verified !== 1 || !r.authorization_id || !Number.isSafeInteger(r.key_generation)
        || typeof r.authorization_expires_at !== 'string') {
      return { activated: false, reason: 'not_authorized', rotation_id: rid }
    }
    const at = Date.parse(r.activation_time)
    if (Number.isNaN(at) || now.getTime() < at) return { activated: false, reason: 'not_due', rotation_id: rid }
    if (!isAdmissiblePublicKeyHex(r.new_key)) return { activated: false, reason: 'new_key_inadmissible', rotation_id: rid }
    if (agent.public_key !== r.old_key) return { activated: false, reason: 'old_key_mismatch', rotation_id: rid }
    if (agent.key_generation !== r.key_generation) return { activated: false, reason: 'key_generation_mismatch', rotation_id: rid }
    const fields: RotationFields = {
      tenant_id: r.tenant_id, agent_id: r.agent_id, old_key: r.old_key, new_key: r.new_key,
      mode: 'planned', activation_time: r.activation_time,
    }
    const auth: RotationAuthorization = { key_generation: r.key_generation, authorization_expires_at: r.authorization_expires_at }
    if (!verifyRotationSignature(fields, auth, r.rotation_signature) || rotationAuthorizationId(fields, auth) !== r.authorization_id) {
      return { activated: false, reason: 'rotation_signature_invalid', rotation_id: rid }
    }
    const upd = db.prepare(`UPDATE agents SET public_key = ?, key_generation = key_generation + 1
                            WHERE tenant_id = ? AND agent_id = ? AND public_key = ? AND key_generation = ?`)
      .run(r.new_key, tenantId, agentId, r.old_key, r.key_generation)
    if (upd.changes !== 1) throw new Error('activation: agent row not updated')
    const mark = db.prepare(`UPDATE key_rotations SET state = 'activated', completed_at = datetime('now') WHERE id = ? AND state = 'announced'`)
      .run(r.id)
    if (mark.changes !== 1) throw new Error('activation: rotation row not updated')
    return { activated: true, rotation_id: rid, public_key: r.new_key }
  })
  return run.immediate()
}

/**
 * POST /api/v1/key-rotation          register a rotation
 * POST /api/v1/key-rotation/activate activate a due planned rotation
 *
 * Both behind authMiddleware. onKeyChange is called with the agent_id after a
 * successful registration or activation (server.ts drops its trust profile
 * cache entry).
 */
export function createKeyRotationRouter(opts: { onKeyChange?: (agentId: string) => void } = {}): Router {
  const router = Router()

  router.post('/api/v1/key-rotation', authMiddleware, (req: any, res) => {
    try {
      const tenantId = req.tenant?.id
      if (!tenantId) return res.status(401).json({ error: 'Authentication required' })
      const result = registerKeyRotation(getDB(), {
        tenantId,
        keyClass: req.tenant.key_class === 'tenant_admin' ? 'tenant_admin' : 'runtime',
        keyId: req.tenant.key_id ?? null,
      }, req.body)
      if (result.status === 200) opts.onKeyChange?.(String(req.body.agent_id))
      return res.status(result.status).json(result.body)
    } catch {
      return res.status(500).json({ error: 'Failed to register rotation' })
    }
  })

  // Planned rotations are activated only here, never by the public trust read.
  router.post('/api/v1/key-rotation/activate', authMiddleware, (req: any, res) => {
    try {
      const tenantId = req.tenant?.id
      if (!tenantId) return res.status(401).json({ error: 'Authentication required' })
      const agentId = req.body?.agent_id
      if (!agentId || typeof agentId !== 'string') return res.status(400).json({ error: 'agent_id required' })
      const result = activateDuePlannedRotation(getDB(), tenantId, agentId)
      if (result.reason === 'agent_not_found') {
        return res.status(404).json({ error: 'Agent not found in this tenant', code: 'agent_not_found' })
      }
      if (result.activated) opts.onKeyChange?.(agentId)
      return res.json({ ok: true, ...result })
    } catch {
      return res.status(500).json({ error: 'Failed to activate rotation' })
    }
  })

  return router
}
