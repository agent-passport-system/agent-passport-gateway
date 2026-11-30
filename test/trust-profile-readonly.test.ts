// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// The public trust read must not write. buildAgentTrustProfile is the builder
// behind GET /api/v1/public/trust/:agentId and /by-wallet/:address, which are
// unauthenticated. A due planned rotation, validly signed under the current
// key, must stay announced and agents.public_key must stay unchanged after the
// read. Nothing else may be written either (total_changes unchanged).

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { generateKeyPair, sign as edSign, canonicalize } from 'agent-passport-system'
import { initDB, getDB } from '../src/db/schema.js'
import { buildAgentTrustProfile } from '../src/gateway/trust-profile.js'

const TENANT = 'tenant-trust-readonly'

before(() => {
  initDB(':memory:')
  getDB().prepare(`INSERT INTO tenants (id, name, email) VALUES (?, ?, ?)`).run(TENANT, 'n', 'ro@test.local')
})

describe('public trust read is side-effect free', () => {
  it('a due, validly signed planned rotation is not activated by the read', () => {
    const db = getDB()
    const old = generateKeyPair()
    const next = generateKeyPair().publicKey
    db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, 'ro-agent', ?, 'active')`)
      .run(randomUUID(), TENANT, old.publicKey)
    const activationTime = new Date(Date.now() - 60_000).toISOString()
    // Same message the authenticated register route verifies (src/gateway/key-rotation.ts).
    const sig = edSign(canonicalize({
      domain: 'aeoess-gateway/key-rotation/v1', tenant_id: TENANT, agent_id: 'ro-agent',
      old_key: old.publicKey, new_key: next, mode: 'planned', activation_time: activationTime,
    }), old.privateKey)
    db.prepare(`INSERT INTO key_rotations (tenant_id, agent_id, old_key, new_key, mode, announced_at, activation_time, state, rotation_signature)
                VALUES (?, 'ro-agent', ?, ?, 'planned', ?, ?, 'announced', ?)`)
      .run(TENANT, old.publicKey, next, new Date(Date.now() - 120_000).toISOString(), activationTime, sig)

    const agent = db.prepare(`SELECT * FROM agents WHERE tenant_id = ? AND agent_id = 'ro-agent'`).get(TENANT) as any
    const before = (db.prepare(`SELECT total_changes() AS c`).get() as any).c
    const profile = buildAgentTrustProfile({
      db, agent, agentId: 'ro-agent', computeContinuityScore: () => ({ score: 0, context_break: false, signals: {} }),
    })
    const after = (db.prepare(`SELECT total_changes() AS c`).get() as any).c

    assert.equal(after, before, 'the read wrote rows')
    const row = db.prepare(`SELECT public_key FROM agents WHERE tenant_id = ? AND agent_id = 'ro-agent'`).get(TENANT) as any
    assert.equal(row.public_key, old.publicKey)
    const rot = db.prepare(`SELECT state, completed_at FROM key_rotations WHERE tenant_id = ? AND agent_id = 'ro-agent'`).get(TENANT) as any
    assert.equal(rot.state, 'announced')
    assert.equal(rot.completed_at, null)
    // The profile still reports the pending rotation.
    assert.equal(profile.key_rotation.state, 'announced')
    assert.deepEqual(profile.key_rotation.retired_keys, [])
  })
})
