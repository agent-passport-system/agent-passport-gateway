// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// The rotation authorization schema upgrade from the deployed schema (112636b):
// every column and the unique index are added, existing agents start at key
// generation 1, an existing rotation row is unchanged, a second run changes
// nothing, and a failure stops startup instead of being swallowed.

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import Database from 'better-sqlite3'
import { ensureRotationAuthorizationSchema, ROTATION_AUTHORIZATION_COLUMNS } from '../src/db/schema.js'

// key_rotations exactly as 112636b creates it, and agents reduced to the columns this upgrade touches.
function deployedSchema(): Database.Database {
  const db = new Database(':memory:')
  db.exec(`
    CREATE TABLE agents (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, public_key TEXT NOT NULL, status TEXT DEFAULT 'active');
    CREATE TABLE key_rotations (
      id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, old_key TEXT NOT NULL, new_key TEXT NOT NULL,
      mode TEXT NOT NULL CHECK(mode IN ('planned', 'emergency')), announced_at TEXT NOT NULL, activation_time TEXT NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('announced', 'revocation_in_progress', 'revocation_complete', 'activated')),
      completed_at TEXT, rotation_signature TEXT NOT NULL, created_at TEXT DEFAULT (datetime('now')));
    INSERT INTO agents (id, tenant_id, agent_id, public_key) VALUES ('1', 't', 'a', 'k1'), ('2', 't', 'b', 'k2');
    INSERT INTO key_rotations (tenant_id, agent_id, old_key, new_key, mode, announced_at, activation_time, state, rotation_signature, created_at)
      VALUES ('t', 'a', 'old-test', 'new-test', 'planned', '2026-04-06T03:05:16Z', '2026-04-07T00:00:00Z', 'announced', 'test', '2026-04-06 03:05:16');`)
  return db
}

describe('rotation authorization schema upgrade', () => {
  it('adds every column and the unique index, keeps agents at generation 1 and the old row unchanged', () => {
    const db = deployedSchema()
    const before = db.prepare(`SELECT * FROM key_rotations`).all()
    ensureRotationAuthorizationSchema(db)
    for (const [table, column] of ROTATION_AUTHORIZATION_COLUMNS) {
      assert.ok((db.prepare(`PRAGMA table_info("${table}")`).all() as any[]).some(c => c.name === column), `${table}.${column}`)
    }
    assert.equal(ROTATION_AUTHORIZATION_COLUMNS.filter(([t]) => t === 'key_rotations').length, 6)
    const idx = db.prepare(`SELECT sql FROM sqlite_master WHERE name = 'idx_rotations_authorization'`).get() as any
    assert.match(idx.sql, /UNIQUE/)
    assert.deepEqual(db.prepare(`SELECT DISTINCT key_generation FROM agents`).all(), [{ key_generation: 1 }])
    const after = db.prepare(`SELECT id, tenant_id, agent_id, old_key, new_key, mode, announced_at, activation_time, state, completed_at, rotation_signature, created_at FROM key_rotations`).all()
    assert.deepEqual(after, before)
    const added = db.prepare(`SELECT performed_by_key_class, performed_by_key_id, signature_verified, key_generation, authorization_id, authorization_expires_at FROM key_rotations`).get()
    assert.deepEqual(added, { performed_by_key_class: null, performed_by_key_id: null, signature_verified: null, key_generation: null, authorization_id: null, authorization_expires_at: null })
  })

  it('a second run changes nothing', () => {
    const db = deployedSchema()
    ensureRotationAuthorizationSchema(db)
    const schema = () => db.prepare(`SELECT name, sql FROM sqlite_master ORDER BY name`).all()
    const first = schema()
    ensureRotationAuthorizationSchema(db)
    assert.deepEqual(schema(), first)
  })

  it('a failed change stops startup with the missing items named', () => {
    const db = new Database(':memory:')
    db.exec(`CREATE TABLE agents (id TEXT PRIMARY KEY, public_key TEXT)`)
    assert.throws(() => ensureRotationAuthorizationSchema(db), /key_rotations/)
  })

  it('a non-unique index of the same name is refused', () => {
    const db = deployedSchema()
    db.exec(`ALTER TABLE key_rotations ADD COLUMN authorization_id TEXT`)
    db.exec(`CREATE INDEX idx_rotations_authorization ON key_rotations(authorization_id)`)
    assert.throws(() => ensureRotationAuthorizationSchema(db), /idx_rotations_authorization/)
  })
})
