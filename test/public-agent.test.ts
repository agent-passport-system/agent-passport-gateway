// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// A public lookup by agent_id names one agent only when one registration, of any status, has it.
// A lookup by wallet stays inside the wallet's tenant.
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import { initDB, getDB } from '../src/db/schema.js'
import { resolvePublicAgent, resolveAgentByNanoWallet } from '../src/gateway/public-agent.js'

before(() => {
  initDB(':memory:')
  const db = getDB()
  for (const t of ['tenant-a', 'tenant-b']) db.prepare(`INSERT INTO tenants (id, name, email) VALUES (?, ?, ?)`).run(t, t, `${t}@test.local`)
  const agent = db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, created_at) VALUES (?, ?, ?, ?, ?, ?)`)
  agent.run('a-unique', 'tenant-a', 'unique-agent', 'pk1', 'active', '2026-01-01 00:00:00')
  agent.run('a-shared', 'tenant-a', 'shared-agent', 'pk2', 'active', '2026-01-01 00:00:00')
  agent.run('b-shared', 'tenant-b', 'shared-agent', 'pk3', 'active', '2026-02-01 00:00:00')
  agent.run('b-retired', 'tenant-b', 'retired-elsewhere', 'pk4', 'revoked', '2026-03-01 00:00:00')
  agent.run('a-retired-twin', 'tenant-a', 'retired-elsewhere', 'pk5', 'active', '2026-01-01 00:00:00')
  agent.run('a-revoked-only', 'tenant-a', 'revoked-only', 'pk6', 'revoked', '2026-01-01 00:00:00')
  db.prepare(`INSERT INTO agent_wallets (id, tenant_id, agent_id, nano_address, wallet_index, status) VALUES ('w-b', 'tenant-b', 'shared-agent', 'nano_b', 0, 'active')`).run()
})

describe('public agent resolution', () => {
  it('an id one tenant has resolves to that agent', () => {
    const r = resolvePublicAgent(getDB(), 'unique-agent')
    assert.equal(r.kind, 'found')
    assert.equal((r as any).agent.tenant_id, 'tenant-a')
  })

  it('an id two tenants have is ambiguous, not the oldest', () => {
    assert.deepEqual(resolvePublicAgent(getDB(), 'shared-agent'), { kind: 'ambiguous' })
  })

  it('a revoked registration elsewhere still makes the id ambiguous', () => {
    assert.deepEqual(resolvePublicAgent(getDB(), 'retired-elsewhere'), { kind: 'ambiguous' })
  })

  it('an id whose only registration is revoked resolves to none', () => {
    assert.deepEqual(resolvePublicAgent(getDB(), 'revoked-only'), { kind: 'none' })
  })

  it('an unknown id resolves to none', () => {
    assert.deepEqual(resolvePublicAgent(getDB(), 'nobody'), { kind: 'none' })
  })

  it('a wallet resolves inside its own tenant even when the id is shared', () => {
    const agent = resolveAgentByNanoWallet(getDB(), 'nano_b')
    assert.equal(agent.tenant_id, 'tenant-b')
    assert.equal(agent.public_key, 'pk3')
    assert.equal(resolveAgentByNanoWallet(getDB(), 'nano_unknown'), null)
  })
})
