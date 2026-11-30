// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// A hold placed before an agent's wallet exists applies to the wallet when it is provisioned: an
// operator freeze made first leaves the new wallet frozen, and it is active once that hold goes.
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { writeFileSync, unlinkSync } from 'node:fs'
import { randomUUID, randomBytes } from 'node:crypto'

const seedPath = join(tmpdir(), `nano-seed-${randomUUID()}`)
let getDB: () => any
let service: any
let tenantId = ''

before(async () => {
  writeFileSync(seedPath, randomBytes(64).toString('hex'))
  process.env.NANO_SEED_PATH = seedPath
  delete process.env.NANO_WALLETS_PAUSED
  const schema = await import('../src/db/schema.js')
  const auth = await import('../src/auth/api-keys.js')
  const wallet = await import('../src/payment-rails/wallet.js')
  schema.initDB(':memory:')
  getDB = schema.getDB
  tenantId = auth.createTenant({ name: 'provision-holds', email: `provision-${randomUUID()}@test.local` }).tenant.id
  service = new wallet.AgentWalletService({ localWallet: {} as any })
})
after(() => { try { unlinkSync(seedPath) } catch {} })

function agent(name: string) {
  const db = getDB()
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status, is_root) VALUES (?, ?, ?, ?, 'active', 1)`).run(randomUUID(), tenantId, `root-${name}`, `pk-root-${name}`)
  db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES (?, ?, ?, ?, 'active')`).run(randomUUID(), tenantId, name, `pk-${name}`)
  db.prepare(`INSERT INTO delegations (id, tenant_id, parent_agent_id, child_agent_id, scope, status) VALUES (?, ?, ?, ?, 'commerce:send', 'active')`).run(randomUUID(), tenantId, `root-${name}`, name)
}

describe('a hold placed before provisioning', () => {
  it('leaves the new wallet frozen, and the operator release activates it', async () => {
    agent('pre-held')
    service.freezeWallet(tenantId, 'pre-held')
    const w = await service.provisionWallet(tenantId, 'pre-held')
    assert.equal(w.status, 'frozen')
    assert.equal((getDB().prepare(`SELECT status FROM agent_wallets WHERE id = ?`).get(w.id) as any).status, 'frozen')
    assert.equal(service.unfreezeWallet(tenantId, 'pre-held').result, 'unfrozen')
  })
  it('a wallet with no hold is provisioned active', async () => {
    agent('no-hold')
    assert.equal((await service.provisionWallet(tenantId, 'no-hold')).status, 'active')
  })
})
