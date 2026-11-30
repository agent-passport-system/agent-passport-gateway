// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// Test preload for the public trust route: answers the RNWY trust check locally and, for chosen ids,
// changes the agent registration, or adds a second registration of the same agent_id, while the
// route is awaiting that answer.
import Database from 'better-sqlite3'

const realFetch = globalThis.fetch
globalThis.fetch = async (input, init) => {
  const url = String(input instanceof Request ? input.url : input)
  if (!url.startsWith('https://rnwy.com/')) return realFetch(input, init)
  const id = new URL(url).searchParams.get('id')
  const db = new Database(process.env.DB_PATH)
  db.pragma('busy_timeout = 5000')
  if (id === 'race-revoke') db.prepare(`UPDATE agents SET status = 'revoked' WHERE agent_id = 'rnwy-revoked'`).run()
  if (id === 'race-ambiguous') db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES ('row-ambiguous-2', 't-r2', 'rnwy-ambiguous', 'pk-ambiguous-2', 'revoked')`).run()
  if (id === 'race-addr-claim') db.prepare(`INSERT INTO agents (id, tenant_id, agent_id, public_key, status) VALUES ('row-addr-claim', 't-e2', ?, 'pk-addr-claim', 'active')`).run('0x' + 'cd'.repeat(20))
  if (id === 'race-rekey') db.prepare(`UPDATE agents SET public_key = ?, key_generation = key_generation + 1 WHERE agent_id = 'rnwy-rekey'`).run('cd'.repeat(32))
  db.close()
  return new Response(JSON.stringify({ score: 0.5, tier: 'test' }), { status: 200, headers: { 'content-type': 'application/json' } })
}
