// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
/**
 * Resolving the agent a public, unauthenticated trust lookup names.
 *
 * agent_id is unique only inside a tenant. A public lookup by agent_id alone names one agent only
 * when exactly one registration, in any tenant and with any status, has that id. When several do,
 * the id is ambiguous and the lookup refuses instead of picking one (the route used to show the
 * oldest active registration with a warning header). Counting every status keeps the meaning of a
 * public id stable: it cannot start naming another tenant's agent because a registration was
 * revoked. A lookup by wallet address keeps the wallet's own tenant, so it is never ambiguous.
 *
 * A cached profile belongs to one registration. registrationFingerprint names the registration and
 * the state the profile was built from, and a cached profile is served only while it still matches.
 */
import type Database from 'better-sqlite3'

export type PublicAgentResolution =
  | { kind: 'found'; agent: any }
  | { kind: 'ambiguous' }
  | { kind: 'none' }

/** The active agent a public agent_id names, ambiguous when more than one registration has it. */
export function resolvePublicAgent(db: Database.Database, agentId: string): PublicAgentResolution {
  const matches = db.prepare(`SELECT * FROM agents WHERE agent_id = ? LIMIT 2`).all(agentId) as any[]
  if (matches.length > 1) return { kind: 'ambiguous' }
  return matches.length === 1 && matches[0].status === 'active' ? { kind: 'found', agent: matches[0] } : { kind: 'none' }
}

/** The registration a profile is built from and the state it reflects. A cache entry must match it. */
export function registrationFingerprint(agent: any): string {
  return JSON.stringify([agent.id, agent.tenant_id, agent.agent_id, agent.status, agent.public_key, agent.key_generation ?? null])
}

/** The active agent an active Nano wallet belongs to, looked up inside the wallet's tenant. */
export function resolveAgentByNanoWallet(db: Database.Database, address: string): any | null {
  const wallet = db.prepare(
    `SELECT tenant_id, agent_id FROM agent_wallets WHERE nano_address = ? AND status = 'active' LIMIT 1`,
  ).get(address) as { tenant_id: string; agent_id: string } | undefined
  if (!wallet) return null
  return db.prepare(`SELECT * FROM agents WHERE tenant_id = ? AND agent_id = ? AND status = 'active' LIMIT 1`)
    .get(wallet.tenant_id, wallet.agent_id) ?? null
}

export const AMBIGUOUS_PUBLIC_ID = {
  found: false,
  reason: 'ambiguous_agent_id',
  error: 'More than one registration has this agent id, so it does not name one agent. Look the agent up by its wallet, or ask its operator.',
} as const
