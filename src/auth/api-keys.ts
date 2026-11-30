// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
/**
 * API Key Authentication — multi-tenant isolation
 *
 * Keys: aps_live_<32 random hex> (displayed once at creation)
 * Stored: SHA-256 hash only (key itself not stored)
 * Auth: Bearer token in Authorization header
 */

import { createHash, randomBytes } from 'node:crypto'
import { randomUUID } from 'node:crypto'
import { getDB } from '../db/schema.js'
import type { Plan } from '../db/schema.js'

/** Tenant authorization role. Distinct from `plan` (a billing concept).
 *  `admin` = platform operator with access to /api/v1/admin/* routes.
 *  `user`  = regular tenant (default). Added by security triage fix 1
 *  on 2026-04-11 to stop conflating enterprise-plan billing with admin
 *  authority. See CODE-AUDIT-2026-04-11.md §2.9 for context. */
export type TenantRole = 'admin' | 'user'

/** Class of the API key that authenticated the request. Per-key, unlike
 *  `role` (per-tenant, platform operator).
 *  `runtime`      = agent and integration keys (default, every legacy key).
 *  `tenant_admin` = the tenant's administration credential. Minted only by
 *                   the explicit issuance action (POST /auth/tenant-admin/issue,
 *                   account password required), never from another API key.
 *                   Short-lived, expiry enforced here in authenticateKey.
 *                   Required to manage the tenant's approver registry.
 *                   See src/auth/tenant-admin.ts. */
export type KeyClass = 'runtime' | 'tenant_admin'

export interface Tenant {
  id: string
  name: string
  email: string
  plan: Plan
  stripe_customer_id: string | null
  status: string
  role: TenantRole
  /** Set by authenticateKey: the class and id of the presenting key. */
  key_class?: KeyClass
  key_id?: string
}

function hashKey(key: string): string {
  return createHash('sha256').update(key).digest('hex')
}

/**
 * Create a new tenant + API key. Returns the raw key (only shown once).
 */
export function createTenant(opts: {
  name: string; email: string; plan?: Plan
}): { tenant: Tenant; apiKey: string } {
  const db = getDB()
  const tenantId = randomUUID()
  const rawKey = `aps_live_${randomBytes(32).toString('hex')}`
  const keyHash = hashKey(rawKey)
  const keyPrefix = rawKey.slice(0, 12)

  const plan = opts.plan || 'free'
  db.prepare(`INSERT INTO tenants (id, name, email, plan) VALUES (?, ?, ?, ?)`)
    .run(tenantId, opts.name, opts.email, plan)
  db.prepare(`INSERT INTO api_keys (id, tenant_id, key_hash, key_prefix, name) VALUES (?, ?, ?, ?, ?)`)
    .run(randomUUID(), tenantId, keyHash, keyPrefix, 'default')

  const tenant: Tenant = {
    id: tenantId, name: opts.name, email: opts.email,
    plan: plan as Plan, stripe_customer_id: null, status: 'active',
    role: 'user',
  }
  return { tenant, apiKey: rawKey }
}

/**
 * Authenticate a request by API key. Returns tenant or null.
 * A key past its expires_at is refused like a revoked one. A runtime key
 * with NULL expires_at (every legacy key) does not expire. A tenant_admin
 * key must carry a parseable expiry in the future: NULL or malformed is
 * refused, so an admin row written without one (562c128 on this branch
 * minted such rows) never authenticates.
 */
export function authenticateKey(rawKey: string): Tenant | null {
  const db = getDB()
  const keyHash = hashKey(rawKey)
  const nowMs = Date.now()
  const row = db.prepare(`
    SELECT t.*, k.id AS key_id, k.key_class AS key_class, k.expires_at AS key_expires_at
    FROM tenants t
    JOIN api_keys k ON k.tenant_id = t.id
    WHERE k.key_hash = ? AND k.revoked_at IS NULL AND t.status = 'active'
      AND (k.expires_at IS NULL OR k.expires_at > ?)
  `).get(keyHash, new Date(nowMs).toISOString()) as
    (Tenant & { role?: string; key_class?: string; key_expires_at?: string | null }) | undefined

  if (!row) return null
  if (row.key_class === 'tenant_admin') {
    const exp = typeof row.key_expires_at === 'string' ? Date.parse(row.key_expires_at) : NaN
    if (!Number.isFinite(exp) || exp <= nowMs) return null
  }
  delete row.key_expires_at
  // Update last_used_at
  db.prepare(`UPDATE api_keys SET last_used_at = datetime('now') WHERE key_hash = ?`).run(keyHash)
  // Normalize role: the column is added by an idempotent ALTER TABLE in
  // schema.ts, but defensively default to 'user' if the migration has not
  // run on a stale DB connection.
  const role: TenantRole = row.role === 'admin' ? 'admin' : 'user'
  // Anything but an explicit tenant_admin is a runtime key.
  const key_class: KeyClass = row.key_class === 'tenant_admin' ? 'tenant_admin' : 'runtime'
  return { ...row, role, key_class }
}

/**
 * The only routes a tenant_admin key authenticates on: approver register,
 * list and revoke, the read-only account summary, agent key rotation
 * register (needed for emergency rotation), and reading or changing the
 * enforcement mode (changing it needs this key). An allowlist, so a
 * route added later is closed to admin keys until it is listed here.
 * Everything else, including approval open/sign/decide/receipt and runtime
 * rotate-key/regenerate-key, refuses an admin key. The admin key therefore
 * cannot mint, rotate or renew a runtime key.
 *
 * Matched against the full request path (req.originalUrl without the
 * query), so the answer is the same at every mount point authMiddleware
 * runs under. Case-insensitive with an optional trailing slash, the way
 * Express routes by default. HEAD is not listed.
 */
export const TENANT_ADMIN_ROUTES: ReadonlyArray<{ method: string; path: RegExp }> = [
  { method: 'GET', path: /^\/api\/v1\/account\/?$/i },
  { method: 'GET', path: /^\/api\/v1\/approvers\/?$/i },
  { method: 'POST', path: /^\/api\/v1\/approvers\/?$/i },
  { method: 'POST', path: /^\/api\/v1\/approvers\/[^/]+\/revoke\/?$/i },
  // Agent key rotation register. Emergency mode requires a tenant_admin key
  // (src/gateway/key-rotation.ts), so the admin key must reach this route.
  // Planned mode still needs the old key's signature, whichever key calls it.
  // Activation (/key-rotation/activate) is not listed: runtime keys only.
  { method: 'POST', path: /^\/api\/v1\/key-rotation\/?$/i },
  // Enforcement modes. Changing a mode requires a tenant_admin key (simulation/router.ts), so the
  // admin key must reach PUT. It can also read the mode and the migration metric.
  { method: 'GET', path: /^\/api\/v1\/modes\/?$/i },
  { method: 'PUT', path: /^\/api\/v1\/modes\/?$/i },
  { method: 'GET', path: /^\/api\/v1\/modes\/migration-metric\/?$/i },
]

export function tenantAdminRouteAllowed(method: string, originalUrl: string): boolean {
  const path = String(originalUrl || '').split('?')[0]
  return TENANT_ADMIN_ROUTES.some(r => r.method === method && r.path.test(path))
}

/**
 * Express middleware: authenticate and attach tenant to req.
 * A tenant_admin key outside TENANT_ADMIN_ROUTES gets 403 tenant_admin_scope.
 */
export function authMiddleware(req: any, res: any, next: any) {
  const authHeader = req.headers.authorization
  if (!authHeader?.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing API key. Use: Authorization: Bearer aps_live_...' })
  }
  const key = authHeader.slice(7)
  const tenant = authenticateKey(key)
  if (!tenant) {
    return res.status(401).json({ error: 'Invalid or revoked API key' })
  }
  if (tenant.key_class === 'tenant_admin' && !tenantAdminRouteAllowed(req.method, req.originalUrl ?? req.url)) {
    return res.status(403).json({
      error: 'A tenant_admin key is limited to approver management and account read. Use a runtime key for this endpoint.',
      code: 'tenant_admin_scope',
    })
  }
  req.tenant = tenant
  next()
}

/**
 * Express middleware: require platform-operator role. Must be chained
 * AFTER authMiddleware so req.tenant is populated.
 *
 * Checks tenant.role === 'admin', NOT tenant.plan. The `plan` column is
 * a billing concept (free/pro/enterprise) and must not be used for
 * authorization. Before this middleware existed, the three /api/v1/admin/*
 * routes gated on `plan === 'enterprise'`, which meant any paying
 * enterprise customer would have inherited platform-operator capabilities
 * including listing and soft-deleting other tenants.
 *
 * The tenant matching GATEWAY_OPERATOR_EMAIL (and, if set,
 * GATEWAY_OPERATOR_EMAIL_ALIASES) is elevated to role='admin' by the
 * idempotent migration in src/db/schema.ts. If that variable is unset, no
 * tenant is elevated. All other tenants default to role='user' regardless
 * of plan.
 *
 * Reference: CODE-AUDIT-2026-04-11.md §2.9, security triage fix 1.
 */
export function requireAdmin(req: any, res: any, next: any) {
  const tenant: Tenant | undefined = req.tenant
  if (!tenant) {
    // Defensive: should never reach here if authMiddleware ran first.
    return res.status(401).json({ error: 'Authentication required' })
  }
  if (tenant.role !== 'admin') {
    return res.status(403).json({ error: 'Admin role required for this endpoint' })
  }
  next()
}

/**
 * Express middleware: require a tenant_admin key of the authenticated
 * tenant. Must be chained AFTER authMiddleware.
 *
 * This is the tenant's own administration credential, not the platform
 * operator: requireAdmin (tenants.role) is a different check and does not
 * satisfy this one. A runtime key gets 403 tenant_admin_required.
 * Tenant scoping is the caller's job: routes behind this middleware read
 * and write only rows of req.tenant.id.
 */
export function requireTenantAdmin(req: any, res: any, next: any) {
  const tenant: Tenant | undefined = req.tenant
  if (!tenant) {
    return res.status(401).json({ error: 'Authentication required' })
  }
  if (tenant.key_class !== 'tenant_admin') {
    return res.status(403).json({
      error: 'A tenant_admin key is required for this endpoint. Runtime keys cannot manage approvers.',
      code: 'tenant_admin_required',
    })
  }
  next()
}
