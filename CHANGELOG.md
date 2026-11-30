# Changelog

## Unreleased

**Nano payment lifecycle, not activated.** The source now contains a payment lifecycle for agent wallet sends. Each send is a durable operation that reserves budget on every delegation in its chain, signs one block and publishes it through a single call site. It counts as spent when the configured node reports that the operation's own block is confirmed, or when an operator resolves a conflict incident that way with evidence the operator supplies.

The server in this release does not activate it. `NANO_LIFECYCLE_ACTIVATED` in `src/payment-rails/nano-activation.ts` is false in source and is not read from the environment, so the server never installs the lifecycle runner. After authentication and the `Idempotency-Key` header check, `POST /api/v1/wallets/send` refuses every request with nothing reserved: 403 while the operator send switch is off or the pause is on, 503 otherwise. `GET /healthz/nano-lifecycle` reports `disabled`. The legacy publish paths stay closed. No environment or runtime configuration makes the server publish a Nano block. The lifecycle code itself can be run by the tests and by a standalone harness with a fake node, which is the point of shipping it.

What the lifecycle code does when a test or harness runs it:

- `POST /api/v1/wallets/send` requires an `Idempotency-Key` header. One key is one payment, and a retry returns the same operation. The answer is 202 with the operation, and `GET /api/v1/wallets/ops/:id` reports its state.
- A send is built only on an account state an operator recorded for that wallet. If the node reports a different frontier or balance, the send waits and nothing is signed.
- A payment that may have been published never releases its reservation automatically. A payment cancelled before any publish attempt releases its reservation.
- A different block on the same previous that carries a valid signature of the account is an incident. The wallet is frozen, the delegation chain is held, new sends stop, and only an operator resolution that matches the recorded incident ends it. A reported block that does not verify is a node fault and freezes nothing.
- Pilot caps (`NANO_PILOT_MAX_PAYMENT_RAW`, `NANO_PILOT_MAX_WALLET_RAW`, `NANO_PILOT_MAX_PAYMENTS`) must all be set, or every send is refused.

Known limits, stated on purpose:

- A confirmation is taken from the one configured node. If that node reports a false confirmation, the gateway can count the payment as spent, report it confirmed to the caller and stop publishing its block even when the recipient was not paid. The signed block still exists and the network can accept it if someone broadcasts it later. Later sends from that wallet stop until an operator acts.
- A reservation is never released by time. If a block is dropped or the node is unreachable, the amount stays held on every delegation in the chain until the block confirms or an operator resolves it.
- One faulty node stops new sends for every tenant.
- An operator resolution is checked against what the gateway recorded, but the gateway does not contact or authenticate the outside sources the operator names.
- None of this has had an independent security review.

**Upgrading.** Startup creates `wallet_ops`, `wallet_op_reservations`, `wallet_op_attempts` and `wallet_frontiers`, although the lifecycle is off. The refusal text for a send while `NANO_WALLET_SEND_ENABLED` is unset no longer says budgets are in USD. A new dependency, `@noble/hashes`, is pinned at 1.8.0.

## 0.5.3 (2026-11-29)

This release is 0.5.2 with the fixes below. It does not include the Nano payment lifecycle work listed under Unreleased on the main branch. Nano publishing stays disabled.

**Upgrading.**

- Startup runs checked migrations for the new columns and tables, and stops if one cannot complete.
- A runtime key gets 403 `tenant_admin_required` on `PUT /api/v1/modes`, and a workflow configured looser than its tenant no longer loosens anything.
- Planned rotations created before the upgrade never activate. Create them again with a `rotation_signature`, then call the activate route.
- For code that calls the freeze and thaw functions directly, thaw proposals made before the upgrade are not bound to a freeze and are refused. Propose them again.
- A wallet that was frozen before the upgrade gets a legacy hold, which an operator lifts with the wallet unfreeze route. Lifting it does not lift any other active hold, and the wallet stays frozen while one remains.
- An agent whose entity endpoint is unavailable or misconfigured is denied until the endpoint answers correctly.
- Requests whose scope is on the default high-risk list, `commerce:send` included, are refused pre-flight whatever playbooks exist.
- Public trust lookups can now answer 409 (`ambiguous_agent_id`, `registration_changed`), and shared caches no longer serve profiles stale.
- A `validAt` outside the gateway's RFC 3339 profile, or more than five minutes ahead, counts as no evidence.
- A `workflow_id` that is not a string is refused with 400.

**Security: any runtime key could rotate any agent's key (GHSA-4p2j-hph3-vwrq).** `POST /api/v1/key-rotation` accepted any runtime key of the tenant, did not verify `rotation_signature` and did not compare `old_key` with the agent's current key. An emergency rotation wrote the new key at once, and a planned rotation was activated while a trust profile was built, including on the unauthenticated public trust routes.

- Both modes require `old_key` to equal the agent's current key, and the key write is a compare-and-set on it. The new key must be an admissible Ed25519 key in 64 hex characters.
- A planned rotation needs a `rotation_signature` under `old_key` over a message that binds the tenant, the agent, both keys, the key generation, the activation time and a submission deadline at most 7 days ahead. Each authorization is usable once.
- An emergency rotation needs a `tenant_admin` key.
- Activation moved to the authenticated `POST /api/v1/key-rotation/activate`, which checks the keys, the generation and the stored authorization again under the write lock. Rotation rows written before this release never activate. The public trust routes no longer write.

**Security: a runtime key could change the enforcement mode (GHSA-927v-pr99-f6w3).** `PUT /api/v1/modes` accepted any runtime key, so the runtime the gateway governs could switch its own tenant from `enforce` to `observe`. Every mode change, for the tenant or a workflow and in either direction, now needs a `tenant_admin` key. Runtime keys still read the mode.

- The tenant mode, configured or default, is a floor. A workflow mode named by `workflow_id` on `/evaluate` applies only when its decision is stricter, so a workflow can hold an action the tenant passes but never pass one the tenant holds. Responses add `mode_source` (`tenant`, `default` or `workflow`).
- `GET /api/v1/modes` reports the tenant floor as `active_mode`, and it and the migration metric report a mode configuration that cannot be read as unavailable, with the `mode_error` that makes admission block.

**Security: signatures under small-order Ed25519 key material were accepted (GHSA-4jv7-p7xm-cp8m, see GHSA-72cm-hhw9-f66f).** The pinned agent-passport-system 3.3.1 verifier, and Node's verifier where the gateway calls it directly, accept certain small-order public keys and signatures independently of the message being verified. An admissibility check now runs when a key is registered (agents, key rotations, approvers), and before the gateway accepts the result of a signature check on receipts, bilateral receipts, approval sign and decide, audit bundles, sink verification, regulated-action dispositions, the governance hook, intent cards and the DID cache. Keys stored earlier are checked again at verify time. The delegation contract helpers, which no route calls, refuse the same material. Agent registration still accepts some placeholder keys that are not hex, which never verify a signature. Moving to a supported SDK line is separate work.

**Security: the governance automations' root signing key could be derived.** It was the sha256 of a fixed label and the gateway's public key. It is now 32 random bytes per process.

**Security: BMO creation, task assignment and acceptance, playbook registration and fire, and the posture route apply the agent's current authority (GHSA-cmw4-67fg-w9j7, and GHSA-5g77-rf3w-67rg for the posture route).** Their checks now run inside the transaction that acts, not before it.

- BMO creation checks that the issuer exists, its posture on both operation scopes (`bmo:write`, `data:retention`), its newest active delegation, its retention grant and its bound chain.
- Task assignment and acceptance require an active assignee, checked inside the transition. Delivery is bound to the stored assignee.
- A playbook names a real delegation of the tenant. Registration and every fire check that delegation, its bound chain, its grant of each response scope under the SDK scope matcher, the subject's place on its bound path and the acting agent's posture. A fire reads the clock inside its transaction and checks every stored response scope again. Unreadable playbooks are skipped and an unreadable expiry is not live.
- No registered playbook waives the high-risk pre-flight guard, because the registry cannot show customer approval of a waiver.
- The posture route refuses any change to a revoked agent, and to a frozen one, which is restored through the thaw procedure.

**Security: freeze, thaw and wallet holds.** Freeze and thaw are library functions that no HTTP route exposes in this release. A panic freeze writes the epoch bump, the agent status, the wallet hold and the signed freeze record in one transaction, and publishes its events after the commit. A thaw proposal is bound to the agent's newest active freeze when it is made, is decided inside the transaction that writes, restores only a frozen agent, lifts only the freeze it is bound to and the earlier ones it supersedes, and refuses while a newer freeze is active. Finalizing a completed thaw again changes nothing. A destroy completes only for an agent that is revoked when it commits. Freezes are ordered by the epoch each one set.

- Each wallet restriction is a separate hold, whether it comes from a panic freeze, an operator freeze, a revocation or the state before this release (a legacy hold). Each is lifted only by its own path, and a revocation hold is never lifted. A wallet is active only when no hold remains and its agent is neither revoked nor frozen. A wallet provisioned for an agent that already has a hold is created frozen.
- `/revoke`, identity provider revocation, a `zero_authority` freeze and a destroy place a revocation hold.
- A thaw approval is a record signed by the gateway that names the signer, not the administrator's own signature.

**Security: the enforcement mode is decided before the debit.** A permit that the mode blocked was still charged to the delegation budget, and its spend alert email was still sent. The mode is now resolved inside the admission transaction, before the evaluation record and the debit, so a blocked permit debits nothing and sends no alert. A missing mode configuration still means the default mode (`observe`). A configuration that cannot be read, or that names an unsupported mode, blocks the request with `mode_error`.

**Security: an entity status that cannot be established denies.** An agent bound to an entity was allowed through when the entity endpoint was unavailable. The request is now a mandatory denial, `entity_status_unknown`, when the binding is incomplete, the stored endpoint fails the URL guard, the lookup times out, errors or is redirected, the answer is not 2xx, or it carries no string status or a malformed ceiling. `entity_check` names the case. The denial debits nothing, is recorded, and holds in every enforcement mode. A failure recording it is a 500, not a pass. The tenant's runtime key configures the endpoint, so this does not make it a trusted authority.

**Security: public trust answers are bound to one registration.** The profile cache was keyed by `agent_id` alone, so a profile could outlive a revocation or be served for another tenant's registration of the same id.

- The origin cache is keyed by the registration, and an entry is served only while the registration has the tenant, `agent_id`, status, public key and key generation the profile was built from. Both the profile and attestation routes resolve the registration before reading the cache.
- An `agent_id` that more than one registration of any status has is answered 409 `ambiguous_agent_id`. A lookup by Nano wallet looks the agent up inside the wallet's own tenant.
- When the registration changes while the route waits on the optional RNWY enrichment (revoked, rekeyed, or the public id now resolving elsewhere), the answer is 409 `registration_changed`, and a retry is safe.
- Shared caches may reuse a profile, on the agent and by-wallet routes, for at most 60 seconds and must revalidate it after that (`public, max-age=60, must-revalidate`). The dedicated attestation responses, governance attestation projections (`?signal=governance_attestation`) and the 409 and 400 refusals are `no-store`.

A trust profile is not an admission token. Neither guarantee above shows that every field of a profile reflects current authority, because the origin keeps a profile up to five minutes while its registration is unchanged. Admission is decided by `/evaluate`.

**Security: `validAt` must follow the gateway's documented RFC 3339 profile.** The freshness gate accepted anything `Date.parse` could read, including times with no offset and impossible dates moved to another day. It now accepts only that profile, which needs a four-digit year, a real proleptic Gregorian date, uppercase T, and Z or an offset. The profile excludes leap seconds and keeps millisecond precision, so a longer fraction is truncated to milliseconds. A `validAt` more than five minutes ahead is refused. The SDK computes freshness from the same instant the gateway validated. A refused descriptor counts as no evidence. The descriptor is supplied by the caller and is not signed, so the gate stops an honest caller with stale evidence, not one that misstates when its evidence was produced.

**Admission decision records.** `/evaluate` now records the effective decision as `admission_decisions`, written in the transaction that decides the debit, beside the evaluation receipt, which keeps its meaning as the raw policy verdict. A row exists for every recorded policy evaluation, including mandatory denials. It binds the evaluation, the acting agent, a commitment to the action, the raw verdict, the deciding mode and its source, the workflow the request named with the tenant floor mode and the workflow's mode, the effect, the effective verdict, the reasons, the delegation, the amount debited and the decision time. Responses carry `admission_digest`, and `GET /api/v1/admission-decisions/:evaluationId` returns a tenant's row with a check that its digest still matches. The digest detects a row whose recorded fields no longer match their digest, but it does not authenticate the record, and the action commitment does not bind every parameter of an action executed elsewhere.

**Receipt verification context.** Receipts and bilateral receipts store the key each signature was verified under and its key generation, per signer, only for a signature that verified. Rows from before this release stay empty, meaning unknown. This records what was checked at ingestion, not that the key's registration was authorized. The public resolver `/.well-known/receipts/:receiptId` does not return these columns yet.

**Task completion after a revocation.** Task evidence, review and delivery stay open after the assignee is suspended, frozen or revoked, so work accepted earlier can still be accounted for. A completed task is therefore not evidence that its work was authorized when it was performed. A new external effect triggered by delivery needs its own admission decision.

**Version reporting.** `/healthz`, `/health`, `/api/v1/status` and the startup line report the version in `package.json`. They said 0.5.0 before.

## 0.5.2 (2026-11-29)

**Security: a restricted scope list in an unsupported shape was accepted without reliably enforcing the restriction (GHSA-hqhm-wjfq-f87f).** `POST /api/v1/agents/:agentId/posture` with `status: restricted` accepted any truthy `restricted_scopes` value, stored it and answered 200. `/evaluate` applied the restriction reliably only when the stored value was an array of strings. For other shapes, such as a string or an object, whether a requested scope was restricted depended on the value, and in many cases nothing was restricted while the posture call had reported success.

- The posture route now requires `restricted_scopes` as a non-empty array of non-empty strings for `status: restricted`, and answers 400 otherwise. Scope matching is unchanged: an entry restricts the scope it names and every scope that starts with it followed by `:`.
- `/evaluate` denies a restricted agent whose stored list is missing or cannot be read as that shape, with the reason `posture_unreadable`, in every enforcement mode. The denial records the evaluation, mints a deny receipt and debits nothing. The check on arrival and the check inside the decision transaction use the same predicate.
- Mandatory posture denials (`agent_suspended`, `scope_restricted`, `posture_unreadable`, and an agent no longer active at the decision) now also return `effective_verdict: "deny"` and `enforced: true`, so a caller that acts on `effective_verdict` stops.

**Upgrading.** After the upgrade, `/evaluate` denies every request for a restricted agent whose stored list has an unsupported shape, until its posture is set again with a valid list. This is intended. To find such agents, look for rows in `agents` with `status = 'restricted'` whose `restricted_scopes` is not a JSON array of non-empty strings.

This release is 0.5.1 with this fix only.

## 0.5.1 (2026-11-29)

**Security: `/evaluate` could permit for an agent whose posture changed before the decision (GHSA-hmgp-5r2x-33ww).** `POST /api/v1/evaluate` read the acting agent's `status` and `restricted_scopes` when the request arrived, then waited on the entity verification call, a module load and the freshness gate before it decided. The decision transaction read the delegation and every grantor on its chain again, but not the acting agent. So an agent suspended, frozen, revoked through its status, or restricted for the requested scope while a request was waiting could still get a permit, and the spend was debited. Each request in flight was affected on its own.

- The decision transaction now reads the acting agent's row first. It denies unless the agent is active, or restricted with the requested scope not in its restricted list. A missing row or any other status denies.
- That denial records the evaluation, mints a deny receipt and debits nothing. It is returned before the enforcement mode is applied, so `observe` and `warn` do not turn it into a permit, the same as the check when the request arrives.

This release is 0.5.0 with this fix only. It does not include the Nano payment lifecycle work listed under Unreleased on the main branch.

## 0.5.0 (2026-11-11)

**BREAKING: Nano publishing is disabled.** Agent wallet sends, receives and settlement payouts now refuse to publish, even when their feature switches are enabled. These paths stop before deriving a private key or contacting a Nano node. If a send has already debited a delegation budget, the debit is reversed and the attempt is recorded as failed.

The previous opt-in send path had no durable payment record before publication. A crash or timeout could therefore leave a payment without a record the gateway could reconcile. Publishing remains disabled until a payment lifecycle with that record is available in the public gateway.

**Explicit spending units.** Delegations can now declare `spend_unit` as `iso4217:USD:minor` (cents) or `nano:XNO:raw`, with `spend_limit_minor` as a canonical decimal integer string. Amounts are calculated exactly, without currency conversion.

A child cannot take a different spending unit from its parent, exceed its parent's remaining budget or receive an unlimited budget from a limited parent. A unit-declared child is refused under a legacy parent with a bounded budget, because that budget's unit is unknown. A legacy grant is also refused under a unit-declared parent.

`spend_limit` and `spend_unit` cannot be supplied together. Existing grants are not assigned a unit automatically.

**BREAKING: wallet send request amounts.** `POST /api/v1/wallets/send` now accepts `amount_raw` as an exact integer string or `amount_xno` as an exact decimal string. JSON numbers are refused, because they cannot represent every raw XNO amount.

A send requires an XNO-denominated delegation, and every bounded ancestor must be declared in the same unit. Legacy budgets without a declared unit cannot authorize Nano spending. Publishing remains disabled regardless of these checks.

**Evaluation and reporting.** For a unit-declared delegation, `/evaluate` denies requests with a positive estimated cost and any `commerce` action. In a shadow mode, `effective_verdict` may still be `permit`. That result is not authorization to execute a payment.

The public trust profile now reports a delegation's declared unit and exact limit and usage, and a zero limit is reported as zero, not as unlimited. The signed governance attestation keeps the draft v0.1 schema:

- For a legacy delegation it no longer asserts a currency. 0.4.3 and earlier labelled every budget XNO, although the counters of a legacy budget may hold USD or XNO amounts.
- For a unit-declared delegation the attestation is refused with `422 attestation_unavailable`, because the v0.1 schema cannot state an exact unit budget.
- The attestation's `delegation_chain_hash` now matches the decision record's for the same chain. The attestation used to keep a `null` spend limit in the hashed chain and the decision record dropped it, so a chain with an unlimited link got two different hashes. Both now drop it, as the SDK canonicalization does. For such a chain the attestation's hash changes once, to the value decision records already carry. Other chains hash as before.

The FinOps delegation view still reads the legacy budget columns and does not show unit-declared limits.

**Upgrading.** Startup adds `spend_unit`, `spend_limit_minor` and `spend_used_minor` to existing databases, and a failure to add a required column prevents startup. Existing delegation rows are not backfilled. Grants without a declared unit keep their legacy accounting, except that Nano sending is unavailable.

Do not downgrade to an earlier version with the old Nano publishing path enabled.

## 0.4.3 (2026-11-11)

**Security: a delegation's budget did not cover spending below it (GHSA-w2v3-jgwx-8xjf).** In every earlier version, `POST /api/v1/evaluate` and `POST /api/v1/wallets/send` checked and debited only the acting agent's own delegation. Spending under a child delegation did not count against its parent's budget, so a grant that was split into sub-delegations could authorize more in total than the grant allowed.

- A spend now has to fit every bounded delegation on the acting delegation's chain, and a permit debits every delegation on that chain in the same transaction.
- `POST /api/v1/wallets/send` now checks the whole delegation chain for a revoked, suspended or frozen grantor, as `/evaluate` already did, and treats a `spend_limit` of 0 as a zero budget. Before, it read 0 as no limit.
- A Nano send that fails before its block is published releases its debit. A send that fails while or after publishing keeps the debit and is recorded as `pending` with the reason `outcome_unknown`, because the block may still be accepted.

**BREAKING: Nano wallet send is off by default.** Delegation spend limits are created in USD, and `POST /api/v1/wallets/send` debits XNO against the same counter, so a limit does not mean the same amount on that route. Sends are refused unless `NANO_WALLET_SEND_ENABLED=1` is set, and `NANO_WALLETS_PAUSED=1` still refuses them when it is. Leave the flag unset until budgets carry their own unit.

**Upgrading an existing installation.** Earlier versions recorded a child's spending without adding it to its ancestors' counters, and updating the code does not repair those values. On its first start, 0.4.3 holds every delegation whose counter cannot be trusted and refuses spending through it, even where no budget was exceeded:

- every ancestor of a delegation that had spent, through `parent_delegation_id`
- every sub-delegation from before 0.4.1, which has no `parent_delegation_id`, together with its grantor's inbound delegation and that delegation's ancestors

The holds are listed in the `chain_spend_holds` table, with each delegation's direct `spend_used` at upgrade time. To release a chain, either revoke it and grant new delegations, or reconcile each ancestor's counter from the direct spending of its whole subtree and then delete its hold rows. Delete a hold row only after that reconciliation or revocation is complete. Keep the record of any spending that exceeded a limit. Do not cap a counter to make it fit. A new database gets no holds.

**Do not downgrade a database upgraded to 0.4.3 to an earlier gateway version.** Earlier versions do not enforce the spending holds and restore the ancestor budget vulnerability.

**Remaining limitations, not changed by this release.** `/evaluate` accepts the cost the caller reports, so its budget accounting is only as accurate as those values, and it does not establish what an executed action cost. Nano wallet sending needs budgets that carry their own unit and a pending record written before a block is broadcast before it should be enabled.

## 0.4.2 (2026-11-04)

**Security: Nano master seed generation (GHSA-x746-727g-7gxp).** Before this release, when the Nano payment rail had no seed file, `getMasterSeed()` created one from a random source built on `Math.random`. A seed created that way may be predictable. Updating does not repair an existing seed: if your gateway created its own seed, follow the steps in the advisory to replace it.

- The gateway no longer creates a seed implicitly. A missing or malformed seed file is an error, and in production the server refuses to start while the Nano wallets are in use without a seed. A new seed comes only from `npm run nano:seed-init`, which uses `crypto.randomBytes`.
- `NANO_WALLETS_PAUSED=1` pauses every wallet operation, for example while a seed is rotated. `npm run nano:seed-addresses` prints the addresses a seed file derives, to check a backup.
- Agent wallets start at index 1. The first agent wallet used to share index 0 with the gateway's settlement wallet.
- nanocurrency-web 2.0.0 (no crypto-js), body-parser 2.4.0, proxy-addr 2.0.8.

## 0.4.1 (2026-10-05)

**BREAKING: scoped approvals refuse fields they cannot bind.** `POST /api/v1/approvals`,
`POST /api/v1/approvals/:id/sign` and `POST /api/v1/approvals/:id/decide` answer
`400 {code: "unbindable_field", fields: [...]}` when the body carries `amount`, `currency`,
`params` or `target`. Before, these fields were accepted and silently dropped: nothing
stored them, the approver signature did not cover them and the receipt did not carry
them, so a caller could believe an amount or a payee had been approved when only the
action class and `requested_scope` were. Encode limits in `requested_scope` instead.
`estimated_total` (the advisory value gate at open) is unchanged.

**BREAKING: `/sign` and `/decide` refuse request content.** `subject`, `action_class` and
`requested_scope` in a `POST /api/v1/approvals/:id/sign` or `/decide` body answer
`400 {code: "request_bound_field", fields: [...]}` and nothing is stored. Before, they
were accepted and ignored: the signed commitment and the receipt always came from the
request as opened, so they could not change what was approved, but a caller could
believe they had. Open a new request to change them. `POST /api/v1/approvals` still
takes all three.

**BREAKING: `/sign` takes `approver_id`, `reason` and `signature` only.**

- `approver_id` must name an approver the tenant admin registered (below). Its public
  key, authority, key class and office come from the registry.
- `signature` is required: an Ed25519 signature, under the registered key, over the
  request commitment that `GET /api/v1/approvals/:id` returns as `commitment.message`.
- `approver_public_key`, `authority`, `key_class`, `office_id`, `decision_latency_ms`
  and `batch_size` in the body answer `400 {code: "server_bound_field", fields: [...]}`.
  One `/sign` call is one signature over one request commitment, so the batch is not
  the caller's to state.
- Elapsed time between opening and signing is no longer a reason to refuse: the
  `latency_impossible` 429 is gone. The gateway stores the server-measured request age
  on the signature row (`elapsed_since_open_ms`) as telemetry. It is not a measure of
  review or reading time.
- The rubber-stamp check no longer runs on `/sign`, and the success body has no
  `fatigue_flag`. On this route its only discriminating input was the request age,
  which is not review time. The 429 it used to return is gone.
- For high-risk tiers the approver must not be registered as the agent owner, the
  agent itself, or the API key that opened the request, and must not hold the agent's
  key. The body `requested_by` label is no longer part of that check. The check
  compares registered identities and keys. It does not prove that a separate person
  holds the approver key.

**New: tenant admin credential and approver registry routes.**

- `POST /auth/tenant-admin/issue` with the account owner's `email` and `password`
  returns a `tenant_admin` API key that expires 15 minutes after issuance. It cannot be
  renewed with any API key. Issue a new one with the password. Ordinary login, signup,
  GitHub OAuth and key rotation still return runtime keys only.
- `POST /api/v1/approvers`, `GET /api/v1/approvers` and
  `POST /api/v1/approvers/:approver_id/revoke` accept only an unexpired `tenant_admin`
  key of the same tenant. A runtime key gets `403 {code: "tenant_admin_required"}`.
- A `tenant_admin` key works only on those three routes and on `GET /api/v1/account`.
  Every other route answers `403 {code: "tenant_admin_scope"}`. That includes approval
  open, sign, decide and receipt and `rotate-key` and `regenerate-key`, so an admin key
  cannot mint, rotate or renew a runtime key.
- A `tenant_admin` key whose stored expiry is missing or unparseable is refused with
  401. Runtime keys with no expiry are unaffected.
- Each successful issuance sends one security notice to the account email: account,
  time, action and expiry, and what to do if it was not the owner. It never contains
  the key.
- Approver `authority` is a list of 1 to 32 action-class entries (`payments:refund`,
  `payments`, `payments:*`). A bare `*` or any other wildcard answers
  `400 {code: "authority_wildcard"}`, more than 32 entries
  `400 {code: "authority_too_many"}`. There is no update route. Revoke and register a
  new approver id to change authority.
- `POST /api/v1/account/rotate-key` and `regenerate-key` now revoke runtime keys only.
  Password reset still revokes every key, tenant admin keys included.
  `GET /api/v1/account` lists `key_class` and `expires_at` per key.

**Fixed: approver revocation during decide.** `decide` now reads the signatures and the
approver registry inside the same database transaction that records the decision. A
revocation committed by another process while a decide was in flight could be missed
before, and the request approved on the revoked approver's signature.

**Migration notes.**

- Every existing API key is a runtime key with no expiry.
- A `tenant_admin` row with no expiry, which only an unreleased build of this branch
  could write, no longer authenticates.
- No approvers are registered for any tenant. Until a tenant admin registers one,
  `/sign` answers `403 approver_not_registered`.
- Pending requests signed before this change hold signatures that were never verified.
  Approving them answers `409 approver_evidence_invalid`. A new signature from a
  registered approver does not change that, because the unverified rows stay on the
  request. Reject such a request or let it expire, then open a new one. Pending
  requests with no signatures can be signed and approved normally.
- Approval receipts issued from now on use payload schema `1.1.0` with
  `request_commitment` and `approver_evidence_digest`. Both are in the full receipt on
  the authenticated `GET /api/v1/approvals/:id/receipt` and are not in the public
  receipt projection.
