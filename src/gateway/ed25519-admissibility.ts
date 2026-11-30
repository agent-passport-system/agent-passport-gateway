// Copyright (c) 2026 Tymofii Pidlisnyi
// SPDX-License-Identifier: Apache-2.0
//
// Ed25519 key-material admissibility, vendored.
//
// SOURCE: npm agent-passport-system@8.1.1, file
// dist/src/crypto/ed25519-admissibility.js (tarball sha1
// 82a5b8adf1b038f4ca198d66605e45cf8eb33b19). The arithmetic below
// (decodePoint, isCanonicalEncoding, hasSmallOrder, isAdmissiblePoint,
// isAdmissibleKeyMaterial) is a line-for-line TypeScript transcription of that
// file. Only the type annotations and the hex helpers at the bottom are new.
// The package does not export this module from its root entry point, so it
// cannot be imported from the pinned SDK, and the pinned SDK (3.3.1) does not
// contain it at all.
//
// WHY. The SDK verify() in 3.3.1 hands the key and signature to Node's
// crypto.verify, which implements the RFC 8032 equation and nothing more. With
// the Edwards identity as the public key, R = the identity encoding and S = 0,
// the equation degenerates and one signature verifies under every message
// (GHSA-72cm-hhw9-f66f). This module refuses such key material before any
// signature is believed. It never makes a signature verify that Node would
// reject.
//
// SCOPE. This is a mitigation for GHSA-72cm-hhw9-f66f only. It does nothing for
// GHSA-r2fw-x6mg-f6h8 (untrusted authority, unlinked artifacts, replayable
// context, invalid timestamps), which is fixed only by moving to the supported
// SDK line (>= 6.0.0).
//
// LIMIT (from the source file). Admissibility does not make a key an identity.
// For an honest key A and an 8-torsion point T, A + T is canonical, is not of
// small order, and passes every test here, and the holder of A's private key
// can sign for A + T. Code that must bind a key to one principal has to compare
// registered keys, not infer identity from a signature verifying.
//
// agent-passport-system >= 5.0.0 runs the same check inside its verify(), but an
// SDK upgrade alone does not make this file removable: some gateway paths call
// Node's crypto.verify directly (audit-bundles/verify.ts), and registration
// refuses inadmissible keys before any verification. Remove it only after every
// caller listed by `grep -rn "isAdmissibleKeyMaterialHex\|refusesRegisteredKey" src`
// is shown to be covered by its replacement.
//
// This check is about key material, not identity, and it does not make every
// registered key a valid Ed25519 key: ordinary agent registration still accepts
// some non-hex placeholder keys for compatibility. Release notes must not claim
// otherwise.

/** Field prime of edwards25519: 2^255 - 19. */
const P = (1n << 255n) - 19n
/** Curve parameter d = -121665/121666 mod p. */
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n
/** A square root of -1 mod p, used to recover x. */
const SQRT_M1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752n
const LOW_255 = (1n << 255n) - 1n
/** (p - 5) / 8, the exponent of the single-exponentiation square root. */
const SQRT_EXP = (P - 5n) / 8n

function mod(a: bigint): bigint {
  const r = a % P
  return r < 0n ? r + P : r
}

function powMod(base: bigint, exponent: bigint): bigint {
  let result = 1n
  let b = mod(base)
  let e = exponent
  while (e > 0n) {
    if (e & 1n) result = mod(result * b)
    b = mod(b * b)
    e >>= 1n
  }
  return result
}

function bytesToLittleEndian(bytes: Uint8Array): bigint {
  let n = 0n
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i])
  return n
}

/**
 * RFC 8032 point decompression. Returns null when the 32 bytes do not decode
 * to a curve point. A y coordinate that is not reduced modulo p is decoded here
 * and refused by isCanonicalEncoding.
 */
function decodePoint(bytes: Uint8Array): { x: bigint; y: bigint } | null {
  const n = bytesToLittleEndian(bytes)
  const sign = (n >> 255n) & 1n
  const y = mod(n & LOW_255)
  const yy = mod(y * y)
  const u = mod(yy - 1n)
  const v = mod(D * yy + 1n)
  // v == 0 has no solution. Without this guard the square-root check below
  // would pass for a point that does not exist.
  if (v === 0n) return null
  const v2 = mod(v * v)
  const v3 = mod(v2 * v)
  const v7 = mod(mod(v3 * v3) * v)
  let x = mod(mod(u * v3) * powMod(mod(u * v7), SQRT_EXP))
  const check = mod(v * mod(x * x))
  if (check !== u) {
    if (check === mod(-u)) x = mod(x * SQRT_M1)
    else return null
  }
  if (x % 2n !== sign) x = mod(P - x)
  return { x, y }
}

/**
 * Whether these bytes are the one encoding RFC 8032 allows for the point they
 * decode to: y reduced modulo p, and the sign bit clear when x is zero.
 */
function isCanonicalEncoding(bytes: Uint8Array, point: { x: bigint; y: bigint }): boolean {
  const n = bytesToLittleEndian(bytes)
  if ((n & LOW_255) >= P) return false
  if (point.x === 0n && (n >> 255n) === 1n) return false
  return true
}

/**
 * A point has small order exactly when multiplying it by the cofactor 8 gives
 * the identity: three doublings in projective coordinates, a = -1.
 */
function hasSmallOrder(point: { x: bigint; y: bigint }): boolean {
  let X = point.x
  let Y = point.y
  let Z = 1n
  for (let i = 0; i < 3; i++) {
    const B = mod((X + Y) * (X + Y))
    const C = mod(X * X)
    const Dd = mod(Y * Y)
    const Ee = mod(-C)
    const F = mod(Ee + Dd)
    const H = mod(Z * Z)
    const J = mod(F - 2n * H)
    X = mod(mod(B - C - Dd) * J)
    Y = mod(F * mod(Ee - Dd))
    Z = mod(F * J)
  }
  if (Z === 0n) return true // cannot happen with a complete law; fail closed
  return X === 0n && Y === Z
}

/**
 * Whether these 32 bytes may carry an APS signature: the canonical encoding of
 * an edwards25519 point that is not of small order. Used for the public key
 * and for the signature's R.
 */
export function isAdmissiblePoint(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false
  const point = decodePoint(bytes)
  if (point === null) return false
  if (!isCanonicalEncoding(bytes, point)) return false
  return !hasSmallOrder(point)
}

/**
 * Whether a raw 32-byte public key and a raw 64-byte signature carry
 * admissible key material. Both the public key and the signature's R must
 * pass.
 */
export function isAdmissibleKeyMaterial(publicKey: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== 32 || signature.length !== 64) return false
  return isAdmissiblePoint(publicKey) && isAdmissiblePoint(signature.subarray(0, 32))
}

// ── Gateway hex helpers (not part of the vendored source) ──

const HEX = /^[0-9a-fA-F]*$/

function hexBytes(hex: unknown, length: number): Uint8Array | null {
  if (typeof hex !== 'string' || hex.length !== length * 2 || !HEX.test(hex)) return null
  return Uint8Array.from(Buffer.from(hex, 'hex'))
}

/**
 * Whether a 64-hex-char string is an admissible Ed25519 public key. Use at
 * every place a public key is stored or accepted. Anything that is not exactly
 * 64 hex chars is refused.
 */
export function isAdmissiblePublicKeyHex(publicKeyHex: unknown): boolean {
  const pub = hexBytes(publicKeyHex, 32)
  return pub !== null && isAdmissiblePoint(pub)
}

/**
 * Whether a hex public key and a hex signature carry admissible key material
 * (key and the signature's R). Call before every Ed25519 verify on the 3.3.1
 * SDK. A false result means: do not believe the signature.
 */
export function isAdmissibleKeyMaterialHex(publicKeyHex: unknown, signatureHex: unknown): boolean {
  const pub = hexBytes(publicKeyHex, 32)
  const sig = hexBytes(signatureHex, 64)
  return pub !== null && sig !== null && isAdmissibleKeyMaterial(pub, sig)
}

/**
 * Registration-time gate for any stored public key (agents.public_key, rotation keys). Refuses a
 * non-string, and refuses any value that is 64 hex chars (the only shape the SDK verify will ever
 * use) but is not an admissible key. Other strings are not refused here: the SDK verify rejects
 * them on length, so they cannot verify under any signature and cannot carry GHSA-72cm-hhw9-f66f.
 * Refusing them too would be a separate, client-visible API decision.
 */
export function refusesRegisteredKey(publicKey: unknown): boolean {
  if (typeof publicKey !== 'string') return true
  if (/^[0-9a-fA-F]{64}$/.test(publicKey)) return !isAdmissiblePublicKeyHex(publicKey)
  return false
}

/** Message returned to callers when a key is refused at registration. */
export const INADMISSIBLE_KEY_ERROR =
  'public_key must be an admissible Ed25519 public key: 64 hex chars, the canonical encoding of a point that is not of small order'
