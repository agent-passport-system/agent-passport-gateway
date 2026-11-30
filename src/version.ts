// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// The gateway's release version, read from package.json once at startup, so the health, status and
// startup lines report the version that was built rather than a hand-kept string. src/ and dist/ both
// sit one level below the package root. An unreadable package.json gives 'unknown', never a guess.
import { readFileSync } from 'node:fs'

function readVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
    if (typeof pkg.version === 'string' && /^\d+\.\d+\.\d+/.test(pkg.version)) return pkg.version
  } catch { /* fall through */ }
  return 'unknown'
}

export const GATEWAY_VERSION = readVersion()
