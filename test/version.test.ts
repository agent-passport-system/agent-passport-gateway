// Copyright 2024-2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.
// The health, status and startup lines report the version in package.json.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { GATEWAY_VERSION } from '../src/version.js'

describe('gateway version', () => {
  it('is the package.json version', () => {
    assert.equal(GATEWAY_VERSION, JSON.parse(readFileSync('package.json', 'utf8')).version)
    assert.match(GATEWAY_VERSION, /^\d+\.\d+\.\d+/)
  })
  it('no route or banner keeps a hand-written version string', () => {
    const src = readFileSync('src/server.ts', 'utf8')
    assert.equal(/version: '\d+\.\d+\.\d+'/.test(src), false)
    assert.equal(/AEOESS Gateway v\d/.test(src), false)
  })
})
