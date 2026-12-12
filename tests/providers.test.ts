import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { registerHooks, syncBuiltinESMExports } from 'node:module'
import { test } from 'node:test'
import { Authenticator, CodeGenerationError, QrRenderingError } from '../src/index.js'
import { referenceSecret } from './fixtures.js'

/** The synthetic detail must stay inside the provider, even if it attaches its own diagnostics. */
function unavailable(): never {
    throw new Error('synthetic provider detail')
}

function isGenerationError(error: unknown): boolean {
    assert.ok(error instanceof CodeGenerationError)
    assert.ok(!error.message.includes('synthetic provider detail'))
    assert.ok(error.cause === undefined)
    return true
}

// Node runs this file in its own process. Restore the built-in ESM bindings before each recovery check.
test('a random source failure aborts issuance without exposing provider details', (context) => {
    const module = Authenticator.totp()
    const input = { secret: referenceSecret(), unixSeconds: 59, code: '46119246' }
    context.mock.method(crypto, 'randomBytes', unavailable)
    syncBuiltinESMExports()
    try {
        assert.throws(() => module.generateSecret(), isGenerationError)
        assert.throws(() => Authenticator.recoveryCodes().generate(), isGenerationError)
        assert.equal(module.verify(input)?.matchedStep, 1n)
    } finally {
        context.mock.restoreAll()
        syncBuiltinESMExports()
    }
    assert.equal(module.generateSecret().byteLength, 32)
})

test('an HMAC provider error remains distinct from a code mismatch', (context) => {
    const module = Authenticator.totp()
    const input = { secret: referenceSecret(), unixSeconds: 59, code: '46119246' }
    context.mock.method(crypto, 'createHmac', unavailable)
    syncBuiltinESMExports()
    try {
        assert.throws(() => module.generate(input), isGenerationError)
        assert.throws(() => module.verify(input), isGenerationError)
    } finally {
        context.mock.restoreAll()
        syncBuiltinESMExports()
    }
    assert.equal(module.verify(input)?.matchedStep, 1n)
})

test('an installed QR backend that fails to load reports a rendering failure', async () => {
    const encoderUrl = import.meta.resolve('qrcode')
    const hook = registerHooks({
        load(url, context, nextLoad) {
            if (url === encoderUrl) {
                return unavailable()
            }
            return nextLoad(url, context)
        },
    })
    try {
        const registration = Authenticator.scan().enroll('example')
        await assert.rejects(Authenticator.qr().renderPng(registration.uri), (error: unknown) => {
            assert.ok(error instanceof QrRenderingError)
            assert.equal(error.name, 'QrRenderingError')
            assert.ok(!error.message.includes('synthetic provider detail'))
            assert.ok(error.cause === undefined)
            return true
        })
    } finally {
        hook.deregister()
    }
})
