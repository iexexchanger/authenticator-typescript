import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { registerHooks, syncBuiltinESMExports } from 'node:module'
import { test } from 'node:test'
import { Authenticator, CodeGenerationError, QrRenderingError } from '../src/index.js'
import { referenceSecret } from './fixtures.js'

const auth = new Authenticator()

/**
 * Fail the selected provider with a diagnostic that must remain private.
 * The SDK should communicate the failed operation with its own typed error.
 */
function unavailable(): never {
    throw new Error('synthetic provider detail')
}

/**
 * Verify that provider failure never becomes an ordinary verification result.
 *
 * @param error Failure observed by the public caller.
 * @returns True after checking the type, sanitized message and absence of a cause.
 */
function isGenerationError(error: unknown): boolean {
    assert.ok(error instanceof CodeGenerationError)
    assert.ok(!error.message.includes('synthetic provider detail'))
    assert.ok(error.cause === undefined)
    return true
}

/**
 * Node runs this file in its own process. Restore the built-in ESM bindings
 * before each recovery check so subsequent operations use the real provider.
 */
test('a random source failure aborts issuance without exposing provider details', (context) => {
    const module = auth.totp
    const input = { secret: referenceSecret(), unixSeconds: 59, code: '46119246' }
    context.mock.method(crypto, 'randomBytes', unavailable)
    syncBuiltinESMExports()
    try {
        assert.throws(() => module.generateSecret(), isGenerationError)
        assert.throws(() => auth.recovery.generate(), isGenerationError)
        assert.equal(module.verify(input)?.matchedStep, 1n)
    } finally {
        context.mock.restoreAll()
        syncBuiltinESMExports()
    }
    assert.equal(module.generateSecret().byteLength, 32)
})

test('an HMAC provider error remains distinct from a code mismatch', (context) => {
    const module = auth.totp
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
        /**
         * Simulate an installed encoder that fails during module initialization.
         * Other imports continue through Node's normal module resolution.
         */
        load(url, context, nextLoad) {
            if (url === encoderUrl) {
                return unavailable()
            }
            return nextLoad(url, context)
        },
    })
    try {
        const registration = auth.scan.enroll('example')
        await assert.rejects(auth.qr.renderPng(registration.uri), (error: unknown) => {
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
