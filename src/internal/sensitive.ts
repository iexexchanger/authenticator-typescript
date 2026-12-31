import { inspect } from 'node:util'

const placeholder = '[redacted]'

/**
 * Define one disclosure policy for all secret-bearing values.
 *
 * Ordinary serialization, text conversion and Node inspection each use a
 * distinct hook. These hooks limit accidental disclosure by applications.
 * Explicit exports, debuggers and custom serializers still require care.
 */
export abstract class Redacted {
    /**
     * Replace a complete value before the serializer visits any public fields.
     *
     * @returns The same placeholder whether the object is nested or at the root.
     */
    toJSON(): string {
        return placeholder
    }

    /**
     * Keep template strings and implicit string conversions independent of the value.
     *
     * @returns A fixed marker shared by all protected values.
     */
    toString(): string {
        return placeholder
    }

    /**
     * Intercept the default formatter used by console output and util.inspect.
     *
     * @internal
     * @returns A fixed marker without identity fields, lengths or token metadata.
     */
    [inspect.custom](): string {
        return placeholder
    }
}

/**
 * Keep exact protocol text in a private slot until deliberate disclosure.
 *
 * No character is transformed here. Numeric responses retain leading zeroes
 * and operation or enrollment payloads retain their original encoded bytes.
 */
export class SensitiveText extends Redacted {
    readonly #text: string

    /**
     * Capture a validated value without adding an enumerable text property.
     *
     * @param text Complete code, recovery value or protocol payload.
     */
    constructor(text: string) {
        super()
        this.#text = text
        Object.freeze(this)
    }

    /**
     * Release the complete value to an authorized application component.
     *
     * @returns A plain string. Protect this copy from logs and telemetry.
     */
    reveal(): string {
        return this.#text
    }
}
