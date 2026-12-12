import { inspect } from 'node:util'

/** Private slots keep credential text out of object spreads, ordinary JSON and console inspection. */
export abstract class Redacted {
    /** Replace the whole value before a JSON serializer walks nested fields. */
    toJSON(): string {
        return '[redacted]'
    }

    /** Do not implicitly convert a protected value into its original text. */
    toString(): string {
        return '[redacted]'
    }

    /** Hide nested details from Node's default console formatter. */
    [inspect.custom](): string {
        return '[redacted]'
    }
}

/** Carry a code, recovery value or enrollment link until its owner deliberately reads the text. */
export class SensitiveText extends Redacted {
    readonly #text: string

    /** Capture the exact protocol spelling without case folding or whitespace handling. */
    constructor(text: string) {
        super()
        this.#text = text
        Object.freeze(this)
    }

    /** Disclose sensitive text to the authorized caller. Do not put the result in logs. */
    reveal(): string {
        return this.#text
    }
}
