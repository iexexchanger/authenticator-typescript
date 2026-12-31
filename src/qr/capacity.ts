/**
 * Byte-mode capacity of a single version 40 symbol at error correction level M.
 *
 * Both the envelope builder and the PNG renderer check the final UTF-8 payload.
 * An encrypted frame can exceed this budget even when the source URI fits.
 */
export const maximumPayloadBytes = 2331
