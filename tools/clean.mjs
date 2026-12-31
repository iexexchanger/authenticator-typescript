import { rmSync } from 'node:fs'
import { join } from 'node:path'

/*
 * Resolve only named compiler output trees beneath this package, regardless
 * of the invoking directory. Check the whole selection before removing the
 * first directory so a misspelled target leaves both builds intact.
 */
const targets = ['dist', '.test-build']
const requested = process.argv.slice(2)
const selected = requested.length === 0 ? targets : requested

for (const directory of selected) {
    if (!targets.includes(directory)) {
        throw new Error('Only compiled output directories can be removed.')
    }
}

for (const directory of selected) {
    rmSync(join(import.meta.dirname, '..', directory), { recursive: true, force: true })
}
