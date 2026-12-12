import { rmSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const targets = ['dist', '.test-build']
const selected = process.argv.slice(2)
for (const name of selected.length === 0 ? targets : selected) {
    if (!targets.includes(name)) {
        throw new Error('Only compiled output directories can be removed.')
    }
    const directory = fileURLToPath(new URL('../' + name + '/', import.meta.url))
    rmSync(directory, { recursive: true, force: true })
}
