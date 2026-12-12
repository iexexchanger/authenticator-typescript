import { readdirSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { join } from 'node:path'

const directory = join(import.meta.dirname, '..', '.test-build', 'examples')
const scripts = readdirSync(directory)
    .filter((name) => name.endsWith('.js'))
    .sort()
if (scripts.length !== 10) {
    throw new Error('Expected ten compiled SDK examples.')
}
for (const script of scripts) {
    execFileSync(process.execPath, [join(directory, script)], { stdio: 'inherit' })
}
