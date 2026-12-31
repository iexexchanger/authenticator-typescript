import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readdirSync } from 'node:fs'
import { join } from 'node:path'

/*
 * Derive the expected inventory from source so adding an example needs no
 * second list. A missed compilation or stale build must stop the check
 * before it can report a partial selection as a successful run.
 */
const root = join(import.meta.dirname, '..')
const directory = join(root, '.test-build', 'examples')
const examples = readdirSync(join(root, 'examples'))
    .filter((name) => name.endsWith('.ts'))
    .map((name) => name.slice(0, -3) + '.js')
    .sort()
assert.ok(examples.length > 0, 'The release must have executable examples.')
assert.deepEqual(readdirSync(directory).sort(), examples)

for (const example of examples) {
    execFileSync(process.execPath, [join(directory, example)], { stdio: 'inherit' })
}
