import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
    copyFileSync,
    existsSync,
    lstatSync,
    mkdirSync,
    mkdtempSync,
    readdirSync,
    readFileSync,
    realpathSync,
    rmSync,
    symlinkSync,
    writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, sep } from 'node:path'

const root = join(import.meta.dirname, '..')
const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
const archiveName = manifest.name.slice(1).replace('/', '-') + '-' + manifest.version + '.tgz'
const sandbox = mkdtempSync(join(tmpdir(), 'iex-auth-release-'))
const staging = join(sandbox, 'package')
const consumer = join(sandbox, 'consumer')
const tarball = join(sandbox, archiveName)
const installed = join(consumer, 'node_modules', manifest.name)

/**
 * Choose the fields applications need to resolve the SDK and its optional
 * integrations. Release metadata must never inherit lifecycle scripts or
 * the checkout's compiler, test dependencies and local package settings.
 *
 * @returns The complete manifest used by npm in the isolated release directory.
 */
function runtimeManifest() {
    assert.equal(manifest.private, undefined)
    assert.equal(manifest.license, 'MIT')
    assert.deepEqual(manifest.publishConfig, {
        access: 'public',
        registry: 'https://registry.npmjs.org/',
    })
    assert.deepEqual(Object.keys(manifest.dependencies), ['tr46'])
    assert.deepEqual(manifest.optionalDependencies ?? {}, {})
    assert.deepEqual(Object.keys(manifest.exports), ['.'])
    assert.deepEqual(Object.keys(manifest.peerDependencies).sort(), ['@noble/ciphers', 'qrcode'])
    assert.deepEqual(manifest.peerDependenciesMeta, {
        '@noble/ciphers': { optional: true },
        qrcode: { optional: true },
    })

    const keys = [
        'name',
        'version',
        'publishConfig',
        'description',
        'license',
        'repository',
        'homepage',
        'type',
        'types',
        'exports',
        'engines',
        'sideEffects',
        'dependencies',
        'peerDependencies',
        'peerDependenciesMeta',
    ]
    return Object.fromEntries(
        keys.filter((key) => Object.hasOwn(manifest, key)).map((key) => [key, manifest[key]]),
    )
}

/**
 * Each reviewed TypeScript source supplies exactly one executable module
 * and one declaration file. Deriving paths from source keeps stale output,
 * source maps, hidden directories and uncompiled files out of the release.
 *
 * @returns Sorted paths relative to the install root, including the license and guides.
 */
function distributionFiles() {
    const files = ['LICENSE', 'README.md', 'ARCHITECTURE.md', 'CHANGELOG.md', 'SECURITY.md']
    const source = join(root, 'src')
    for (const entry of readdirSync(source, { recursive: true, withFileTypes: true })) {
        if (!entry.isFile() || !entry.name.endsWith('.ts')) {
            continue
        }
        const name = relative(source, join(entry.parentPath, entry.name)).split(sep).join('/')
        if (!/^(?:[a-z][a-z0-9-]*\/)*[a-z][a-z0-9-]*\.ts$/u.test(name)) {
            continue
        }
        const stem = 'dist/' + name.slice(0, -3)
        files.push(stem + '.js', stem + '.d.ts')
    }
    return files.sort()
}

/**
 * Stage only known distribution files. Compare every entry name in the actual
 * tarball before installation, including duplicate names and any additions
 * made by the packer. The checkout can contain arbitrary local build debris.
 *
 * @param {string[]} files Paths chosen by the distribution policy.
 */
function buildArchive(files) {
    mkdirSync(staging)
    writeFileSync(join(staging, 'package.json'), JSON.stringify(runtimeManifest(), null, 4) + '\n')
    for (const name of files) {
        const source = join(root, name)
        assert.ok(lstatSync(source).isFile(), 'Expected a regular file at ' + name)
        assert.equal(realpathSync(source), source, 'Unexpected symbolic link in ' + name)
        const target = join(staging, name)
        mkdirSync(dirname(target), { recursive: true })
        copyFileSync(source, target)
    }
    execFileSync('npm', ['pack', '--offline', '--ignore-scripts', '--pack-destination', sandbox], {
        cwd: staging,
        stdio: ['ignore', 'pipe', 'pipe'],
    })
    const inventory = execFileSync('tar', ['-tzf', tarball], { encoding: 'utf8' }).trim().split('\n')
    const expected = [...files, 'package.json'].map((name) => 'package/' + name)
    assert.deepEqual(inventory.sort(), expected.sort())
}

/**
 * Simulate a new Node application with the archive and its declared dependencies.
 * Check all installed bytes and both optional peers before adding any
 * compiler types, so workspace dependencies cannot mask a broken release.
 *
 * @param {string[]} files Paths to verify against the compiled checkout.
 */
function installArchive(files) {
    mkdirSync(consumer)
    const application = {
        name: 'local-sdk-consumer',
        packageManager: manifest.packageManager,
        private: true,
        type: 'module',
        dependencies: { [manifest.name]: 'file:../' + archiveName },
    }
    writeFileSync(join(consumer, 'package.json'), JSON.stringify(application))
    execFileSync('pnpm', ['install', '--offline', '--ignore-scripts', '--no-lockfile'], {
        cwd: consumer,
        stdio: 'inherit',
    })
    for (const name of [...files, 'package.json']) {
        const bytes = readFileSync(join(installed, name))
        const expected = join(name === 'package.json' ? staging : root, name)
        assert.ok(bytes.equals(readFileSync(expected)), 'Installed bytes differ for ' + name)
        assert.ok(!bytes.includes(root), 'Machine-specific path in ' + name)
    }
    for (const peer of Object.keys(manifest.peerDependencies)) {
        assert.ok(
            !existsSync(join(consumer, 'node_modules', peer)),
            'Unexpected peer installation: ' + peer,
        )
    }
}

/**
 * Expose one development dependency to the temporary application at a time.
 * Each link points at the resolved package directory so pnpm's own transitive
 * dependency graph stays intact, without linking the complete node_modules tree.
 *
 * @param {string} name Package to expose during this stage of the consumer test.
 */
function linkDependency(name) {
    const destination = join(consumer, 'node_modules', name)
    mkdirSync(dirname(destination), { recursive: true })
    symlinkSync(realpathSync(join(root, 'node_modules', name)), destination, 'junction')
}

/**
 * Compile the README code blocks and every example against the installed
 * declarations. Provide only Node's type definitions, leaving DOM and optional
 * peer types unavailable to catch accidental public declaration dependencies.
 *
 * @returns The number of independent quickstart programs compiled.
 */
function compileConsumer() {
    const guide = readFileSync(join(installed, 'README.md'), 'utf8')
    const snippets = [...guide.matchAll(/^```(?:ts|typescript)\n([\s\S]+?)^```$/gm)]
    assert.ok(snippets.length > 0, 'The README must include a runnable TypeScript example.')
    for (const [index, snippet] of snippets.entries()) {
        writeFileSync(join(consumer, 'guide-' + index + '.ts'), snippet[1])
    }
    for (const name of readdirSync(join(root, 'examples'))) {
        if (name.endsWith('.ts')) {
            const example = readFileSync(join(root, 'examples', name), 'utf8')
            writeFileSync(join(consumer, name), example.replaceAll('../src/index.js', manifest.name))
        }
    }
    copyFileSync(join(root, 'tests', 'consumer', 'contract.mts'), join(consumer, 'contract.ts'))

    copyFileSync(join(root, 'tests', 'consumer', 'minimal.mts'), join(consumer, 'minimal.ts'))
    compilePrograms(['minimal.ts'], [])
    linkDependency('@types/node')
    compilePrograms(['*.ts'], ['node'])
    return snippets.length
}

/**
 * Check the installed declarations before and after adding Node type definitions.
 * Both projects use strict checking and neither inherits the SDK's compiler settings.
 *
 * @param {string[]} include File patterns relative to the temporary application.
 * @param {string[]} types Ambient packages explicitly enabled by this consumer.
 */
function compilePrograms(include, types) {
    const compilerOptions = {
        module: 'NodeNext',
        target: 'ES2024',
        lib: ['ES2024'],
        types,
        strict: true,
        exactOptionalPropertyTypes: true,
        noUncheckedIndexedAccess: true,
        verbatimModuleSyntax: true,
        outDir: 'build',
    }
    writeFileSync(join(consumer, 'tsconfig.json'), JSON.stringify({ compilerOptions, include }))
    execFileSync(
        process.execPath,
        [join(root, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', 'tsconfig.json'],
        {
            cwd: consumer,
            stdio: 'inherit',
        },
    )
}

/**
 * Execute the compiled verifier contracts, documentation and all examples
 * that work without optional dependencies. Only after those checks finish,
 * enable each extension in turn and run its example against the same SDK.
 */
function runConsumer() {
    const build = join(consumer, 'build')
    const extensions = new Set(['encrypted-enrollment.js', 'render-qr-code.js'])
    for (const name of readdirSync(build)) {
        if (name.endsWith('.js') && !extensions.has(name)) {
            execFileSync(process.execPath, [join(build, name)], { cwd: consumer, stdio: 'inherit' })
        }
    }
    copyFileSync(join(root, 'tests', 'consumer', 'commonjs.cjs'), join(consumer, 'commonjs.cjs'))
    execFileSync(process.execPath, ['commonjs.cjs'], { cwd: consumer, stdio: 'inherit' })

    linkDependency('qrcode')
    execFileSync(process.execPath, [join(build, 'render-qr-code.js')], { cwd: consumer, stdio: 'inherit' })
    linkDependency('@noble/ciphers')
    execFileSync(process.execPath, [join(build, 'encrypted-enrollment.js')], {
        cwd: consumer,
        stdio: 'inherit',
    })
}

try {
    const files = distributionFiles()
    buildArchive(files)
    installArchive(files)
    const snippets = compileConsumer()
    runConsumer()

    const output = join(root, 'artifacts')
    mkdirSync(output, { recursive: true })
    const digest = createHash('sha256').update(readFileSync(tarball)).digest('hex')
    copyFileSync(tarball, join(output, archiveName))
    writeFileSync(join(output, archiveName + '.sha256'), digest + '  ' + archiveName + '\n')
    console.log('Verified', files.length + 1, 'files and', snippets, 'README programs in', archiveName)
} finally {
    rmSync(sandbox, { recursive: true, force: true })
}
