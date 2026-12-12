import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
    copyFileSync,
    existsSync,
    mkdirSync,
    mkdtempSync,
    readdirSync,
    readFileSync,
    rmSync,
    writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, sep } from 'node:path'

const root = join(import.meta.dirname, '..')
const output = join(root, 'artifacts')
const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
const packageName = manifest.name
const archiveName = packageName.slice(1).replace('/', '-') + '-' + manifest.version + '.tgz'
const sandbox = mkdtempSync(join(tmpdir(), 'iex-auth-consumer-'))
const tarball = join(sandbox, archiveName)

/** Derive the allowlist from the source files so stale output and missing declarations both fail. */
function expectedFiles() {
    const names = [
        'package.json',
        'README.md',
        'ARCHITECTURE.md',
        'CHANGELOG.md',
        'SECURITY.md',
        'docs/quickstart.ru.md',
    ]
    const src = join(root, 'src')
    for (const entry of readdirSync(src, { recursive: true, withFileTypes: true })) {
        if (!entry.isFile() || !entry.name.endsWith('.ts')) {
            continue
        }
        const sourcePath = relative(src, join(entry.parentPath, entry.name)).split(sep).join('/')
        const stem = 'dist/' + sourcePath.slice(0, -3)
        names.push(stem + '.js', stem + '.d.ts')
    }
    return names.sort()
}

/** Verify the actual published file set before installing from the archive. */
function checkContents() {
    const files = execFileSync('tar', ['-tzf', tarball], { encoding: 'utf8' }).trim().split('\n')
    const expected = expectedFiles().map((file) => 'package/' + file)
    assert.deepEqual(files.sort(), expected)
    return files.length
}

/** Compile every documented TypeScript fragment in isolation against the archive's declarations. */
function extractDocumentation() {
    let count = 0
    for (const name of ['README.md', 'docs/quickstart.ru.md']) {
        const content = readFileSync(join(sandbox, 'node_modules', packageName, name), 'utf8')
        const snippets = content.matchAll(/^```ts\n([\s\S]+?)^```$/gm)
        for (const snippet of snippets) {
            count++
            writeFileSync(join(sandbox, 'guide-' + count + '.ts'), snippet[1])
        }
    }
    assert.equal(count, 5, 'Review runnable documentation snippets when editing the guides.')
    console.log('Checking', count, 'documentation examples against the installed SDK.')
}

/** Type-check the real public imports with no DOM library and no image types on the consumer side. */
function compileConsumer() {
    const compilerOptions = {
        module: 'NodeNext',
        target: 'ES2024',
        lib: ['ES2024'],
        types: ['node'],
        typeRoots: [join(root, 'node_modules', '@types')],
        strict: true,
        exactOptionalPropertyTypes: true,
        noUncheckedIndexedAccess: true,
        verbatimModuleSyntax: true,
        outDir: 'build',
    }
    writeFileSync(join(sandbox, 'tsconfig.json'), JSON.stringify({ compilerOptions, include: ['*.ts'] }))
    const examples = join(root, 'examples')
    for (const name of readdirSync(examples)) {
        if (!name.endsWith('.ts')) {
            continue
        }
        const example = readFileSync(join(examples, name), 'utf8').replace('../src/index.js', packageName)
        writeFileSync(join(sandbox, name), example)
    }
    copyFileSync(join(root, 'tests', 'consumer', 'contract.mts'), join(sandbox, 'contract.ts'))
    execFileSync(
        process.execPath,
        [join(root, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', 'tsconfig.json'],
        {
            cwd: sandbox,
            stdio: 'inherit',
        },
    )
}

/**
 * pnpm removes the prepack hook and the package manager selection from the distribution.
 * Compare the installed bytes with the archive and then check the resulting manifest against
 * the checkout so that missing exports or accidental runtime dependencies cannot go unnoticed.
 */
function checkManifest(installedBytes) {
    const fromArchive = execFileSync('tar', ['-xOf', tarball, 'package/package.json'])
    assert.ok(installedBytes.equals(fromArchive), 'Installation changed the package manifest.')
    const actual = JSON.parse(installedBytes.toString('utf8'))
    const expected = structuredClone(manifest)
    delete expected.packageManager
    delete expected.scripts.prepack
    assert.deepEqual(actual, expected)
    assert.equal(actual.private, true)
    assert.deepEqual(actual.dependencies ?? {}, {})
    assert.deepEqual(actual.optionalDependencies ?? {}, {})
    assert.deepEqual(actual.peerDependencies, { qrcode: '^1.5.4' })
    assert.deepEqual(actual.peerDependenciesMeta, { qrcode: { optional: true } })
}

/** Check direct ESM and CommonJS loading while the only installed package is the SDK. */
function checkConsumer() {
    const installed = join(sandbox, 'node_modules', packageName)
    for (const file of expectedFiles()) {
        const actual = readFileSync(join(installed, file))
        assert.ok(!actual.includes(root), 'Machine-specific path in ' + file)
        if (file === 'package.json') {
            checkManifest(actual)
        } else {
            assert.ok(actual.equals(readFileSync(join(root, file))), 'Installed bytes differ for ' + file)
        }
    }
    assert.ok(!existsSync(join(sandbox, 'node_modules', 'qrcode')))
    const build = join(sandbox, 'build')
    for (const name of readdirSync(build)) {
        if (name.endsWith('.js') && name !== 'render-qr-code.js') {
            execFileSync(process.execPath, [join(build, name)], { cwd: sandbox, stdio: 'inherit' })
        }
    }
    const commonJs = 'commonjs.cjs'
    copyFileSync(join(root, 'tests', 'consumer', commonJs), join(sandbox, commonJs))
    execFileSync(process.execPath, [commonJs], { cwd: sandbox, stdio: 'inherit' })
}

try {
    execFileSync('corepack', ['pnpm', 'pack', '--pack-destination', sandbox], {
        cwd: root,
        stdio: ['ignore', 'pipe', 'inherit'],
    })
    const count = checkContents()
    writeFileSync(
        join(sandbox, 'package.json'),
        JSON.stringify({ name: 'local-sdk-consumer', private: true, type: 'module' }),
    )
    execFileSync('npm', ['install', '--offline', '--no-fund', tarball], { cwd: sandbox, stdio: 'inherit' })
    extractDocumentation()
    compileConsumer()
    checkConsumer()
    mkdirSync(output, { recursive: true })
    copyFileSync(tarball, join(output, archiveName))
    const digest = createHash('sha256').update(readFileSync(tarball)).digest('hex')
    writeFileSync(join(output, archiveName + '.sha256'), digest + '  ' + archiveName + '\n')
    console.log(
        'Verified',
        count,
        'files in',
        archiveName,
        'and an isolated installation with no QR backend.',
    )
} finally {
    rmSync(sandbox, { recursive: true, force: true })
}
