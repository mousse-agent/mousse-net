#!/usr/bin/env node
/**
 * Runs the same tests as `cargo test`, several test programs at a time.
 *
 *   node tools/run-tests.mjs [--jobs <n>] <cargo test arguments>
 *   node tools/run-tests.mjs --list <cargo test arguments>
 *
 * `cargo test` runs one test program (a crate's unit tests, or one file in
 * tests/) after another, and most of ours spend their time waiting. This
 * builds with `cargo test --no-run`, takes the list of programs from Cargo
 * itself, so a new test file needs no entry anywhere, and runs each program
 * in its crate's folder as Cargo does. Doc tests run last, through Cargo.
 *
 * Every program runs even after one failed. The output of each is printed
 * whole when it ends. --list prints every test's name instead of running it.
 *
 * Exit code: 0 only if everything built, at least one program was found and
 * all of them passed.
 */
import { spawn, spawnSync } from 'node:child_process'
import { basename, dirname, relative } from 'node:path'

const args = process.argv.slice(2)
let jobs = 1
let list = false
while (args.length) {
  if (args[0] === '--jobs') {
    jobs = Number(args[1])
    args.splice(0, 2)
  } else if (args[0] === '--list') {
    list = true
    args.shift()
  } else break
}
if (!Number.isInteger(jobs) || jobs < 1) fail('--jobs needs a whole number above 0')
if (args.includes('--')) fail('arguments for the test programs are not supported')

const cargo = process.env.CARGO || 'cargo'

function fail(why) {
  console.error(`run-tests: ${why}`)
  process.exit(1)
}

/** Builds the tests and returns every test program Cargo made. */
function build() {
  const r = spawnSync(cargo, ['test', ...args, '--no-run', '--message-format=json-render-diagnostics'], {
    stdio: ['ignore', 'pipe', 'inherit'],
    maxBuffer: 1 << 30,
    encoding: 'utf8',
  })
  if (r.error) fail(`cannot run cargo: ${r.error.message}`)
  if (r.status !== 0) process.exit(r.status || 1)
  const programs = []
  for (const line of r.stdout.split('\n')) {
    if (!line.startsWith('{')) continue
    const m = JSON.parse(line)
    if (m.reason !== 'compiler-artifact' || !m.profile.test || !m.executable) continue
    const dir = dirname(m.manifest_path)
    programs.push({ exe: m.executable, dir, name: `${basename(dir)} ${relative(dir, m.target.src_path)}` })
  }
  if (!programs.length) fail('cargo built no test programs')
  return programs
}

/** Runs one program; resolves to how it ended and all it printed. */
function run(program, extra = []) {
  const started = Date.now()
  return new Promise((resolve) => {
    const out = []
    const child = spawn(program.exe, extra, {
      cwd: program.dir,
      env: { ...process.env, CARGO_MANIFEST_DIR: program.dir },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    child.stdout.on('data', (d) => out.push(d))
    child.stderr.on('data', (d) => out.push(d))
    const end = (how) =>
      resolve({ ok: how === 0, how, seconds: (Date.now() - started) / 1000, out: Buffer.concat(out).toString() })
    child.on('error', (e) => end(e.message))
    child.on('close', (code, signal) => end(signal ?? code))
  })
}

const programs = build()

if (list) {
  // A program with its own main (harness = false) lists nothing.
  for (const p of programs) {
    const r = await run(p, ['--list'])
    if (!r.ok) fail(`${p.name} --list: ${r.how}\n${r.out}`)
    console.log(`${p.name}: program`)
    for (const l of r.out.split('\n')) if (/: (test|benchmark)$/.test(l)) console.log(`${p.name}: ${l}`)
  }
  process.exit(0)
}

const started = Date.now()
const queue = [...programs]
const failed = []
let passed = 0
async function worker() {
  for (let p = queue.shift(); p; p = queue.shift()) {
    const r = await run(p)
    console.log(`\n     Running ${p.name} (${r.seconds.toFixed(1)}s)\n${r.out.trimEnd()}`)
    for (const m of r.out.matchAll(/^test result: .*? (\d+) passed/gm)) passed += Number(m[1])
    if (!r.ok) {
      failed.push(p.name)
      console.log(`error: ${p.name} failed: ${typeof r.how === 'number' ? `exit code ${r.how}` : r.how}`)
    }
  }
}
await Promise.all(Array.from({ length: jobs }, worker))

const docs = spawnSync(cargo, ['test', ...args, '--doc'], { stdio: ['ignore', 'inherit', 'inherit'] })
if (docs.status !== 0) failed.push('doc tests')

console.log(
  `\n${programs.length} test programs, ${passed} tests passed (doc tests not counted), ` +
    `${((Date.now() - started) / 1000).toFixed(0)}s`,
)
if (failed.length) fail(`failed: ${failed.join(', ')}`)
