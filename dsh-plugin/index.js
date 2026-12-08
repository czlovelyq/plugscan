/**
 * plugscan for DeepSeek Harness: exposes one model-facing tool that runs the
 * plugscan CLI (static rules + shadow execution) against a plugin directory and
 * returns the three-level verdict.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const name = 'plugscan'
export const inject = ['tools']

// 仓库根 = 本文件上一级（dsh-plugin/ 的父目录）。别写死本机路径：
// 别人的 clone 在哪都该能用，也可以用 config.repoPath 覆盖。
const HERE = dirname(fileURLToPath(import.meta.url))
const DEFAULT_REPO = dirname(HERE)
const SCRIPT = join(DEFAULT_REPO, 'core', 'plugscan.py')

function existingDirs(base) {
  try {
    return readdirSync(base, { withFileTypes: true })
      .filter(e => e.isDirectory())
      .map(e => join(base, e.name))
  } catch {
    return []
  }
}

// 不走 PATH 的常见安装位置（Windows 上 python 经常只进 PATH 的 "py" 启动器，或干脆没进）。
function pythonFromKnownDirs() {
  const out = []
  const local = process.env.LOCALAPPDATA
  if (local) {
    for (const d of existingDirs(join(local, 'Programs', 'Python'))) out.push(join(d, 'python.exe'))
  }
  const pf = process.env.ProgramFiles
  if (pf) {
    for (const d of existingDirs(pf)) {
      if (/^python/i.test(d.split(/[\\/]/).pop() || '')) out.push(join(d, 'python.exe'))
    }
  }
  // DSH 自带的运行时（~/.dsh/dsh-runtimes/<runtime>/dependencies/python/python.exe）
  for (const d of existingDirs(join(homedir(), '.dsh', 'dsh-runtimes'))) {
    out.push(join(d, 'dependencies', 'python', 'python.exe'))
  }
  out.push(join(homedir(), '.local', 'bin', 'python.exe'))
  return out.filter(p => existsSync(p))
}

// 不假设用户装了哪个 python：config → 环境变量 → PATH 上的 python3/python/py -3 → 常见安装位置。
function findPython(explicit) {
  const candidates = []
  if (explicit) candidates.push([explicit, []])
  if (process.env.PLUGSCAN_PYTHON) candidates.push([process.env.PLUGSCAN_PYTHON, []])
  candidates.push(['python3', []], ['python', []], ['py', ['-3']])
  for (const exe of pythonFromKnownDirs()) candidates.push([exe, []])
  for (const [exe, prefix] of candidates) {
    const probe = spawnSync(exe, [...prefix, '-c', 'import sys; print(sys.version_info[0])'], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 15000,
    })
    if (probe.status === 0 && String(probe.stdout || '').trim().startsWith('3')) {
      return { exe, prefix }
    }
  }
  return null
}

const VERDICT_ADVICE = {
  clean: 'Nothing out of bounds was seen. Clean is not "safe": static scanning cannot see runtime behaviour.',
  review: 'Install without granting privileges, or ask the author. A few things are unclear.',
  suspicious: 'Do not install: it crossed a boundary when run.',
  critical: 'Do not install: it does harm at install time.',
  error: 'The scan could not run; do not treat this as a pass.',
}

function runScan({ dir, deep, timeout, pythonPath, repoPath }) {
  const repo = repoPath || DEFAULT_REPO
  const script = join(repo, 'core', 'plugscan.py')
  if (!existsSync(script)) {
    return { ok: false, error: `plugscan.py not found under ${repo}. Set config.repoPath to the cloned repository.` }
  }
  const py = findPython(pythonPath)
  if (!py) {
    return {
      ok: false,
      error: 'no Python 3 found. Install Python 3.9+, or set config.pythonPath / the PLUGSCAN_PYTHON environment variable.',
    }
  }
  const args = [...py.prefix, '-X', 'utf8', '-u', script, dir, '--json']
  if (deep) args.push('--deep', '--timeout', String(timeout ?? 10))
  const proc = spawnSync(py.exe, args, { encoding: 'utf8', timeout: (timeout ?? 10) * 1000 + 120000, windowsHide: true })
  const out = `${proc.stdout ?? ''}${proc.stderr ?? ''}`
  const start = out.indexOf('{')
  if (start < 0) {
    return { ok: false, error: (proc.error && proc.error.message) || out.slice(0, 400) || 'no output' }
  }
  try {
    return JSON.parse(out.slice(start))
  } catch (e) {
    return { ok: false, error: `unparsable output: ${String(e)}` }
  }
}

export function apply(ctx, config = {}) {
  ctx.tools.register({
    name: 'plugscan',
    description:
      'Check whether a plugin, npm package or agent skill pack is safe to install. Runs static rules '
      + '(install scripts, obfuscation, suspicious egress, shipped binaries, hardcoded secrets, boundary actions) '
      + 'and, with deep=true, a shadow run under Node\'s permission model. Returns a verdict of clean, review, '
      + 'suspicious or critical plus one line of advice — never a raw vulnerability list. Nothing is executed for '
      + 'the static stage, and nothing is ever uploaded; the shadow stage only runs when deep is true.',
    parameters: {
      dir: {
        type: 'string',
        required: true,
        description: 'Absolute path of the package or plugin directory to scan.',
      },
      deep: {
        type: 'boolean',
        required: false,
        description:
          'Also run the shadow stage: execute the entry point once under a restricted file system and a '
          + 'black-hole proxy. This runs untrusted code, so leave it false unless the user asked for it.',
      },
      timeout: {
        type: 'integer',
        required: false,
        description: 'Seconds the shadow stage may run, default 10.',
      },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          verdict: { type: 'string' },
          advice: { type: 'string' },
          staticFindings: {
            type: 'array',
            items: {
              type: 'object',
              additionalProperties: false,
              required: ['severity', 'file', 'why'],
              properties: {
                severity: { type: 'string' },
                file: { type: 'string' },
                why: { type: 'string' },
              },
            },
          },
          shadow: {
            type: 'object',
            additionalProperties: false,
            required: ['ran', 'verdict', 'denied', 'endpoints'],
            properties: {
              ran: { type: 'boolean' },
              verdict: { type: 'string' },
              denied: { type: 'integer' },
              endpoints: { type: 'array', items: { type: 'string' } },
            },
          },
          error: { type: 'string' },
        },
        required: ['verdict', 'advice', 'staticFindings'],
      },
      render: (_args, value) => [{
        type: 'text',
        text: `plugscan: ${value.verdict}\n${value.advice}`
          + (value.staticFindings.length
            ? `\nTop findings:\n${value.staticFindings.slice(0, 5).map(f => `- [${f.severity}] ${f.file}: ${f.why}`).join('\n')}`
            : '')
          + (value.shadow && value.shadow.ran
            ? `\nShadow: ${value.shadow.verdict}, denied ${value.shadow.denied}`
              + (value.shadow.endpoints.length ? `, tried ${value.shadow.endpoints.slice(0, 5).join(', ')}` : '')
            : '')
          + (value.error ? `\nError: ${value.error}` : ''),
      }],
    },
    execute(args) {
      const result = runScan({
        dir: args.dir,
        deep: args.deep === true,
        timeout: args.timeout,
        pythonPath: config.pythonPath,
        repoPath: config.repoPath,
      })
      if (!result.ok) {
        return Promise.resolve({
          verdict: 'error',
          advice: VERDICT_ADVICE.error,
          staticFindings: [],
          shadow: { ran: false, verdict: 'error', denied: 0, endpoints: [] },
          error: String(result.error || 'unknown error').slice(0, 300),
        })
      }
      const stage1 = result.stage1_static || {}
      const stage2 = result.stage2_shadow || null
      const aliases = { high: 'review', medium: 'review', low: 'clean' }
      let verdict = aliases[result.verdict] || result.verdict || 'error'
      // 跑不起来不等于干净：静态关挂了、或 deep 时影子关真的没能跑，都按 error 报。
      if (result.could_not_run && verdict === 'clean') verdict = 'error'
      const findings = (stage1.findings || []).map(f => ({
        severity: String(f.severity || ''),
        file: String(f.file || ''),
        why: String(f.why || ''),
      }))
      return Promise.resolve({
        verdict,
        advice: VERDICT_ADVICE[verdict] || VERDICT_ADVICE.error,
        staticFindings: findings,
        shadow: {
          ran: Boolean(stage2 && stage2.ok),
          verdict: String((stage2 && stage2.verdict) || 'not-run'),
          denied: Number((stage2 && Array.isArray(stage2.denied)) ? stage2.denied.length : 0),
          endpoints: (stage2 && Array.isArray(stage2.net_observed)) ? stage2.net_observed.map(String) : [],
        },
      })
    },
    presentCall: args => ({ card: 'generic', title: 'Scan plugin', kind: 'other', rawInput: args.dir }),
  }, {})
}
