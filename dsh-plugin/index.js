/**
 * plugscan for DeepSeek Harness: exposes one model-facing tool that runs the
 * plugscan CLI (static rules + shadow execution) against a plugin directory and
 * returns the three-level verdict.
 */
import { spawnSync } from 'node:child_process'

export const name = 'plugscan'
export const inject = ['tools']

const DEFAULT_REPO = 'D:\\dsh-tools\\plugscan-repo'
const DEFAULT_PYTHON = 'D:\\tools\\bili-cli\\Scripts\\python.exe'

const VERDICT_ADVICE = {
  clean: 'Nothing out of bounds was seen. Clean is not "safe": static scanning cannot see runtime behaviour.',
  review: 'Install without granting privileges, or ask the author. A few things are unclear.',
  suspicious: 'Do not install: it crossed a boundary when run.',
  critical: 'Do not install: it does harm at install time.',
  error: 'The scan could not run; do not treat this as a pass.',
}

function runScan({ dir, deep, timeout, pythonPath, repoPath }) {
  const py = pythonPath || DEFAULT_PYTHON
  const repo = repoPath || DEFAULT_REPO
  const script = `${repo}\\core\\plugscan.py`
  const args = ['-X', 'utf8', '-u', script, dir, '--json']
  if (deep) args.push('--deep', '--timeout', String(timeout ?? 10))
  const proc = spawnSync(py, args, { encoding: 'utf8', timeout: (timeout ?? 10) * 1000 + 120000, windowsHide: true })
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
      const verdict = result.verdict || 'error'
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
