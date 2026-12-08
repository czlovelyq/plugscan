---
name: plugscan
description: Use when someone asks whether a plugin, npm package, or agent skill pack is safe to install — static rule scan, shadow execution under Node's permission model, and isolation-tier detection for suspicious install scripts, hardcoded credentials, unexpected egress, shipped binaries, or startup-entry writes. Reports a three-level verdict (clean / review / critical) with one line of advice, never a raw vulnerability list.
---

# plugscan

**Verdict first, evidence second.** The user wants to know whether to install something, not to read a CVE table.

## Run it

```bash
python core/plugcheck.py <dir>                  # static only, seconds, executes nothing
python core/plugscan.py <dir> --deep            # static + shadow execution
python core/plugscan.py <dir> --deep --lang en  # English output
python core/isolate.py                          # which isolation tier this machine supports
```

Exit codes: `0` clean, `1` problems found, `2` could not run.

## How to read the result

| Verdict | Say this | Do not say |
|---|---|---|
| `clean` | "Nothing out of bounds was seen." | "It is safe." |
| `review` | "A few things are unclear — install without granting privileges, or ask the author." | "medium findings: 12" |
| `critical` | "It downloads and runs a script at install time — do not install." | "3 high, 1 critical" |

## Rules that must not be broken

- **`clean` is not `safe`.** Static scanning cannot see runtime behaviour; say so every time.
- **A denial is evidence.** Every `ERR_ACCESS_DENIED` in the shadow stage means it tried to reach outside.
- **"Cannot tell" is allowed.** A binary blob or a single 50k-character line gets "cannot tell", never a guess.
- **Never upload anything** — no file, no code, no sample — without showing the file list and getting explicit confirmation. `plugcheck` and `shadowrun` are local-only and stay that way.
- **Do not run samples outside the isolation tier the user picked.** `isolate.py` tells you which tier this machine supports and why an unavailable one is unavailable.

## When static is not enough

The repo ships `samples/make_samples.py`, which generates 12 cases including `A12-delayed-trigger` — a payload that only fires in 2030. Both stages report it clean. That is the designed counter-example: **a time-triggered payload needs an isolated environment and a longer watch**, which is stage 3, not something these scripts can do on their own.

## Reporting

State: verdict, the one file and rule that decided it, and the single next action. Keep the finding list short — the top few, not all of them.
