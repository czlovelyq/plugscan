# plugscan

[中文说明](README.zh-CN.md)

**Give an ordinary user a verdict on whether a plugin can be installed — not a vulnerability report.**

It scans plugins, npm packages and skill packs that get installed into AI tools (DeepSeek Harness, Claude Code, Cursor, …) and looks for behaviour that steps out of bounds: reading your keys, spawning processes, calling out to remote servers, planting startup entries.

---

## What you get

Three verdicts plus one line of advice:

| | Meaning | What to do |
|---|---|---|
| 🟢 **clean** | No out-of-bounds action seen | Fine to install; keep an eye out afterwards |
| 🟡 **review** | A few things are unclear (ships a binary, talks to an unknown host, runs a script at install) | Install without granting privileges, or ask the author |
| 🔴 **critical** | Downloads and runs a remote script at install / hardcoded credentials / plants a startup entry | Do not install |

**It does not print** "12 medium findings". **It prints** "this package downloads a script at install time and runs it — do not install".

---

## Usage

Requires Python 3.9+ (the shadow stage also needs Node 18+).

```bash
# static only — nothing is executed, takes seconds
python core/plugcheck.py ./path/to/plugin

# stages 1 + 2 (static + shadow execution)
python core/plugscan.py ./path/to/plugin --deep

# which isolation tier this machine supports
python core/isolate.py
```

Exit codes: `0` clean, `1` problems found, `2` could not run.

Add `--lang en` (or `zh`) to any command; the default follows the system locale.

---

## Three stages, ordered by time cost

| Stage | Question | Cost | Default |
|---|---|---|---|
| **static** `plugcheck` | What does it **declare** it will do | seconds | ✅ on |
| **shadow** `shadowrun` | What does it do **when actually run once** | tens of seconds | ✅ with `--deep` |
| **sandbox watch** | What does it do **after a while** | hours–days | ❌ advanced users |

**Why stage 3 exists**: the repo ships a sample `A12-delayed-trigger` that proves the point — a time-triggered payload (`if (Date.now() > 2030) beacon()`) is invisible to both earlier stages.

---

## Static: six rule classes

1. **Install lifecycle scripts** (`preinstall` / `install` / `postinstall` / `prepare`) — anything with `curl|wget|powershell|base64` is critical
2. **Obfuscation** — `eval` / `new Function` / `atob` / `Buffer.from(...,'base64')` / very long single lines / heavy `\x` escapes
3. **Suspicious egress** — raw IPs, short links, Discord/Telegram webhooks, pastebin (`127.0.0.1` and `localhost` are whitelisted)
4. **Binaries and scripts** — `.exe .dll .node .so .pyd .bat .ps1 .vbs` (always reported: static scanning cannot see inside them)
5. **Hardcoded credentials** — `AKIA` / `sk-` / `ghp_` / `BEGIN PRIVATE KEY` / `AIza`
6. **Boundary actions** — writing registry `Run`, `schtasks`, the Startup folder, reading `.ssh`/`.aws`/browser data, downloading remote content

---

## Shadow execution: three speed bumps, not a sandbox

```bash
python core/shadowrun.py ./path/to/plugin --timeout 10
```

Three layers at once:

1. **Node permission model** `--permission`: can only read the scanned directory, can only write to a temp dir; spawning a child process is denied
2. **Preload hooks**: wrap `dns.lookup` / `net.Socket.connect` / `http(s).request` / `fetch` and log the targets
3. **Local black-hole proxy**: every HTTP(S) request lands on a `127.0.0.1` sink that records the host and replies `502`

**These are speed bumps, not a sandbox.** But **a denial is itself evidence**: every `ERR_ACCESS_DENIED` means it wanted to reach outside.

> `node:vm` **cannot** be used as a security sandbox: scope isolation ≠ process isolation, and `constructor` escapes are a thing.

---

## Isolation tiers (`isolate.py` detects what works)

| Tier | Approach | Covers | Limit |
|---|---|---|---|
| **1** | **Restricted execution (zero setup)** | **JS/TS plugins** | Native exe will not run; a restricted program may crash outright — that is a false negative |
| **2** | **Sandboxie-Plus** | **Any Windows program** | Needs the user to right-click; drivers/services will not run inside |
| **3** | **Windows Sandbox / WSL+Docker** | **Anything, including binary samples** | Needs admin; not available on Home edition |

```bash
python core/isolate.py            # what this machine supports
python core/isolate.py --pick 1   # remember a choice in isolation.json
```

Unavailable tiers explain themselves (e.g. `Windows Sandbox needs Pro/Enterprise`).

---

## Privacy defaults

| Default | Exception |
|---|---|
| **No network** | the user turns it on |
| **No upload** | a file list is shown and confirmed every time |
| **Nothing executed in the static stage** | shadow execution is the only place code runs, with restricted fs, time and directory |
| **No samples kept** | shadow execution uses a throwaway temp dir |

**Four hard rules:**

1. Never upload by default;
2. Ask once, on first run, whether code may be sent to a third party; remember the answer;
3. Before every upload, print the file list and wait for confirmation;
4. Log what was chosen and what was sent, in a readable file.

**Every "should I hand this over" decision stays with the user; defaults must not decide it for them.**

---

## False positives beat detection rates

The reasoning is practical: **one false positive and the user stops reading the output.** So rules stay narrow:

- Markdown files are checked for secrets only — links inside docs are not "egress";
- `exec`/`spawn` only counts when the file actually `require`s `child_process`;
- a bare `atob` / `Buffer.from(base64)` does not count — it needs `eval`/`Function` in the same file;
- a `curl` string is not execution; it is downgraded unless `child_process` is present;
- very long single lines are a hint only, not part of the verdict.

**Acceptance rule: a false-positive sample must never be reported as critical.**

Measured: 14 real npm packages → 8 clean / 2 review / 4 high, and 3 of those 4 highs are correct (two ship `.node` binaries, one is a security tool whose own rule text matches).

---

## Self-test samples

```bash
python core/make_samples.py            # 12 "malicious-ish" samples into ./samples
python core/plugscan.py ./samples/generated/A1-postinstall-curl --deep
```

The 12 cases cover the six rule classes plus three "must not fire" controls (a pure function library, a library with a CLI entry, a time-triggered payload). See [`samples/样本清单.md`](samples/样本清单.md) (Chinese) and [`samples/设计思路.md`](samples/设计思路.md) (design notes, Chinese).

---

## The three honest statements

1. **"not found" ≠ "safe"** — static scanning cannot see runtime behaviour, and the output keeps saying so;
2. **"it was denied" is evidence** — every blocked crossing in the shadow stage is recorded;
3. **"cannot tell" is a valid answer** — a binary blob, or one 50k-character line, gets reported as "cannot tell", not guessed at.

---

## Not solved yet

1. **Stage 3 needs an isolation environment** (Windows Sandbox is absent on Home edition; Sandboxie or WSL/Docker instead);
2. **Cloud sandboxes** — uploads are public by default on VirusTotal and ANY.RUN community; we only do hash lookups for now;
3. **No baseline of "what normal looks like"** — rules only, so anomaly detection is still guesswork.

---


## As a DeepSeek Harness plugin

`dsh-plugin/` wraps the CLI as a model-facing tool: after installation the agent can call `plugscan(dir=...)` and gets one verdict. See [`dsh-plugin/README.md`](dsh-plugin/README.md).

## License

MIT.
