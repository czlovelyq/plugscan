# plugscan

[中文说明](README.zh-CN.md)

**Give an ordinary user a verdict on whether a plugin can be installed — not a vulnerability report.**

> **Not an antivirus, and not a malware scanner.** It reports **out-of-bounds behaviour** in the code it can read. "clean" means "nothing out of bounds was seen", never "safe".

It scans plugins, npm packages and skill packs that get installed into AI tools (DeepSeek Harness, Claude Code, Cursor, …) and looks for behaviour that steps out of bounds: reading your keys, spawning processes, calling out to remote servers, planting startup entries.

---

## What you get

Four verdicts plus one line of advice:

| | Meaning | What to do |
|---|---|---|
| 🟢 **clean** | No out-of-bounds action seen | Fine to install; keep an eye out afterwards |
| 🟡 **review** | A few things are unclear (ships a binary, talks to an unknown host, runs a script at install) | Install without granting privileges, or ask the author |
| 🟠 **suspicious** | Crossed a boundary **when actually run** (denied a path, tried to reach a host, spawned a process) | Do not install unless you can explain why it did that |
| 🔴 **critical** | Downloads and runs a remote script at install / hardcoded credentials / plants a startup entry | Do not install |

**It does not print** "12 medium findings". **It prints** "this package downloads a script at install time and runs it — do not install".

### What that looks like

```text
== plugscan: C:\Users\you\Downloads\some-plugin ==
static: review   {'high': 1, 'medium': 2}
shadow: verdict clean, exit 0, 0.31s

verdict: review

static findings (top):
  [high] package.json - boundary action: downloads remote content
  [medium] index.js - uses eval( (a common obfuscation trick)
  [medium] index.js - requires child_process and calls exec/spawn (starts a subprocess)

Note: stage 1 only sees declared intent; stage 2 runs the entry once for 10s.
To catch time-triggered behaviour you need an isolated environment and a longer watch.
```

Exit codes follow the verdict: `0` clean, `1` anything else, `2` could not run.

---

## Usage

Requires Python 3.9+. The shadow stage also needs **Node 20.10+** (it uses `--permission`; older Node has no permission model — the stage then reports **"skipped"**, which is *not* the same as clean).

```bash
# static only — nothing is executed, takes seconds
python core/plugcheck.py ./path/to/plugin

# stages 1 + 2 (static + shadow execution)
python core/plugscan.py ./path/to/plugin --deep

# skip files you know are fine (repeatable)
python core/plugscan.py ./path/to/plugin --exclude make_samples.py --exclude "*.test.js"

# which isolation tier this machine supports
python core/isolate.py
```

Exit codes: `0` clean, `1` problems found (review / suspicious / critical), `2` could not run — **`2` is not a pass**.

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

Internally each rule has a severity (`critical` / `high` / `medium` / `low`). Those are **not** what the user sees: they are folded into the four verdicts — `critical`→critical, `high`/`medium`→review, `low`→clean.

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

If the machine has no Node 20.10+, the stage says **"skipped"** and the total verdict does **not** become clean on that basis.

> **When you scan a package you have never seen before, run it in a VM or a low-privilege account.** The permission model blocks a lot, but it is not a container.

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

### Stage 3: `sandbox.py` — build it, then prove it holds

Detecting a tier is not a sandbox. `sandbox.py` builds the strongest tier this machine
actually has, runs the plugin inside it, and then **proves the fence holds** — a tier that
cannot demonstrably block a canary is reported as *not established*, never as "isolated".

```bash
python core/sandbox.py plan          # strongest usable tier + what to install for the next one
python core/sandbox.py run <dir>     # run it inside that tier, report what it did
python core/sandbox.py verify        # canary: assert the fence really blocks
```

**Tier 1 is implemented and verified on this machine.** It gives the plugin a *fake home*
(`HOME`/`USERPROFILE` point into an empty temp dir), makes the scanned directory read-only,
allows writes only in the sandbox, blocks child processes, and routes network through a
record-only proxy. `verify` runs a canary that must be blocked on four counts
(read outside / write the source / spawn / read the real home) **and** must still be able to
write inside the sandbox — otherwise the plugin could not run at all.

Tiers 2 and 3 are **guidance only** for now: `plan` prints the Sandboxie box config and the
one-line `Start.exe` command (tier 2), or the `docker run --rm --network none` command
(tier 3). They are marked `verified: false` and `run --tier 2` refuses rather than pretending.

> **A clean sandbox run is not a clean verdict.** The sandbox turns "it tried to read your
> SSH key" into "it read an empty directory" — so an attack can look clean in here. The
> sandbox answers *what could it still do*; stage 2 answers *what did it want*. File-access
> observation (`fs.readFileSync` etc.) is logged, so credential probing still shows up as
> `credential_probes` even when the read found nothing.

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

**Scanning this repository itself** reports `review`: `samples/make_samples.py` literally contains `curl … | sh`, `AKIA…` and a registry `Run` write, because it *generates* those samples. That is expected, not a false positive — use `--exclude make_samples.py` when self-scanning, and the CI does the same.

---

## Self-test samples

```bash
python core/make_samples.py            # 12 "malicious-ish" samples into ./samples
python core/plugscan.py ./samples/generated/A1-postinstall-curl --deep
```

The 12 cases cover the six rule classes plus three "must not fire" controls (a pure function library, a library with a CLI entry, a time-triggered payload). See [`samples/samples.en.md`](samples/samples.en.md) (sample list) and [`samples/design-notes.en.md`](samples/design-notes.en.md) (design notes) — Chinese originals: [`样本清单.md`](samples/样本清单.md), [`设计思路.md`](samples/设计思路.md).

---

## The three honest statements

1. **"not found" ≠ "safe"** — static scanning cannot see runtime behaviour, and the output keeps saying so;
2. **"it was denied" is evidence** — every blocked crossing in the shadow stage is recorded;
3. **"cannot tell" is a valid answer** — a binary blob, or one 50k-character line, gets reported as "cannot tell", not guessed at.

---

## Not solved yet

1. **Stage 3 is only automated for tier 1.** Tier 1 (Node permission model + fake home) is built
   and canary-verified; tiers 2/3 only print the config and command to run by hand, because doing
   it automatically needs admin rights and was never tested here — the output says `verified: false`
   rather than pretending;
2. **Cloud sandboxes** — uploads are public by default on VirusTotal and ANY.RUN community; we only do hash lookups for now;
3. **No baseline of "what normal looks like"** — rules only, so anomaly detection is still guesswork.

---


## As a DeepSeek Harness plugin

`dsh-plugin/` wraps the CLI as a model-facing tool: after installation the agent can call `plugscan(dir=...)` and gets one verdict. See [`dsh-plugin/README.md`](dsh-plugin/README.md).

It is **not published to npm** (`@local/…`, `private: true`), so install it from a clone:

```bash
git clone https://github.com/czlovelyq/plugscan.git
# then, in DSH: plugin manager → add plugin → this path
#   <clone>/dsh-plugin
# or from the CLI:
dsh plugin --profile desktop add "<clone>/dsh-plugin"
```

Defaults are resolved at runtime: the repository root comes from the bundle's own location, and Python is found via `config.pythonPath` → `PLUGSCAN_PYTHON` → `python3`/`python`/`py -3` on PATH → common install locations. If none is found the tool reports `error` (never a silent pass).

## License

MIT.
