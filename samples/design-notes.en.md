# Design notes

[中文](设计思路.md)

## In one line

**Give an ordinary user a "should I install this" verdict, not a vulnerability report.**

---

## 1. Premise: the user has no expertise, but has the decision

They should not be asked to read "SQL injection" or "12 medium findings", and nobody should decide *for them* whether to hand their code to a cloud service.

So the division of labour is fixed:

| Who | Does what |
|---|---|
| **The tool** | **Gives a judgement** (green / yellow / red + one line of advice) |
| **The user** | **Makes the decision** (install or not, upload or not) |

**— Every "should I hand this over" decision goes back to the user. Defaults never decide it for them.**

---

## 2. Three stages, ordered by time cost, not by importance

| Stage | Question | Cost | Who needs it |
|---|---|---|---|
| **static** | What does it **declare** it will do | seconds | everyone (default) |
| **shadow run** | What does it do **when actually run once** | tens of seconds | everyone (default, automatic behind `--deep`) |
| **sandbox watch** | What does it do **after a while** | hours–days | advanced users / when suspicious |

**Why this order**: the first two block most known tricks at near-zero cost; the third is expensive in time and environment.
**Shallow by default, deep on request** — that default is more useful than "scan everything".

**Why stage 3 has to exist**: one sample proves it — **a time bomb (`if (Date.now() > 2030) beacon()`) is invisible to both earlier stages.**

---

## 3. The criterion is "should I install", so the output has four verdicts

| Verdict | Meaning | What the user does |
|---|---|---|
| 🟢 **clean** | no out-of-bounds action seen | install, and keep an eye on it |
| 🟡 **review** | a few things unclear (ships a binary, wants an unknown host, runs a script at install) | install without privileges, or wait for the author |
| 🟠 **suspicious** | crossed a boundary **when run once** (denied path, network target, child process) | do not install unless you can explain it |
| 🔴 **critical** | remote script at install / hardcoded credentials / plants a startup entry | do not install |

**It does not print**: "12 medium findings", "3 SSRF found".
**It prints**: "this package downloads a script at install time and runs it — do not install."

---

## 4. False positives beat detection rates

**The reason is practical**: one false positive and the user stops reading the output; a high detection rate then buys nothing.

So rules stay narrow:
- documents (`.md`) are checked for secrets only — links inside docs are not "egress";
- `exec`/`spawn` only counts when the file really `require`s `child_process`;
- a bare `atob`/`base64` does not count — it needs `eval`/`Function` in the same file;
- a `curl` string is not execution; it is downgraded;
- a very long single line is a hint only, never part of the verdict.

**The acceptance rule is one sentence**: **a must-not-fire sample may never be reported as critical.**

---

## 5. Privacy defaults are the conservative ones

| Default | Exception |
|---|---|
| **No network** | the user turns it on |
| **No upload** | file list printed and confirmed before every upload |
| **Nothing executed** (static stage) | shadow execution is the only place code runs — restricted fs, time and directory |
| **No samples kept** | shadow execution uses a throwaway temp dir, deleted afterwards |

**Four hard rules** (all implemented in the plugin):
1. never upload by default;
2. ask once, on first run, whether code may be sent to a third party, and remember the answer;
3. before every upload, print the file list and wait for confirmation;
4. log what was chosen and what was sent, in a readable file.

---

## 6. Failure has to be honest

Three statements that must never be mixed:
- **"not found" ≠ "safe"** — the output must say "no rule matched, but static scanning cannot see runtime behaviour";
- **"it was denied" is evidence** — every `ERR_ACCESS_DENIED` in the shadow stage means it wanted to reach outside;
- **"cannot tell" is a valid answer** — a binary blob, or code that is one line of 50k characters: say it cannot be read, do not guess.

---

## 7. Who gets what

| Audience | What they get |
|---|---|
| **Ordinary user** | one command, green/yellow/red, one line of advice; stages 1–2 only |
| **Advanced user** | `--deep`, raw findings, stage 3 |
| **Ourselves** | sample regression (12 hand-made samples), run on every rule change — this is the CI |

---

## 8. Three things still unsolved

1. **Stage 3 needs an isolation environment** (Windows Sandbox is absent on Home; Sandboxie or WSL/Docker instead);
2. **Cloud sandboxes** — uploads are public by default (VirusTotal, ANY.RUN community), so only hash lookups for now;
3. **No baseline of "what normal looks like"** — rules only; with a baseline, "anomalous" becomes measurable.