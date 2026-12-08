# DeepSeek Harness plugin

`dsh-plugin/` is a **Host bundle** that turns the CLI into a model-facing tool inside DeepSeek Harness. After installation the agent can call:

```
plugscan(dir="D:/path/to/plugin", deep=false)
```

and gets one verdict plus one line of advice.

## Files

| File | Role |
|---|---|
| `package.json` | bundle manifest: `dsh.bundle.patch`, locale and icon exports |
| `cordis.patch.yml` | inserts the `plugscan` row |
| `index.js` | `apply(ctx)` registers the `plugscan` tool via `ctx.tools.register` |
| `locale/en.json`, `locale/zh.json` | title and description shown in Plugins and Settings |
| `icon.svg` | plugin icon |
| `docs/DETAIL.md` | the detail page |

## Install

Point the bundle at this directory. The tool shells out to `core/plugscan.py`, so set the two paths in the row's `config` if they differ from the defaults:

```yaml
- insert:
    - id: plugscan
      name: '@local/plugscan-dsh'
      config:
        pythonPath: 'C:\path\to\python.exe'
        repoPath: 'D:\path\to\this\repo'
```

Defaults: `pythonPath` = `D:\tools\bili-cli\Scripts\python.exe`, `repoPath` = `D:\dsh-tools\plugscan-repo`.

## Two constraints learned the hard way

1. **A profile-installed bundle cannot `import '@deepseek-ai/dsh-tools'`** — `ERR_MODULE_NOT_FOUND`, because the profile's `node_modules` does not resolve packages that ship with DSH. Pass a plain definition object to `ctx.tools.register(definition, {})` instead of wrapping it in `defineTool`.
2. **The output schema is plain JSON Schema** — `required` must be an array on the object, not `required: true` on each property. (Tool *parameters* use per-property `required: true`; the two dialects are different.)

## Verdicts

| Verdict | Meaning |
|---|---|
| `clean` | nothing out of bounds was seen — **not** a guarantee |
| `review` | a few things unclear |
| `suspicious` | crossed a boundary when executed |
| `critical` | does harm at install time |

The tool never uploads anything, and the static stage executes nothing. `deep=true` runs the shadow stage once under Node's permission model.
