# plugscan

[English](README.md)
**给普通人一个「这个插件能不能装」的判断，而不是一份漏洞报告。**

> **它不是杀毒软件，也不是恶意软件扫描器。** 它报的是「**读得出来的代码里有没有越界行为**」。「clean」= 没看到越界动作，**不等于安全**。

扫描装在 AI 工具（DeepSeek Harness / Claude Code / Cursor 等）里的插件、npm 包、技能包，看它有没有做越界的事：读你的密钥、起子进程、连外部服务器、往启动项里塞东西。

---

## 它给什么

四档结论 + 一句建议：

| | 含义 | 你该做什么 |
|---|---|---|
| 🟢 **clean** | 没看到越轨动作 | 可以装，装完留意一下 |
| 🟡 **review** | 有几处说不清（带二进制、要连陌生域名、安装时要跑脚本） | 装上先别给权限，或等作者说明 |
| 🟠 **suspicious** | **真跑一遍的时候**越界了（被拒了路径、想连某个地址、起了子进程） | 除非你能解释它为什么这么做，否则别装 |
| 🔴 **critical** | 装的时候就拉远程脚本 / 硬编码凭据 / 想挂启动项 | 不要装 |

**不输出**「medium 12 条」「发现 3 个 SSRF」。**输出**「这个包在装的时候会从外面下一个脚本并执行——建议别装」。

### 实际长什么样

```text
== 插件体检: C:\Users\you\Downloads\some-plugin ==
静态: review   {'high': 1, 'medium': 2}
影子: 结论: clean   退出码=0  耗时=0.31s

总判: review

静态发现（前几条）:
  [high] package.json - 越界动作：下载远程内容
  [medium] index.js - 用了 eval(（混淆/动态执行的常见手法）
  [medium] index.js - 引入 child_process 并调用 exec/spawn（会起子进程）

说明：第一关只看得到写出来的意图；第二关只跑一次入口、只跑 10s。
```

---

## 怎么用

需要 Python 3.9+。影子执行那一步还需要 **Node 20.10+**（它用 `--permission`；老版本 Node 没有权限模型，这时那一关会明确报「**跳过**」——**跳过不等于干净**）。

```bash
# 只跑静态（不执行任何东西，几秒钟）
python core/plugcheck.py ./path/to/plugin

# 前两关一起跑（静态 + 影子执行）
python core/plugscan.py ./path/to/plugin --deep

# 跳过你确认没问题的文件（可重复）
python core/plugscan.py ./path/to/plugin --exclude make_samples.py --exclude "*.test.js"

# 看这台机器能做哪一档隔离
python core/isolate.py
```

退出码：`0` = 干净，`1` = 有问题（review / suspicious / critical），`2` = 跑不起来——**`2` 不是通过**。

加 `--lang en`（或 `zh`）切语言；默认跟系统区域。

---

## 三关，按时间成本排

| 关 | 问什么 | 成本 | 默认 |
|---|---|---|---|
| **静态** `plugcheck` | 它**写出来**想干什么 | 几秒 | ✅ 跑 |
| **影子执行** `shadowrun` | **真跑一次**它会干什么 | 几十秒 | ✅ `--deep` 时跑 |
| **沙箱观察** | **等一段时间**它会不会干别的 | 小时～天 | ❌ 高级用户 |

**为什么第三关必要**：仓库里有个样本 `A12-delayed-trigger` 专门证明——**时间触发的恶意（`if (Date.now() > 2030) beacon()`），前两关都看不出。**

---

## 静态查六类

1. **安装生命周期脚本**（`preinstall` / `install` / `postinstall` / `prepare`）——带 `curl|wget|powershell|base64` 的直接 critical
2. **混淆特征**——`eval` / `new Function` / `atob` / `Buffer.from(...,'base64')` / 超长单行 / 大量 `\x`
3. **可疑外联**——IP 直连、短链、Discord/Telegram webhook、pastebin（`127.0.0.1` 和 `localhost` 白名单）
4. **二进制与脚本**——`.exe .dll .node .so .pyd .bat .ps1 .vbs`（有就报：静态扫不出它干什么）
5. **硬编码凭据**——`AKIA` / `sk-` / `ghp_` / `BEGIN PRIVATE KEY` / `AIza`
6. **越界动作**——写注册表 `Run`、`schtasks`、启动文件夹、读 `.ssh`/`.aws`/浏览器数据、下载远程内容

---

## 影子执行：三道减速带，不是沙箱

```bash
python core/shadowrun.py ./path/to/plugin --timeout 10
```

同时上三道：

1. **Node 权限模型** `--permission`：只能读被查目录、只能写临时目录，起子进程被拒
2. **预加载钩子**：包住 `dns.lookup` / `net.Socket.connect` / `http(s).request` / `fetch`，把目标写进日志
3. **本地只记不转的代理**：所有 HTTP(S) 打到 `127.0.0.1` 的一个黑洞，只记下它想连哪

**这是减速带，不是沙箱。** 但**被拒本身就是证据**——每次 `ERR_ACCESS_DENIED` 都说明它想碰外面。

没有 Node 20.10+ 时，这一关会报「**跳过**」，总判**不会**因此变成 clean。

> **第一次扫一个陌生包，请在虚拟机或低权限账户里跑。** 权限模型能拦下很多，但它不是容器。

> `node:vm` **不能**当安全沙箱用：作用域隔离 ≠ 进程隔离，`constructor` 逃逸防不住。

---

## 隔离三档（`isolate.py` 自动探测）

| 档 | 方案 | 覆盖 | 局限 |
|---|---|---|---|
| **1** | **受限执行（零配置）** | **JS/TS 插件** | **原生 exe 跑不了；被限权的程序可能直接崩——那是假阴性** |
| **2** | **Sandboxie-Plus** | **任何 Windows 程序** | **要用户主动右键，不自动；带驱动/服务的跑不起来** |
| **3** | **Windows Sandbox / WSL+Docker** | **任何东西，包括二进制样本** | **要管理员；家庭版默认没有** |

```bash
python core/isolate.py            # 看这台能用哪几档
python core/isolate.py --pick 1   # 选一档，记在 isolation.json
```

**不可用的档会说明为什么不可用**（例：`Windows Sandbox 需要专业版/企业版`）。

### 第三关：`sandbox.py`——先把它建起来，再证明它关得住

探测到某一档不等于有沙箱。`sandbox.py` 负责三件事：把这台机器**实际能用的最强一档建起来**、
在里面把插件跑一次、然后**证明围栏真的拦得住**——拦不住的档一律报「未建立」，绝不标成「已隔离」。

```bash
python core/sandbox.py plan          # 当前最强可用档 + 要装什么才能上下一档
python core/sandbox.py run <目录>     # 在这一档里跑一次，报告它做了什么
python core/sandbox.py verify        # 用 canary 断言围栏真的拦得住
```

**第 1 档已实现、并在本机验证通过。** 它给插件一个**假家目录**（`HOME` / `USERPROFILE` 指到空的临时目录）、
把被扫目录设成只读、只允许写沙箱内、禁掉子进程、网络全部走只记不转的本地代理。
`verify` 跑的 canary 必须在四件事上被拦住（读外面 / 写源码目录 / 起子进程 / 读真实家目录），
**同时**必须在沙箱里写得进去——不然插件根本跑不起来，那也不是能用的沙箱。

第 2、3 档目前**只生成指引**：`plan` 会打印 Sandboxie 的盒子配置与一行 `Start.exe` 命令（第 2 档），
或 `docker run --rm --network none` 命令（第 3 档）。它们标着 `verified: false`，
`sandbox.py run --tier 2` 会直接拒绝，而不是假装做了。

> **沙箱里「干净」不是一个安全结论。** 沙箱会把「它想读你的 SSH 密钥」变成「它读了个空目录」，
> 所以一次攻击在沙箱里可能看起来干净。沙箱回答的是**它还动得了什么**，第二关回答的是**它想干什么**。
> 文件访问（`fs.readFileSync` 等）会被记录，所以就算读了个空，试探凭据仍会出现在 `credential_probes` 里。

---

## 隐私默认

| 默认 | 例外 |
|---|---|
| **不联网** | 用户明确开 |
| **不上传** | 每次上传前列清单 + 等人确认 |
| **静态层不执行** | 影子执行是唯一会跑代码的地方，且限权、限时、限目录 |
| **不留样本** | 影子执行用独立临时目录，跑完即删 |

**四条硬规矩**：

1. 默认永不上传；
2. 第一次跑就问一次「允不允许把代码送到第三方」，答案存下来；
3. 每次真要上传前列清单、等人确认；
4. 选过什么、传过什么，记进一份可查的日志。

**凡是「要不要把东西交出去」这类决定，永远回到用户手上，不由默认值代劳。**

---

## 误报优先于检出

理由很实际：**误报一次，用户就再也不看结果了。**

所以规则一律「宁窄不宽」：

- 文档（`.md`）只查密钥，不查外联；
- `exec/spawn` 必须真的 `require('child_process')` 才算；
- 单独的 `atob` / `base64` 不算，要和 `eval` / `Function` 同文件才算；
- 字符串里出现 `curl` 不等于执行，降级；
- 超长单行降为「提示」，不参与结论。

**验收标准：误报样本不许报 critical。**

实测：14 个真实 npm 包 → 8 clean / 2 review / 4 high，其中 3 个是该报的（带 `.node` 原生二进制的两个 + 一个安全工具自身的规则文本）。

**扫这个仓库自己**会得到 `review`：`samples/make_samples.py` 里真的写着 `curl … | sh`、`AKIA…`、注册表 `Run`——因为那些样本就是它生成的。这是预期，不是误报；自扫时加 `--exclude make_samples.py`（CI 就是这么跑的）。

---

## 自测样本

```bash
python core/make_samples.py            # 生成 12 个"类恶意"样本到 ./samples
python core/plugscan.py ./samples/A1-postinstall-curl --deep
```

12 个样本覆盖六类规则 + 三个"不许误报"的对照（纯函数库、有 CLI 入口的库、时间触发）。清单见 [`samples/样本清单.md`](samples/样本清单.md)，英文版 [`samples/samples.en.md`](samples/samples.en.md)；设计思路 [`设计思路.md`](samples/设计思路.md) / [`design-notes.en.md`](samples/design-notes.en.md)。

---

## 诚实的那三条

1. **「没查到」≠「安全」**——静态扫描查不出运行时的行为，输出里会一直这么写；
2. **「被拒了」本身就是证据**——影子执行里每次越界被拒都记下来；
3. **「说不清」就说说不清**——带二进制、代码是一行几万字符的压缩包，就直说看不懂，不猜。

---

## 还没有的三件事

1. **第三关只有第 1 档是自动化的**：第 1 档（Node 权限模型 + 假家目录）已建好并被 canary 验证；
   第 2/3 档只打印配置和命令，要你自己跑——因为自动化需要管理员权限，而且本机没装、没实测过，
   所以输出里标 `verified: false`，不假装；
2. **云端沙箱这条路**——上传即公开的问题没解（VirusTotal、ANY.RUN 社区版都公开），先只做哈希查重；
3. **没有「正常时该长什么样」的基线**——现在只能靠规则，有基线后「异常」才捉得准。

---


## 作为 DeepSeek Harness 插件

`dsh-plugin/` 把 CLI 包成一个模型可调用的工具：装上之后，agent 直接调 `plugscan(dir=...)` 就能拿到一个结论。见 [`dsh-plugin/README.md`](dsh-plugin/README.md)。

**没发到 npm**（`@local/…` + `private: true`），要从 clone 装：

```bash
git clone https://github.com/czlovelyq/plugscan.git
# 然后在 DSH：插件管理 → 添加插件 → 填这个路径
#   <clone>/dsh-plugin
# 或者命令行：
dsh plugin --profile desktop add "<clone>/dsh-plugin"
```

默认值是运行期算出来的：仓库根从 bundle 自己的位置推；Python 依次找 `config.pythonPath` → `PLUGSCAN_PYTHON` → PATH 上的 `python3`/`python`/`py -3` → 常见安装位置。**一个都找不到就报 `error`，不会静默给通过。**

## 协议

MIT。
