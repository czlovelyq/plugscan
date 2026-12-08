# plugscan

[English](README.md)
**给普通人一个「这个插件能不能装」的判断，而不是一份漏洞报告。**

扫描装在 AI 工具（DeepSeek Harness / Claude Code / Cursor 等）里的插件、npm 包、技能包，看它有没有做越界的事：读你的密钥、起子进程、连外部服务器、往启动项里塞东西。

---

## 它给什么

三档结论 + 一句建议：

| | 含义 | 你该做什么 |
|---|---|---|
| 🟢 **clean** | 没看到越轨动作 | 可以装，装完留意一下 |
| 🟡 **review** | 有几处说不清（带二进制、要连陌生域名、安装时要跑脚本） | 装上先别给权限，或等作者说明 |
| 🔴 **critical** | 装的时候就拉远程脚本 / 硬编码凭据 / 想挂启动项 | 不要装 |

**不输出**「medium 12 条」「发现 3 个 SSRF」。**输出**「这个包在装的时候会从外面下一个脚本并执行——建议别装」。

---

## 怎么用

需要 Python 3.9+（影子执行那一步还需要 Node 18+）。

```bash
# 只跑静态（不执行任何东西，几秒钟）
python core/plugcheck.py ./path/to/plugin

# 前两关一起跑（静态 + 影子执行）
python core/plugscan.py ./path/to/plugin --deep

# 看这台机器能做哪一档隔离
python core/isolate.py
```

退出码：`0` = 干净，`1` = 有问题，`2` = 跑不起来。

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

---

## 自测样本

```bash
python core/make_samples.py            # 生成 12 个"类恶意"样本到 ./samples
python core/plugscan.py ./samples/A1-postinstall-curl --deep
```

12 个样本覆盖六类规则 + 三个"不许误报"的对照（纯函数库、有 CLI 入口的库、时间触发）。清单见 [`samples/样本清单.md`](samples/样本清单.md)。

---

## 诚实的那三条

1. **「没查到」≠「安全」**——静态扫描查不出运行时的行为，输出里会一直这么写；
2. **「被拒了」本身就是证据**——影子执行里每次越界被拒都记下来；
3. **「说不清」就说说不清**——带二进制、代码是一行几万字符的压缩包，就直说看不懂，不猜。

---

## 还没有的三件事

1. **第三关要装隔离环境**（Windows Sandbox 家庭版没有，得 Sandboxie 或 WSL/Docker）；
2. **云端沙箱这条路**——上传即公开的问题没解（VirusTotal、ANY.RUN 社区版都公开），先只做哈希查重；
3. **没有「正常时该长什么样」的基线**——现在只能靠规则，有基线后「异常」才捉得准。

---


## 作为 DeepSeek Harness 插件

`dsh-plugin/` 把 CLI 包成一个模型可调用的工具：装上之后，agent 直接调 `plugscan(dir=...)` 就能拿到一个结论。见 [`dsh-plugin/README.md`](dsh-plugin/README.md)。

## 协议

MIT。
