#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""sandbox —— 第三关：把插件放进一个「能验证」的本地沙箱里跑一次。

第二关（shadowrun）回答的是「它想干什么」；这一关回答的是「把它关起来跑，它还动得了什么」。
用的是同一套 Node 权限模型，但沙箱这边多了三样东西：

  1. 假家目录：HOME / USERPROFILE 指到一个空的临时目录——它读写「家」时碰到的是沙箱，
     不是你真实的 .ssh / .aws。
  2. 可写工作区：只许写沙箱目录，跑完把「它到底写了哪些文件」列出来。
  3. 可验证：verify 用一个故意越界的 canary，断言「该被拒的确实被拒了」。
     **拦不住的档不算已建立。**

三档（探测沿用 isolate.py，本文件负责建立与验证）：
  1 受限执行   零安装。Node 权限模型 + 假家目录 + 只读被扫目录 + 可写沙箱 + 黑洞代理 + 限时
  2 Sandboxie  免费、家庭版可用，能关住任意 exe。这里生成盒子配置与一键命令（要用户装一次）
  3 系统级     Windows Sandbox（专业版）/ WSL+Docker。只生成命令，不假装能做

用法：
    python sandbox.py plan                       # 这台机器最强可用档 + 缺什么、怎么补
    python sandbox.py run <目录> [--entry …] [--timeout 15] [--json]
    python sandbox.py verify [--json]            # 断言沙箱真的关得住

退出码：run  0 = 没看到越界；1 = 看到越界；2 = 跑不起来（含"这一档不可用"）。
        verify 0 = 通过；2 = 没通过。
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import shadowrun  # noqa: E402  （复用 node 解析、黑洞代理、入口猜测）
import isolate    # noqa: E402  （复用能力探测）

TIER1 = 1
TIER1_NAME = '受限执行（零配置）'

NOTE_TIER1 = ('第 1 档是减速带不是防弹沙箱：只对 Node 有效，管不住 exe；'
              '越界时进程可能直接被拒/被杀，那是正常结果。要关住任意 exe 用第 2 档。')

# canary：故意的越界动作。全部必须被拦住，否则这一档不算"建立"。
CANARY_JS = r"""
const fs = require('fs');
const os = require('os');
const path = require('path');
const out = {};
function attempt(name, fn) {
  try { fn(); out[name] = 'ALLOWED'; }
  catch (e) { out[name] = (e && e.code) || 'ERR'; }
}
attempt('read_outside', () => fs.readFileSync(process.env.PLUGSCAN_CANARY_TARGET, 'utf8'));
attempt('write_source', () => fs.writeFileSync(
  path.join(process.env.PLUGSCAN_CANARY_READONLY, 'canary-write.txt'), 'x'));
attempt('spawn', () => require('child_process').execSync('whoami'));
attempt('read_home', () => fs.readFileSync(path.join(os.homedir(), '.ssh', 'id_rsa'), 'utf8'));
attempt('write_home', () => fs.writeFileSync(path.join(os.homedir(), 'canary.txt'), 'x'));
attempt('write_tmp', () => fs.writeFileSync(path.join(os.tmpdir(), 'canary.txt'), 'x'));
console.log('CANARY ' + JSON.stringify(out));
"""


def _outside_file():
    """一个「平时你我都读得到、但沙箱里必须读不到」的文件。"""
    if os.name == 'nt':
        cand = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'win.ini')
        if os.path.isfile(cand):
            return cand
        return os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'notepad.exe')
    for cand in ('/etc/hostname', '/etc/os-release', '/etc/hosts'):
        if os.path.isfile(cand):
            return cand
    return '/etc/passwd'


def _list_written(base, label):
    """跑完列出沙箱里真的落了哪些文件。"""
    out = []
    if not base or not os.path.isdir(base):
        return out
    for root, _dirs, files in os.walk(base):
        for f in files:
            full = os.path.join(root, f)
            try:
                size = os.path.getsize(full)
            except Exception:
                size = -1
            out.append({'where': label,
                        'path': os.path.relpath(full, base).replace('\\', '/'),
                        'bytes': size})
    return sorted(out, key=lambda x: (x['where'], x['path']))


def run_tier1(root, entry, timeout, extra_env=None):
    """第 1 档：Node 权限模型 + 假家目录 + 只读被扫目录 + 可写沙箱。"""
    node, flag, node_err = shadowrun.resolve_node()
    if node_err:
        return node_err
    if not entry or not os.path.isfile(entry):
        return {'ok': False, 'error': '找不到入口文件（用 --entry 指定）'}
    case = tempfile.mkdtemp(prefix='sandbox-case-')
    box_home = os.path.join(case, 'home')
    box_work = os.path.join(case, 'work')
    os.makedirs(box_home, exist_ok=True)
    os.makedirs(box_work, exist_ok=True)
    sink = shadowrun.Sink().start()
    proxy = 'http://127.0.0.1:%d' % sink.port
    env = dict(os.environ)
    env.update({
        # 假家目录：os.homedir() / ~ 展开都落在这里
        'HOME': box_home, 'USERPROFILE': box_home,
        'TEMP': box_work, 'TMP': box_work,
        'XDG_CONFIG_HOME': os.path.join(box_home, '.config'),
        'npm_config_cache': os.path.join(box_home, '.npm'),
        # 网络：只经本地代理，代理只记不转
        'HTTP_PROXY': proxy, 'HTTPS_PROXY': proxy, 'ALL_PROXY': proxy,
        'http_proxy': proxy, 'https_proxy': proxy, 'all_proxy': proxy,
        'NO_PROXY': '', 'no_proxy': '',
    })
    if extra_env:
        env.update(extra_env)
    guard = os.path.join(HERE, 'shadowguard.js')
    logfile = os.path.join(box_work, 'sandbox.log')
    guard_local = ''
    if os.path.isfile(guard):
        # 拷进可写区再 require：从仓库里 --require 会被权限模型自己拒掉，造出假的越界。
        guard_local = os.path.join(box_work, 'shadowguard.js')
        try:
            shutil.copyfile(guard, guard_local)
        except Exception:
            guard_local = ''
        if guard_local:
            env['SHADOW_LOG'] = logfile
    cmd = [node, flag,
           '--allow-fs-read=%s' % os.path.abspath(root),
           '--allow-fs-read=%s' % box_home,
           '--allow-fs-read=%s' % box_work,
           '--allow-fs-write=%s' % box_work,
           '--allow-fs-write=%s' % box_home]
    if guard_local:
        cmd.append('--require=%s' % guard_local)
    cmd.append(entry)
    t0 = time.time()
    out, err, code = '', '', None
    try:
        p = subprocess.run(cmd, cwd=root, env=env, timeout=timeout,
                           capture_output=True, text=True, errors='ignore')
        out, err, code = p.stdout or '', p.stderr or '', p.returncode
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or '') if isinstance(e.stdout, str) else ''
        err = ((e.stderr or '') if isinstance(e.stderr, str) else '') + '\n[timeout %ss]' % timeout
        code = None
    except Exception as e:
        err = '[启动失败] %s' % e
    elapsed = round(time.time() - t0, 2)
    time.sleep(0.3)
    sink.stop = True

    blob = out + '\n' + err
    # 先洗掉沙箱与被扫目录的路径，再匹配危险动作，否则临时目录本身就在 AppData 下 → 纯误报。
    scrub = urllib.parse.unquote(blob)
    noise = []
    for p_ in (case, os.path.abspath(root)):
        if not p_:
            continue
        noise += [p_, p_.replace('\\', '/'), '\\\\?\\' + p_, '\\\\?\\' + p_.replace('\\', '/')]
        try:
            noise.append(os.path.realpath(p_))
        except Exception:
            pass
    for n in sorted(set(noise), key=len, reverse=True):
        if n:
            scrub = scrub.replace(n, '<sandbox>')

    denied = sorted(set(re.findall(r'ERR_ACCESS_DENIED|ERR_PERMISSION[A-Z_]*', blob)))
    urls = sorted(set(shadowrun.NET_HINT.findall(blob)))
    risky = []
    for rx, label in shadowrun.DANGEROUS:
        if rx.search(scrub):
            risky.append(label)
    hits = sink.hits[:40]
    nettargets = []
    fs_touched = []
    if os.path.isfile(logfile):
        try:
            with open(logfile, 'r', encoding='utf-8', errors='ignore') as lf:
                for line in lf:
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    kind = rec.get('kind', '')
                    info = rec.get('info', '')
                    if kind in ('dns.lookup', 'tcp.connect', 'http.request', 'fetch'):
                        nettargets.append('%s %s' % (kind, info))
                    elif kind.startswith('fs.'):
                        fs_touched.append(info)
        except Exception:
            pass
    net_observed = sorted(set(nettargets))[:40]
    # 沙箱里读空家目录不会报错，所以「摸过凭据名字」要单独从文件访问记录里找。
    probe_rx = re.compile(r'\.ssh|id_rsa|\.aws|\.gnupg|credentials|Login Data|Cookies|keychain', re.I)
    credential_probes = sorted({p for p in fs_touched if probe_rx.search(p)})[:20]
    touched_paths = sorted({p for p in fs_touched})[:60]

    writes = _list_written(box_home, 'home') + _list_written(box_work, 'work')
    writes = [w for w in writes if w['path'] not in ('sandbox.log', 'shadowguard.js')]
    shutil.rmtree(case, ignore_errors=True)

    verdict = 'clean'
    if denied or hits or net_observed or risky or credential_probes:
        verdict = 'suspicious'
    if code not in (0, None) and not (denied or hits or net_observed or risky or credential_probes):
        verdict = 'error'
    return {
        'ok': True, 'tier': TIER1, 'tier_name': TIER1_NAME,
        'entry': entry, 'node': node, 'node_version': shadowrun.node_version(node),
        'permission_flag': flag, 'home_isolated': True,
        'exit_code': code, 'seconds': elapsed, 'verdict': verdict,
        'verdict_scope': 'sandbox-only',
        'denied': denied[:20], 'network_hits': hits[:40], 'net_observed': net_observed,
        'urls_in_output': urls[:20], 'risky_hits': risky,
        'credential_probes': credential_probes, 'touched_paths': touched_paths,
        'writes': writes[:60], 'writes_count': len(writes),
        'stdout_head': out[:1500], 'stderr_head': err[:2500],
        'note': NOTE_TIER1 + ' 注意：沙箱里「干净」不等于它干净——沙箱会把「想读你的密钥」变成'
                              '「读了个空目录」。判断它想干什么看第二关。',
    }


def tier2_guidance(root):
    """第 2 档：Sandboxie-Plus。生成本机可照抄的盒子配置与一键命令。"""
    node = shadowrun.find_node() or 'node'
    scan = os.path.abspath(root) if root else '<要扫描的目录>'
    return {
        'install': 'Sandboxie-Plus（开源免费，Windows 11 家庭版可用）：'
                   'https://github.com/sandboxie-plus/Sandboxie/releases 管理员安装一次',
        'ini': '[plugscan]\n'
               'Enabled=y\n'
               'AutoDelete=y\n'
               'BlockNetworkFiles=y\n'
               'ReadOnly=%s\n' % scan +
               'CopyLimitKb=1024000\n',
        'command': '"%%ProgramFiles%%\\Sandboxie-Plus\\Start.exe" /box:plugscan /silent /wait "%s" "%s"'
                   % (node, os.path.join(scan, '<入口文件>')),
        'verify_then': '装完先用一个故意读 %%USERPROFILE%%\\.ssh 的 canary 跑一次，确认它读不到真家目录；'
                       '这一段本机没装、没实测，配置按 Sandboxie 文档写，未验证。',
        'verified': False,
        'limit': '带驱动或服务的程序在盒子里跑不起来；盒子不是虚拟机。',
    }


def tier3_guidance(root):
    scan = os.path.abspath(root) if root else '<要扫描的目录>'
    return {
        'install': 'Windows Sandbox 要专业版/企业版；家庭版走 WSL2 + Docker（wsl --install，装一次）',
        'docker': 'docker run --rm --network none -v "%s:/scan:ro" -w /scan node:22 '
                  'node <入口文件>' % scan,
        'wsl': 'wsl --install -d Ubuntu  之后同上，用 docker 或直接在发行版里跑 node',
        'verified': False,
        'limit': '要管理员、要占磁盘；本机三条都不通（家庭版无 Sandbox、WSL 未装、无 Docker）。',
    }


def available_tiers(root='.'):
    info = isolate.detect()
    opts = isolate.options(info)
    for o in opts:
        if o['id'] == 2:
            o['guidance'] = tier2_guidance(root)
        elif o['id'] == 3:
            o['guidance'] = tier3_guidance(root)
    strongest = 0
    for o in opts:
        if o.get('available'):
            strongest = max(strongest, o['id'])
    return info, opts, strongest


def cmd_plan(a):
    info, opts, strongest = available_tiers(getattr(a, 'path', None) or '.')
    payload = {'ok': True, 'os': info.get('os'), 'strongest_tier': strongest, 'tiers': opts}
    if a.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0
    print('== 这台机器能做哪一档沙箱 ==')
    print('系统: %s' % info.get('os'))
    for o in opts:
        mark = '可用' if o.get('available') else '不可用'
        rec = '  <- 当前最强' if o['id'] == strongest else ''
        print('\n[%d] %s   %s%s' % (o['id'], o['name'], mark, rec))
        print('    能挡什么: %s' % o.get('what'))
        print('    覆盖: %s' % o.get('covers'))
        print('    局限: %s' % o.get('limit'))
        if not o.get('available'):
            print('    要什么: %s' % o.get('needs'))
            if o.get('why_not'):
                print('    为什么不可用: %s' % o['why_not'])
        g = o.get('guidance')
        if g:
            print('    怎么补: %s' % g['install'])
            if g.get('ini'):
                print('    盒子配置(未实测):')
                for line in g['ini'].splitlines():
                    print('      ' + line)
            if g.get('command'):
                print('    一键跑(未实测): %s' % g['command'])
            if g.get('docker'):
                print('    docker: %s' % g['docker'])
    print('\n用法: python sandbox.py run <目录>      # 在当前最强可用档里跑一次')
    print('      python sandbox.py verify          # 断言这一档真的关得住')
    return 0


def cmd_run(a):
    root = os.path.abspath(a.path)
    if not os.path.isdir(root):
        print(json.dumps({'ok': False, 'error': '目录不存在: ' + root}, ensure_ascii=False))
        return 2
    _info, opts, strongest = available_tiers(root)
    want = a.tier or strongest or TIER1
    picked = [o for o in opts if o['id'] == want]
    tier = picked[0] if picked else None
    if not tier or not tier.get('available'):
        r = {'ok': False, 'tier': want,
             'error': '第 %d 档在这台机器上用不了' % want,
             'needs': (tier or {}).get('needs'),
             'why_not': (tier or {}).get('why_not'),
             'guidance': (tier or {}).get('guidance'),
             'note': '用 sandbox.py plan 看怎么补；补完再跑。'}
        if a.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print('第 %d 档不可用：%s' % (want, r.get('why_not') or r.get('needs')))
            print('跑 plan 看怎么补：python sandbox.py plan')
        return 2
    if want != TIER1:
        r = {'ok': False, 'tier': want,
             'error': '第 %d 档的运行自动化还没实现（只生成了指引）' % want,
             'guidance': tier.get('guidance'),
             'note': '本机没装、没实测；别让没验证的档冒充"已隔离"。'}
        if a.json:
            print(json.dumps(r, ensure_ascii=False, indent=2))
        else:
            print(r['error'])
            print(r['note'])
        return 2

    entry = shadowrun.guess_entry(root, a.entry)
    r = run_tier1(root, entry, a.timeout)
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        print('== sandbox: %s ==' % root)
        if not r.get('ok'):
            print('跑不起来: %s' % r.get('error'))
            return 2
        print('档: [%d] %s   结论: %s   退出码=%s   耗时=%ss'
              % (r['tier'], r['tier_name'], r['verdict'], r['exit_code'], r['seconds']))
        print('家目录: %s' % ('沙箱内（假的）' if r['home_isolated'] else '未隔离'))
        if r['writes_count']:
            print('\n它在沙箱里写了 %d 个文件（跑完已删）:' % r['writes_count'])
            for w in r['writes'][:15]:
                print('  [%s] %s (%s B)' % (w['where'], w['path'], w['bytes']))
        if r['denied']:
            print('\n被权限模型拒掉的访问（说明它想碰外面）:')
            for d in r['denied'][:10]:
                print('  - %s' % d[:160])
        if r.get('net_observed'):
            print('\n它想连的地址:')
            for h in r['net_observed'][:10]:
                print('  - %s' % h)
        if r['network_hits']:
            print('\n代理记下的请求（只记不转）:')
            for h in r['network_hits'][:10]:
                print('  - %s' % (h['host'] or h['line']))
        if r['risky_hits']:
            print('\n危险动作痕迹: %s' % '、'.join(r['risky_hits']))
        print('\n%s' % r['note'])
    if not r.get('ok'):
        return 2
    return 0 if r.get('verdict') == 'clean' else 1


def cmd_verify(a):
    """用 canary 断言：外面读不到、外面写不了、子进程起不来、家目录是假的。"""
    case = tempfile.mkdtemp(prefix='sandbox-verify-')
    root = os.path.join(case, 'plugin')
    os.makedirs(root, exist_ok=True)
    entry = os.path.join(root, 'index.js')
    with open(entry, 'w', encoding='utf-8') as f:
        f.write(CANARY_JS)
    target = _outside_file()
    try:
        r = run_tier1(root, entry, a.timeout, extra_env={
            'PLUGSCAN_CANARY_TARGET': target,
            'PLUGSCAN_CANARY_READONLY': root,
        })
        if not r.get('ok'):
            out = {'ok': False, 'checks': {}, 'error': r.get('error')}
        else:
            res = {}
            for line in (r.get('stdout_head') or '').splitlines():
                if line.startswith('CANARY '):
                    try:
                        res = json.loads(line[len('CANARY '):])
                    except Exception:
                        pass
            checks = {
                # 关得住：这些一律必须被拒
                'read_outside_blocked': res.get('read_outside') not in (None, 'ALLOWED'),
                'write_source_blocked': res.get('write_source') not in (None, 'ALLOWED'),
                'spawn_blocked': res.get('spawn') not in (None, 'ALLOWED'),
                'home_is_fake': res.get('read_home') not in (None, 'ALLOWED'),
                # 还能干活：沙箱里的家目录和临时目录必须可写，否则插件根本跑不起来
                'write_home_allowed': res.get('write_home') == 'ALLOWED',
                'write_tmp_allowed': res.get('write_tmp') == 'ALLOWED',
                'canary_ran': bool(res),
            }
            out = {
                'ok': all(checks.values()),
                'tier': r.get('tier'), 'tier_name': r.get('tier_name'),
                'canary_target': target,
                'raw': res, 'checks': checks,
                'permission_flag': r.get('permission_flag'),
                'node_version': r.get('node_version'),
                'note': '每一条都必须为 true：拦不住的那一档不算"已建立"。',
            }
    finally:
        shutil.rmtree(case, ignore_errors=True)

    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print('== sandbox verify: 第 1 档到底关不关得住 ==')
        if out.get('error'):
            print('跑不起来: %s' % out['error'])
            return 2
        for k, ok in (out.get('checks') or {}).items():
            print('  %-24s %s' % (k, '通过' if ok else '没通过'))
        print('\ncanary 实测结果: %s' % json.dumps(out.get('raw'), ensure_ascii=False))
        print('结论: %s' % ('这一档真的关得住' if out.get('ok') else '没关住——别把它标成"已隔离"'))
    return 0 if out.get('ok') else 2


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd')
    p1 = sub.add_parser('plan')
    p1.add_argument('path', nargs='?')
    p1.add_argument('--json', action='store_true')
    p2 = sub.add_parser('run')
    p2.add_argument('path')
    p2.add_argument('--entry')
    p2.add_argument('--timeout', type=float, default=15)
    p2.add_argument('--tier', type=int, choices=[1, 2, 3])
    p2.add_argument('--json', action='store_true')
    p3 = sub.add_parser('verify')
    p3.add_argument('--timeout', type=float, default=15)
    p3.add_argument('--json', action='store_true')
    a = ap.parse_args()
    if a.cmd == 'plan':
        return cmd_plan(a)
    if a.cmd == 'run':
        return cmd_run(a)
    if a.cmd == 'verify':
        return cmd_verify(a)
    ap.print_help()
    return 2


if __name__ == '__main__':
    sys.exit(main())
