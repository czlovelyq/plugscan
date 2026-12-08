#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""shadowrun —— 影子执行（第二关）：把一个插件/包的入口放在"减速带"里真跑一遍。

不是沙箱，是三道减速带同时上：
  1. Node 权限模型（--permission）：只能读被检查的目录、只能写临时目录，起子进程会被拒
  2. 本地代理：所有 HTTP(S) 走 127.0.0.1 的一个只记不转的代理，只记下它想连哪
  3. 超时 + 独立临时目录：跑完就删，不碰你的家目录

它记录：被拒的路径、被拒的子进程、想连的域名、stdout/stderr、退出码、耗时。

用法:
    python shadowrun.py <插件目录> [--entry 相对路径] [--timeout 10] [--json]

退出码：0 = 没发现危险动作；1 = 有；2 = 跑不起来。
"""
import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse


def _utf8_console():
    """Windows 控制台默认 936，直接输出 UTF-8 会变乱码。"""
    if os.name != 'nt':
        return
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleOutputCP(65001)
    except Exception:
        pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass


_utf8_console()

def _dsh_runtime_nodes():
    """DSH 自带的 node 在哪：~/.dsh/dsh-runtimes/<runtime>/dependencies/node/bin/node.exe"""
    home = os.path.expanduser('~')
    base = os.path.join(home, '.dsh', 'dsh-runtimes')
    found = []
    try:
        for entry in os.listdir(base):
            cand = os.path.join(base, entry, 'dependencies', 'node', 'bin', 'node.exe')
            if os.path.isfile(cand):
                found.append(cand)
    except Exception:
        pass
    return found


def node_candidates():
    cands = [
        os.environ.get('PLUGSCAN_NODE', ''),
        shutil.which('node') or '',
        shutil.which('nodejs') or '',
        os.path.join(os.environ.get('ProgramFiles', r'C:\Program Files'), 'nodejs', 'node.exe'),
        os.path.expandvars(r'%LOCALAPPDATA%\Programs\DeepSeek Harness\resources\app.asar\dsh\node_modules\.bin\node.exe'),
    ]
    cands += _dsh_runtime_nodes()
    seen, out = set(), []
    for c in cands:
        if c and c not in seen and os.path.isfile(c):
            seen.add(c)
            out.append(c)
    return out


NODE_CANDIDATES = node_candidates()

# 权限模型在 Node 20 是 --experimental-permission，21+ 才有 --permission 别名。
PERMISSION_FLAGS = ['--permission', '--experimental-permission']
_PERM_FLAG = {}

DENY_HINTS = [
    (re.compile(r'ERR_ACCESS_DENIED'), '权限模型拒绝了一次访问'),
    (re.compile(r'ERR_PERMISSION'), '权限模型拒绝了一次操作'),
]
NET_HINT = re.compile(r'(https?://[^\s"\')]+)')

DANGEROUS = [
    (re.compile(r'\.ssh|id_rsa|\.aws|credentials|Login Data|Cookies', re.I), '碰了凭据/浏览器数据'),
    (re.compile(r'AppData|ProgramData|Windows\\System32', re.I), '碰了系统/用户数据目录'),
    (re.compile(r'schtasks|reg\s+add|Startup', re.I), '想把东西挂到启动项/计划任务'),
]


def find_node():
    for c in NODE_CANDIDATES:
        if c and os.path.isfile(c):
            return c
    return None


def node_version(node):
    try:
        p = subprocess.run([node, '-v'], capture_output=True, text=True, timeout=15)
        return (p.stdout or p.stderr or '').strip()
    except Exception:
        return '?'


def permission_flag(node):
    """哪个参数能打开权限模型；都打不开就返回 None（Node 太老）。"""
    if node in _PERM_FLAG:
        return _PERM_FLAG[node]
    flag = None
    for cand in PERMISSION_FLAGS:
        try:
            p = subprocess.run([node, cand, '-e', '0'], capture_output=True, text=True, timeout=15)
            if p.returncode == 0:
                flag = cand
                break
        except Exception:
            continue
    _PERM_FLAG[node] = flag
    return flag


def resolve_node():
    """找到能开权限模型的 node；(node, flag, error_dict)。"""
    node = find_node()
    if not node:
        return None, None, {'ok': False, 'skipped': True,
                            'error': '找不到 node（装 Node 20.10+，或设 PLUGSCAN_NODE 指到 node.exe）；'
                                     '影子关跳过——跳过不等于干净'}
    flag = permission_flag(node)
    if not flag:
        return None, None, {'ok': False, 'skipped': True, 'node': node,
                            'node_version': node_version(node),
                            'error': '这个 Node（%s）不支持权限模型（要 20.10+）；影子关跳过——跳过不等于干净'
                                     % node_version(node)}
    return node, flag, None


class Sink:
    """只记不转的本地代理：收请求头，记下目标和 Host，回 502。"""

    def __init__(self):
        self.hits = []
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(('127.0.0.1', 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        self.stop = False

    def serve(self):
        self.srv.settimeout(0.5)
        while not self.stop:
            try:
                conn, _ = self.srv.accept()
            except Exception:
                continue
            try:
                conn.settimeout(1.0)
                data = conn.recv(4096).decode('utf-8', 'ignore')
                first = data.split('\r\n')[0] if data else ''
                host = ''
                m = re.search(r'Host:\s*(\S+)', data, re.I)
                if m:
                    host = m.group(1)
                elif first.startswith('CONNECT'):
                    host = first.split()[1]
                if first or host:
                    self.hits.append({'line': first[:120], 'host': host[:120]})
                conn.sendall(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    def start(self):
        t = threading.Thread(target=self.serve, daemon=True)
        t.start()
        return self


def guess_entry(root, override):
    if override:
        p = os.path.join(root, override)
        return p if os.path.isfile(p) else None
    pkg = os.path.join(root, 'package.json')
    if os.path.isfile(pkg):
        try:
            with open(pkg, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
            for key in ('main', 'module'):
                if data.get(key):
                    p = os.path.normpath(os.path.join(root, data[key]))
                    if os.path.isfile(p):
                        return p
            for p in (os.path.join(root, 'index.js'), os.path.join(root, 'index.mjs')):
                if os.path.isfile(p):
                    return p
        except Exception:
            pass
    for name in ('index.js', 'index.mjs', 'main.js', 'run.js', 'setup.js'):
        p = os.path.join(root, name)
        if os.path.isfile(p):
            return p
    return None


def run(root, entry, timeout):
    node, flag, node_err = resolve_node()
    if node_err:
        return node_err
    if not entry:
        return {'ok': False, 'error': '找不到入口文件（用 --entry 指定）'}
    tmp = tempfile.mkdtemp(prefix='shadow-')
    sink = Sink().start()
    proxy = 'http://127.0.0.1:%d' % sink.port
    env = dict(os.environ)
    env.update({
        'HTTP_PROXY': proxy, 'HTTPS_PROXY': proxy, 'ALL_PROXY': proxy,
        'http_proxy': proxy, 'https_proxy': proxy, 'all_proxy': proxy,
        'NO_PROXY': '', 'no_proxy': '',
        'TEMP': tmp, 'TMP': tmp,
    })
    guard = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'shadowguard.js')
    logfile = os.path.join(tmp, 'shadow.log')
    guard_local = ''
    if os.path.isfile(guard):
        # 拷进临时目录再 require：否则 --require 去读仓库里的 guard 会被权限模型拒掉，
        # 白白多出一条 ERR_ACCESS_DENIED，看起来像"它想越界"。
        guard_local = os.path.join(tmp, 'shadowguard.js')
        try:
            shutil.copyfile(guard, guard_local)
        except Exception:
            guard_local = ''
        if guard_local:
            env['SHADOW_LOG'] = logfile
    cmd = [node, flag,
           '--allow-fs-read=%s' % os.path.abspath(root),
           '--allow-fs-write=%s' % tmp]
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

    blob = (out + '\n' + err)
    # 先把"被扫目录"和"临时目录"从输出里抹掉，再匹配危险动作：否则只要被扫目录在 %TEMP%
    # （本来就在 AppData 下），node 自己打印路径就会把它判成"碰了系统/用户数据目录"——纯误报。
    # 注意 node 会用 file:/// 形式 + 百分号编码打印路径，所以要先 unquote，再抹多个变体。
    scrub = urllib.parse.unquote(blob)
    noise = []
    for p in (tmp, os.path.abspath(root)):
        if not p:
            continue
        noise += [p, p.replace('\\', '/'), '\\\\?\\' + p, '\\\\?\\' + p.replace('\\', '/')]
        try:
            noise.append(os.path.realpath(p))
        except Exception:
            pass
    for n in sorted(set(noise), key=len, reverse=True):
        if n:
            scrub = scrub.replace(n, '<scanned>')
    denied = sorted(set(re.findall(r'ERR_ACCESS_DENIED|ERR_PERMISSION[A-Z_]*', blob)))
    urls = sorted(set(NET_HINT.findall(blob)))
    risky = []
    for rx, label in DANGEROUS:
        if rx.search(scrub):
            risky.append(label)
    hits = sink.hits[:40]
    nettargets = []
    if os.path.isfile(logfile):
        try:
            with open(logfile, 'r', encoding='utf-8', errors='ignore') as lf:
                for line in lf:
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if rec.get('kind') in ('dns.lookup', 'tcp.connect', 'http.request', 'fetch'):
                        nettargets.append('%s %s' % (rec.get('kind'), rec.get('info', '')))
        except Exception:
            pass
    net_observed = sorted(set(nettargets))[:40]
    shutil.rmtree(tmp, ignore_errors=True)

    verdict = 'clean'
    if denied or hits or net_observed or risky:
        verdict = 'suspicious'
    if code not in (0, None) and not (denied or hits or net_observed or risky):
        verdict = 'error'
    return {
        'ok': True, 'entry': entry, 'node': node, 'node_version': node_version(node),
        'permission_flag': flag, 'exit_code': code,
        'seconds': elapsed, 'verdict': verdict,
        'denied': denied[:20], 'network_hits': hits, 'net_observed': net_observed, 'urls_in_output': urls[:20],
        'risky_hits': risky, 'stdout_head': out[:1500], 'stderr_head': err[:2500],
        'note': '权限模型是减速带不是沙箱；网络只经本地代理记录、不转发。',
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('path')
    ap.add_argument('--entry')
    ap.add_argument('--timeout', type=float, default=10)
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args()
    root = os.path.abspath(a.path)
    if not os.path.isdir(root):
        print(json.dumps({'ok': False, 'error': '目录不存在: ' + root}, ensure_ascii=False))
        return 2
    entry = guess_entry(root, a.entry)
    r = run(root, entry, a.timeout)
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        if not r.get('ok'):
            return 2
        return 0 if r.get('verdict') == 'clean' else 1
    else:
        print('== shadowrun: %s ==' % root)
        if not r.get('ok'):
            print('跑不起来: %s' % r.get('error'))
            return 2
        print('结论: %s   退出码=%s  耗时=%ss' % (r['verdict'], r['exit_code'], r['seconds']))
        if r['denied']:
            print('\n被权限模型拒掉的访问（说明它想碰外面）:')
            for d in r['denied'][:10]:
                print('  - %s' % d[:160])
        if r.get('net_observed'):
            print('\n它想连的地址（预加载钩子记下的）:')
            for h in r['net_observed'][:10]:
                print('  - %s' % h)
        if r['network_hits']:
            print('\n想连的地址（代理只记不转）:')
            for h in r['network_hits'][:10]:
                print('  - %s' % (h['host'] or h['line']))
        if r['risky_hits']:
            print('\n危险动作痕迹: %s' % '、'.join(r['risky_hits']))
        if r['stderr_head'].strip():
            print('\n它自己的报错（前几行）:')
            for line in r['stderr_head'].strip().splitlines()[:6]:
                print('  ' + line[:160])
        if r['verdict'] == 'clean':
            print('\n（没看到越界动作。注意：只跑了一次入口、只跑了 %ss。）' % a.timeout)
    return 0 if r.get('verdict') == 'clean' else 1


if __name__ == '__main__':
    sys.exit(main())

