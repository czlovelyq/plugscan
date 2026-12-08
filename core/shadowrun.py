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

NODE = os.path.expandvars(r'%LOCALAPPDATA%\Programs\DeepSeek Harness\resources\app.asar\dsh\node_modules\.bin\node.exe')
NODE_CANDIDATES = [
    NODE,
    r'C:\Users\浮梦\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe',
    shutil.which('node') or '',
]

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
    node = find_node()
    if not node:
        return {'ok': False, 'error': '找不到 node.exe'}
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
    if os.path.isfile(guard):
        env['SHADOW_LOG'] = logfile
    cmd = [node, '--permission',
           '--allow-fs-read=%s' % os.path.abspath(root),
           '--allow-fs-write=%s' % tmp]
    if os.path.isfile(guard):
        cmd.append('--require=%s' % guard)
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
    denied = sorted(set(re.findall(r'ERR_ACCESS_DENIED|ERR_PERMISSION[A-Z_]*', blob)))
    urls = sorted(set(NET_HINT.findall(blob)))
    risky = []
    for rx, label in DANGEROUS:
        if rx.search(blob):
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
        'ok': True, 'entry': entry, 'node': node, 'exit_code': code,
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

