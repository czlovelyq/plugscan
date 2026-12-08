#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""plugscan —— 一条命令跑完前两关。

    第一关  plugcheck  静态体检（不执行任何东西）
    第二关  shadowrun  影子执行（Node 权限模型 + 预加载钩子 + 本地代理记录）

用法:
    python plugscan.py <目录> [--deep] [--timeout 10] [--json]

    --deep   第二关也跑（默认只跑第一关；第一关有 critical 时不会自动跑第二关）

退出码：0 = 两关都干净；1 = 有问题；2 = 跑不起来。
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable


def run(script, args):
    try:
        p = subprocess.run([PY, '-X', 'utf8', '-u', os.path.join(HERE, script)] + args,
                           capture_output=True, text=True, errors='ignore')
        return p.returncode, (p.stdout or '') + (p.stderr or '')
    except Exception as e:
        return 99, '[启动失败] %s' % e


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('path')
    ap.add_argument('--deep', action='store_true')
    ap.add_argument('--timeout', type=float, default=10)
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args()
    root = os.path.abspath(a.path)
    if not os.path.isdir(root):
        print(json.dumps({'ok': False, 'error': '目录不存在: ' + root}, ensure_ascii=False))
        return 2

    c1, out1 = run('plugcheck.py', [root, '--json'])
    try:
        r1 = json.loads(out1[out1.index('{'):])
    except Exception:
        r1 = {'ok': False, 'error': out1[:400]}

    r2 = None
    if a.deep:
        c2, out2 = run('shadowrun.py', [root, '--timeout', str(a.timeout), '--json'])
        try:
            r2 = json.loads(out2[out2.index('{'):])
        except Exception:
            r2 = {'ok': False, 'error': out2[:400]}

    verdict = (r1 or {}).get('verdict', 'error')
    if r2 and r2.get('ok'):
        if r2.get('verdict') == 'suspicious' and verdict in ('clean', 'review'):
            verdict = 'suspicious'

    if a.json:
        print(json.dumps({'ok': True, 'path': root, 'verdict': verdict,
                          'stage1_static': r1, 'stage2_shadow': r2}, ensure_ascii=False, indent=2))
    else:
        print('== plugscan: %s ==' % root)
        print('静态: %s   %s' % ((r1 or {}).get('verdict'), (r1 or {}).get('counts') or ''))
        if r2 is not None:
            if r2.get('ok'):
                print('影子: %s   退出码=%s 耗时=%ss' % (r2['verdict'], r2['exit_code'], r2['seconds']))
            else:
                print('影子: 没跑成（%s）' % r2.get('error'))
        else:
            print('影子: 没跑（要 --deep）')
        print('\n总判: %s' % verdict)

        items = ((r1 or {}).get('findings') or [])[:8]
        if items:
            print('\n静态发现（前几条）:')
            for it in items:
                print('  [%s] %s — %s' % (it['severity'], it['file'], it['why']))
        if r2 and r2.get('ok'):
            if r2.get('denied'):
                print('\n影子: 被权限拒掉的访问 %d 次' % len(r2['denied']))
            if r2.get('net_observed'):
                print('影子: 它想连 %s' % ' / '.join(r2['net_observed'][:5]))
        print('\n说明：第一关只看得到写出来的意图；第二关只跑一次入口、只跑 %ss。'
              '真要查延迟触发的行为，还得进隔离环境观察一段时间。' % a.timeout)

    return 0 if verdict in ('clean',) else 1


if __name__ == '__main__':
    sys.exit(main())
