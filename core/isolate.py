#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""isolate —— 探测这台机器能做哪一档隔离，并列出来让用户选。

三档：
  1  受限执行      零配置（Node 权限模型 + 限时 + 断网 + 独立临时目录）
  2  Sandboxie     一键装，能关任何 Windows 程序
  3  系统级隔离    Windows Sandbox（专业版/企业版）/ WSL+Docker

用法:
    python isolate.py            # 只探测 + 列选项
    python isolate.py --pick 1   # 选一档，存下来
    python isolate.py --json
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

CFG = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'isolation.json')


def run(cmd, timeout=8):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors='ignore')
        return p.returncode, (p.stdout or '') + (p.stderr or '')
    except Exception as e:
        return 99, str(e)


def detect():
    info = {}
    # 系统版本
    code, out = run(['powershell', '-NoProfile', '-Command',
                     "(Get-CimInstance Win32_OperatingSystem).Caption"])
    info['os'] = out.strip() if code == 0 else '未知'
    info['edition_home'] = ('Home' in info['os']) or ('家庭版' in info['os'])

    # Windows Sandbox（专业版才有；看 exe 是否存在，不需要管理员）
    sb_exe = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'WindowsSandbox.exe')
    info['windows_sandbox'] = os.path.isfile(sb_exe)

    # Sandboxie
    sbx = shutil.which('Sandboxie-Start.exe') or shutil.which('Start.exe')
    if not sbx:
        for base in (os.environ.get('ProgramFiles', r'C:\Program Files'),
                     os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)')):
            cand = os.path.join(base, 'Sandboxie-Plus')
            if os.path.isdir(cand):
                sbx = cand
                break
    info['sandboxie'] = bool(sbx)
    info['sandboxie_path'] = sbx or ''

    # WSL / Docker
    info['wsl'] = bool(shutil.which('wsl'))
    info['docker'] = bool(shutil.which('docker'))

    # Node（第 1 档要用）
    node = shutil.which('node')
    if not node:
        for cand in (
            os.path.expandvars(r'%USERPROFILE%\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe'),
            os.path.expandvars(r'%LOCALAPPDATA%\Programs\DeepSeek Harness\resources\app.asar\dsh\node_modules\.bin\node.exe'),
            r'D:\deepseek\resources\app.asar\dsh\node_modules\.bin\node.exe',
        ):
            if os.path.isfile(cand):
                node = cand
                break
    info['node'] = node
    return info


def options(info):
    opts = []
    opts.append({
        'id': 1, 'name': '受限执行（零配置）',
        'available': bool(info.get('node')),
        'needs': '什么也不用装',
        'what': '只能读被查目录、只能写临时目录、起子进程被拒、超时即停',
        'covers': 'JS/TS 插件（AI 插件生态的主体）',
        'limit': '只对 Node 有效；被限权的程序可能直接崩，看起来干净——那是假阴性',
        'recommend': True,
    })
    opts.append({
        'id': 2, 'name': 'Sandboxie（一键装）',
        'available': bool(info.get('sandboxie')),
        'needs': '安装 Sandboxie-Plus（免费、开源、家庭版可用）',
        'what': '把进程关进盒子，文件/注册表写入被隔离、可回滚',
        'covers': '任何 Windows 程序，包括 exe 和安装器',
        'limit': '要用户主动右键，不自动；带驱动或服务的程序在里面跑不起来',
        'recommend': not info.get('windows_sandbox') and not info.get('sandboxie'),
    })
    sys3_ok = bool(info.get('windows_sandbox')) or (bool(info.get('wsl')) and bool(info.get('docker')))
    why3 = ''
    if not sys3_ok:
        if info.get('edition_home'):
            why3 = 'Windows Sandbox 需要专业版/企业版；WSL+Docker 两条都没齐'
        else:
            why3 = '没找到 Windows Sandbox，也没有可用的 WSL+Docker'
    opts.append({
        'id': 3, 'name': '系统级隔离（Windows Sandbox / WSL+Docker）',
        'available': sys3_ok,
        'needs': 'Windows 专业版且启用沙盒，或装 WSL2 + Docker',
        'what': '整机级隔离，关掉即销毁，能随便抓包看进程',
        'covers': '任何东西，包括二进制样本',
        'limit': '要管理员、要占空间；家庭版默认没有',
        'why_not': why3,
        'recommend': sys3_ok,
    })
    return opts


def load_choice():
    try:
        with open(CFG, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def save_choice(d):
    with open(CFG, 'w', encoding='utf-8') as f:
        json.dump(d, f, ensure_ascii=False, indent=2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--pick', type=int, choices=[1, 2, 3])
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args()
    info = detect()
    opts = options(info)
    chosen = load_choice()

    if a.pick:
        o = [x for x in opts if x['id'] == a.pick][0]
        if not o['available']:
            print('第 %d 档在这台机器上用不了：%s' % (a.pick, o.get('why_not') or o['needs']))
            return 2
        save_choice({'pick': a.pick, 'name': o['name'], 'at': info.get('os')})
        print('已选：第 %d 档 %s（记在本目录的 isolation.json）' % (a.pick, o['name']))
        return 0

    if a.json:
        print(json.dumps({'env': info, 'options': opts, 'chosen': chosen}, ensure_ascii=False, indent=2))
        return 0

    print('== 这台机器能用哪几档隔离 ==')
    print('系统: %s' % info['os'])
    for o in opts:
        mark = '可用' if o['available'] else '不可用'
        rec = '  ← 推荐' if o['recommend'] and o['available'] else ''
        print('\n[%d] %s   %s%s' % (o['id'], o['name'], mark, rec))
        print('    要什么: %s' % o['needs'])
        print('    能防什么: %s' % o['what'])
        print('    覆盖: %s' % o['covers'])
        print('    局限: %s' % o['limit'])
        if not o['available'] and o.get('why_not'):
            print('    为什么不可用: %s' % o['why_not'])
    if chosen.get('pick'):
        print('\n上次选的: 第 %s 档 %s' % (chosen['pick'], chosen.get('name', '')))
    print('\n用法: python isolate.py --pick <1|2|3>')
    return 0


if __name__ == '__main__':
    sys.exit(main())
