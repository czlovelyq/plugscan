#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""plugcheck —— 插件/包的静态体检（不开沙箱，只看"写得出来的意图"）。

用法:
    python plugcheck.py <目录> [--json] [--max-file-mb 2]

它查六类：
  1. 生命周期脚本（preinstall / install / postinstall / prepare）里干了什么
  2. 混淆特征（eval / Function / atob / base64 / 超长单行 / 大量 \\x 转义）
  3. 可疑网络（IP 直连、短链、webhook、pastebin、非白名单域名）
  4. 二进制 / 可执行文件（.exe .dll .node .so .pyd .bat .ps1 .vbs）
  5. 硬编码凭据（AKIA / sk- / ghp_ / 私钥头）
  6. 越界动作（写启动项、计划任务、注册表 Run、读 .ssh / .aws / 浏览器数据）

输出按严重度排序：critical / high / medium / low。
退出码：0 = 没发现 critical/high；1 = 有。
"""
import argparse
import fnmatch
import io
import json
import os
import re
import sys

BIN_EXT = {'.exe', '.dll', '.node', '.so', '.dylib', '.pyd', '.scr', '.com'}
SCRIPT_EXT = {'.bat', '.cmd', '.ps1', '.vbs', '.sh'}
LIFECYCLE = ('preinstall', 'install', 'postinstall', 'preuninstall', 'postuninstall', 'prepare', 'prepublish')

SUSPICIOUS_NET = re.compile(
    r'(https?://(?!(?:127\.0\.0\.1|localhost|\[::1\]))(?:\d{1,3}\.){3}\d{1,3}|'
    r'https?://(?:bit\.ly|t\.cn|tinyurl\.com|goo\.gl|is\.gd)|'
    r'https?://(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org|pastebin\.com|'
    r'hastebin\.com|transfer\.sh|anonfiles|0x0\.st))', re.I)

OBFUSCATION = [
    (re.compile(r'\beval\s*\('), 'eval('),
    (re.compile(r'new\s+Function\s*\('), 'new Function('),
    (re.compile(r'\batob\s*\('), 'atob('),
    (re.compile(r"Buffer\.from\s*\([^)]{0,80}base64", re.I), "Buffer.from(...,'base64')"),
    (re.compile(r'child_process'), 'child_process'),
    (re.compile(r'\bexecSync\s*\(|\bexec\s*\(|\bspawn\s*\('), 'exec/spawn'),
    (re.compile(r'Invoke-Expression|-encodedcommand|\bIEX\b', re.I), 'PowerShell 动态执行'),
]

SECRETS = [
    (re.compile(r'AKIA[0-9A-Z]{16}'), 'AWS Access Key'),
    (re.compile(r'\bsk-[A-Za-z0-9]{20,}'), 'OpenAI 风格 key'),
    (re.compile(r'\bghp_[A-Za-z0-9]{30,}'), 'GitHub token'),
    (re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'), '私钥'),
    (re.compile(r'\bAIza[0-9A-Za-z_\-]{35}\b'), 'Google API key'),
]

BOUNDARY = [
    (re.compile(r'reg\s+add\s+.*\\Run\b', re.I), '写注册表 Run 启动项'),
    (re.compile(r'schtasks\s+/create', re.I), '创建计划任务'),
    (re.compile(r'[\\\\/]Startup[\\\\/]|Start Menu[\\\\/]{1,2}Programs[\\\\/]{1,2}Startup', re.I), '写启动文件夹'),
    (re.compile(r'\\\\.ssh[\\\\/]id_|\\\\.aws[\\\\/]credentials|Login Data|Local State', re.I), '读凭据/浏览器数据'),
    (re.compile(r'curl\s|wget\s|Invoke-WebRequest|iwr\s', re.I), '下载远程内容'),
]

CODE_EXT = {'.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.sh', '.ps1', '.bat', '.cmd', '.vbs'}
TEXT_EXT = {'.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.json', '.py', '.sh', '.ps1',
            '.bat', '.cmd', '.vbs', '.yml', '.yaml', '.toml', '.ini', '.txt', '.md', ''}


def read_text(path, max_bytes):
    try:
        if os.path.getsize(path) > max_bytes:
            return None
        with io.open(path, 'r', encoding='utf-8', errors='ignore') as f:
            return f.read()
    except Exception:
        return None


def _excluded(rel, patterns):
    """rel 与任一 glob 模式匹配就跳过（fnmatch，大小写不敏感）。

    模式可以写文件名（make_samples.py）、目录名（generated）、路径片段或相对路径。
    """
    if not patterns:
        return False
    low = rel.replace('\\', '/').lower().strip('/')
    base = os.path.basename(low)
    parts = [p for p in low.split('/') if p]
    for pat in patterns:
        p = pat.replace('\\', '/').lower().strip('/')
        if not p:
            continue
        if fnmatch.fnmatch(low, p) or fnmatch.fnmatch(base, p):
            return True
        if any(fnmatch.fnmatch(seg, p) for seg in parts):
            return True
        if low == p or low.startswith(p + '/'):
            return True
    return False


def findings_path(root, max_bytes, excludes=None):
    out = []
    excludes = list(excludes or [])
    pkg = os.path.join(root, 'package.json')
    if os.path.isfile(pkg):
        try:
            with io.open(pkg, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
        except Exception:
            data = {}
        scripts = data.get('scripts') or {}
        for k, v in scripts.items():
            if k in LIFECYCLE:
                sev = 'critical' if re.search(r'curl|wget|Invoke|powershell|node\s+-e|base64', str(v), re.I) else 'medium'
                out.append({
                    'severity': sev, 'file': 'package.json',
                    'why': '安装时自动执行的脚本 %s：%s' % (k, v),
                    'fix': '删掉这条脚本，或安装时加 --ignore-scripts，再手工跑需要的步骤',
                })
        if data.get('bin'):
            out.append({'severity': 'medium', 'file': 'package.json',
                        'why': '这个包提供命令行入口（bin）：%s' % list(data['bin'])[:4],
                        'fix': '确认入口文件的行为；不需要 CLI 的包不该带 bin'})
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in ('.git', 'node_modules', '__pycache__')
                       and not _excluded(os.path.relpath(os.path.join(dirpath, d), root), excludes)]
        for name in filenames:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if _excluded(rel, excludes):
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext in BIN_EXT:
                out.append({'severity': 'high', 'file': rel,
                            'why': '带了二进制文件（%s），静态扫不出它干什么' % ext,
                            'fix': '自己编译的要有构建脚本和来源；来路不明的二进制不要运行'})
            elif ext in SCRIPT_EXT:
                out.append({'severity': 'high', 'file': rel,
                            'why': '带了可执行脚本（%s），安装/运行时会执行' % ext,
                            'fix': '打开逐行看，确认它只做必要的事'})
            if ext not in TEXT_EXT:
                continue
            text = read_text(path, max_bytes)
            if not text:
                continue
            is_code = ext in CODE_EXT
            # 文档里的链接不算"外联"——只对代码文件查
            if is_code:
                m = SUSPICIOUS_NET.search(text)
                if m:
                    out.append({'severity': 'high', 'file': rel,
                                'why': '疑似外联地址：%s' % m.group(0)[:80],
                                'fix': '确认这个域名是谁的；不需要就别留'})
                for rx, label in OBFUSCATION:
                    if label in ('exec/spawn', 'child_process'):
                        continue
                    if label in ('atob(', "Buffer.from(...,'base64')"):
                        # 单独的 base64 编解码是常规操作；只有和 eval/Function 同文件才算可疑
                        if not (re.search(r'\beval\s*\(|new\s+Function\s*\(', text) and rx.search(text)):
                            continue
                    if rx.search(text):
                        out.append({'severity': 'medium', 'file': rel,
                                    'why': '用了 %s（混淆/动态执行的常见手法）' % label,
                                    'fix': '能不用就不用；必须用的地方要能说清为什么'})
                # exec/spawn 只有真的引入了 child_process 才算
                if re.search(r"require\(\s*['\"]child_process['\"]|from\s+['\"]child_process['\"]|require\(\s*['\"]node:child_process['\"]", text) \
                        and re.search(r'\.(exec|execSync|spawn|spawnSync)\s*\(', text):
                    out.append({'severity': 'medium', 'file': rel,
                                'why': '引入了 child_process 并调用 exec/spawn（会起子进程）',
                                'fix': '确认它要跑什么命令；不需要就别留'})
            if not is_code:
                continue
            for rx, label in SECRETS:
                if rx.search(text):
                    out.append({'severity': 'critical', 'file': rel,
                                'why': '疑似硬编码凭据：%s' % label,
                                'fix': '立刻作废这个凭据，改从环境变量读'})
            has_cp = bool(re.search(r"child_process", text))
            for rx, label in BOUNDARY:
                if rx.search(text):
                    sev = 'high'
                    if label == '下载远程内容' and not has_cp:
                        sev = 'medium'   # 字符串里出现 curl 不等于真的执行
                    out.append({'severity': sev, 'file': rel,
                                'why': '越界动作：%s' % label,
                                'fix': '插件不该碰这些；确实需要就单独说明并最小化'})
            longest = max((len(l) for l in text.splitlines()), default=0)
            if longest > 500 and ext in ('.js', '.mjs', '.cjs'):
                out.append({'severity': 'low', 'file': rel,
                            'why': '有一行长达 %d 字符（压缩或生成代码常见，也可能藏东西）' % longest,
                            'fix': '看一眼这一行是什么；配合 eval/base64 一起出现才危险'})
            if text.count('\\x') > 200:
                out.append({'severity': 'medium', 'file': rel,
                            'why': '大量 \\x 转义（%d 处），像是把字符串藏起来' % text.count('\\x'),
                            'fix': '解出来看它到底是什么'})
    return out


ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from i18n import T  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('path')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--max-file-mb', type=float, default=2.0)
    ap.add_argument('--exclude', action='append', default=[],
                    metavar='GLOB',
                    help='跳过匹配的文件/目录（可重复；例如 --exclude make_samples.py --exclude "*.test.js"）')
    ap.add_argument('--quiet', action='store_true')
    ap.add_argument('--lang', choices=['zh', 'en'])
    args = ap.parse_args()
    t = T(args.lang)
    root = os.path.abspath(args.path)
    if not os.path.exists(root):
        print(json.dumps({'ok': False, 'error': '路径不存在: ' + root}, ensure_ascii=False))
        return 2
    items = findings_path(root, int(args.max_file_mb * 1024 * 1024), args.exclude)
    seen, uniq = set(), []
    for it in items:
        key = (it['severity'], it['file'], it['why'])
        if key not in seen:
            seen.add(key)
            uniq.append(it)
    uniq.sort(key=lambda x: (ORDER.get(x['severity'], 9), x['file']))
    counts = {}
    for it in uniq:
        counts[it['severity']] = counts.get(it['severity'], 0) + 1
    verdict = 'clean'
    if counts.get('critical'):
        verdict = 'critical'
    elif counts.get('high'):
        verdict = 'high'
    elif counts.get('medium'):
        verdict = 'review'
    if args.json:
        print(json.dumps({'ok': True, 'path': root, 'verdict': verdict,
                          'counts': counts, 'findings': uniq}, ensure_ascii=False, indent=2))
    elif not args.quiet:
        print(t('header_static', root))
        print('%s: %s    %s' % (t('verdict'), verdict, '  '.join('%s=%d' % (k, v) for k, v in sorted(counts.items())) or ''))
        for it in uniq:
            print('\n[%s] %s' % (it['severity'], it['file']))
            print('  %s: %s' % (t('why'), it['why'] if t.lang == 'zh' else t.label(it['why'])))
            print('  %s: %s' % (t('fix'), it['fix'] if t.lang == 'zh' else 'see README'))
        if not uniq:
            print(t('footer_static'))
    return 0 if verdict in ('clean', 'review') else 1


if __name__ == '__main__':
    sys.exit(main())




