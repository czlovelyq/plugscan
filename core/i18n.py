# -*- coding: utf-8 -*-
"""i18n —— 两个语言的最小词表。默认按系统语言，可用 --lang 覆盖。"""

import os
import sys

ZH = {
    'header_static': '== 静态体检: %s ==',
    'header_scan': '== 插件体检: %s ==',
    'verdict': '结论',
    'clean': 'clean（没看到越轨动作）',
    'review': 'review（有几处说不清）',
    'suspicious': 'suspicious（跑起来会越界）',
    'critical': 'critical（装的时候就在干坏事）',
    'error': 'error（跑不起来）',
    'counts': '命中：%s',
    'advice_clean': '可以装。装完留意一下它有没有突然要权限。',
    'advice_review': '装上先别给权限；能问作者就问一句。',
    'advice_bad': '不要装。',
    's1': '静态',
    's2': '影子',
    'total': '总判',
    'findings': '静态发现（前几条）:',
    'denied': '被权限模型拒掉的访问：%d 次',
    'net': '它想连：%s',
    'footer_static': '（没命中任何规则。注意：静态扫描查不出运行时的行为。）',
    'footer_scan': '说明：第一关只看得到写出来的意图；第二关只跑一次入口、只跑 %ss。真要查延迟触发的行为，还得进隔离环境观察一段时间。',
    'why': '问题', 'fix': '处理',
    'not_run': '没跑（要 --deep）',
    'failed': '没跑成（%s）',
    'shadow_ok': '结论: %s   退出码=%s  耗时=%ss',
    'denied_hdr': '\n被权限模型拒掉的访问（说明它想碰外面）:',
    'net_hdr': '\n它想连的地址（预加载钩子记下的）:',
    'risky': '\n危险动作痕迹: %s',
    'err_hdr': '\n它自己的报错（前几行）:',
    'clean_tail': '\n（没看到越界动作。注意：只跑了一次入口、只跑了 %ss。）',
}

EN = {
    'header_static': '== static scan: %s ==',
    'header_scan': '== plugscan: %s ==',
    'verdict': 'verdict',
    'clean': 'clean (no out-of-bounds action seen)',
    'review': 'review (a few things unclear)',
    'suspicious': 'suspicious (crosses the line when run)',
    'critical': 'critical (does harm at install time)',
    'error': 'error (could not run)',
    'counts': 'hits: %s',
    'advice_clean': 'Fine to install. Keep an eye out for sudden permission requests.',
    'advice_review': 'Install only without granting privileges; ask the author if you can.',
    'advice_bad': 'Do not install.',
    's1': 'static',
    's2': 'shadow',
    'total': 'verdict',
    'findings': 'static findings (top few):',
    'denied': 'access denied by the permission model: %d',
    'net': 'it tried to reach: %s',
    'footer_static': '(no rule matched. Note: static scanning cannot see runtime behaviour.)',
    'footer_scan': 'Note: stage 1 only sees declared intent; stage 2 runs the entry point once, for %ss. Behaviours that fire later need an isolated environment and a longer watch.',
    'why': 'why', 'fix': 'fix',
    'not_run': 'skipped (use --deep)',
    'failed': 'failed (%s)',
    'shadow_ok': 'verdict: %s   exit=%s   %ss',
    'denied_hdr': '\naccess denied by the permission model (it wanted to reach outside):',
    'net_hdr': '\nendpoints it tried to reach (recorded by the preload hooks):',
    'risky': '\ndangerous traces: %s',
    'err_hdr': '\nits own errors (first lines):',
    'clean_tail': '\n(no out-of-bounds action seen. Note: one run only, %ss.)',
}

LABEL_EN = {
    '安装时自动执行': 'install-time script',
    '这个包提供命令行入口': 'package ships a CLI entry',
    '带了二进制文件': 'ships a binary',
    '带了可执行脚本': 'ships an executable script',
    '疑似外联地址': 'suspicious egress endpoint',
    '用了': 'uses',
    '引入了 child_process': 'requires child_process and spawns',
    '有一行长达': 'single line of',
    '疑似硬编码凭据': 'hardcoded credential',
    '越界动作': 'boundary action',
}


def pick_lang(argv=None):
    argv = argv if argv is not None else sys.argv
    for i, a in enumerate(argv):
        if a == '--lang' and i + 1 < len(argv):
            return 'en' if argv[i + 1].lower().startswith('en') else 'zh'
        if a.startswith('--lang='):
            v = a.split('=', 1)[1].lower()
            return 'en' if v.startswith('en') else 'zh'
    try:
        lang = os.environ.get('PLUGSCAN_LANG', '')
        if lang:
            return 'en' if lang.lower().startswith('en') else 'zh'
    except Exception:
        pass
    return 'en' if (os.name == 'nt' and 'en' == (os.environ.get('LANG') or '')[:2] and False) else 'zh'


class T:
    def __init__(self, lang=None):
        self.lang = lang or pick_lang()
        self.d = EN if self.lang == 'en' else ZH

    def __call__(self, key, *args):
        s = self.d.get(key, key)
        try:
            return s % args if args else s
        except Exception:
            return s

    def label(self, zh_label):
        if self.lang != 'en':
            return zh_label
        for k, v in LABEL_EN.items():
            if k in zh_label:
                return v
        return zh_label
