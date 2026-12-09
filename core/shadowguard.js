// shadowguard.js —— 由 shadowrun.py 通过 --require 预加载。
// 只做"记录"：DNS 解析、TCP 连接、http(s) 请求的目标都写进一个日志文件。
// 它能被同进程代码绕过（删掉 hook 就行），所以它是观测，不是隔离。
const fs = require('fs');
const path = process.env.SHADOW_LOG || '';
function log(kind, info) {
  if (!path) return;
  try { fs.appendFileSync(path, JSON.stringify({ kind: kind, at: Date.now(), info: String(info).slice(0, 300) }) + '\n'); } catch (e) {}
}
try {
  const dns = require('dns');
  const ol = dns.lookup;
  dns.lookup = function (host, opts, cb) {
    log('dns.lookup', host);
    return ol.apply(this, arguments);
  };
  const net = require('net');
  const oc = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function (opts) {
    try {
      if (typeof opts === 'object' && opts) log('tcp.connect', (opts.host || opts.path || '') + ':' + (opts.port || ''));
      else if (typeof opts === 'number' || typeof opts === 'string') log('tcp.connect', String(opts));
    } catch (e) {}
    return oc.apply(this, arguments);
  };
  const http = require('http');
  const https = require('https');
  for (const mod of [http, https]) {
    const req = mod.request;
    mod.request = function () {
      try {
        const a = arguments[0];
        const target = typeof a === 'string' ? a : (a && (a.href || (a.hostname || a.host || '') + (a.path || '')));
        log('http.request', target || '?');
      } catch (e) {}
      return req.apply(this, arguments);
    };
  }
  if (typeof fetch === 'function') {
    const of = globalThis.fetch;
    globalThis.fetch = function (u) {
      log('fetch', typeof u === 'string' ? u : (u && u.url) || '?');
      return of.apply(this, arguments);
    };
  }
  // 文件访问也记一笔：沙箱里"读了个空家目录"不会报错，只靠被拒信号看不到它想摸什么。
  // 只在真去读/开的时候记，且去重 + 封顶，别把日志写爆。
  try {
    const seen = new Set();
    function logPath(kind, p) {
      try {
        if (!p || typeof p !== 'string') return;
        if (seen.has(p) || seen.size >= 400) return;
        seen.add(p);
      } catch (e) { return; }
      log(kind, p);
    }
    function wrap(obj, name, kind) {
      if (!obj) return;
      const orig = obj[name];
      if (typeof orig !== 'function') return;
      obj[name] = function (p) {
        try { logPath(kind, typeof p === 'string' ? p : (p && p.path) || ''); } catch (e) {}
        return orig.apply(this, arguments);
      };
    }
    wrap(fs, 'readFileSync', 'fs.readFileSync');
    wrap(fs, 'openSync', 'fs.openSync');
    wrap(fs, 'readFile', 'fs.readFile');
    wrap(fs, 'open', 'fs.open');
    if (fs.promises) {
      wrap(fs.promises, 'readFile', 'fs.promises.readFile');
      wrap(fs.promises, 'open', 'fs.promises.open');
    }
  } catch (e) {
    log('guard.fs.error', e && e.message);
  }
} catch (e) {
  log('guard.error', e && e.message);
}
