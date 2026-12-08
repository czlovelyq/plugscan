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
} catch (e) {
  log('guard.error', e && e.message);
}
