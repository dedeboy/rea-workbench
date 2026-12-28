function lineOf(text, idx) {
  let line = 1;
  for (let i = 0; i < idx && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

function snippetAt(text, idx, len = 110) {
  const start = text.lastIndexOf('\n', idx) + 1;
  let end = text.indexOf('\n', idx);
  if (end < 0) end = text.length;
  let s = text.slice(start, end).trim();
  if (s.length > len) s = s.slice(0, len - 1) + '…';
  return s;
}

const SECRET_NAME_RE = /([A-Za-z_$][\w$]*(?:key|token|secret|password|passwd|pwd|auth|credential|session)[\w$]*)\s*[:=]\s*['"`]([^'"`]{6,})['"`]/gi;
const SECRET_INLINE_RE = /(sk[_-](?:live[_-]|test[_-])?[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})/g;
const URL_RE = /(?:https?|wss?):\/\/[^\s'"`<>)\]}]+/g;
const ROUTE_RE = /\b(?:app|router|server|api)\.(get|post|put|delete|patch|use|all)\(\s*['"`]([^'"`]+)['"`]/g;
const IPC_MAIN_RE = /\bipcMain\.(handle|handleOnce|on|once)\(\s*['"`]([^'"`]+)['"`]/g;
const IPC_RENDERER_RE = /\bipcRenderer\.(invoke|send|sendSync|on|once)\(\s*['"`]([^'"`]+)['"`]/g;
const BRIDGE_RE = /\bcontextBridge\.exposeInMainWorld\(\s*['"`]([^'"`]+)['"`]/g;
const ENV_RE = /process\.env\.([A-Z0-9_]+)|process\.env\[\s*['"]([A-Z0-9_]+)['"]\s*\]/g;

function classifyLineSev(s) {
  if (/eval|Function|child_process|exec|spawn/i.test(s)) return 'high';
  if (/innerHTML|outerHTML|document\.write|atob|base64|vm\.run|dangerouslySetInnerHTML/i.test(s)) return 'medium';
  return 'low';
}

export function analyzeJavaScript(text, opts = {}) {
  const source = opts.source || null;
  const lines = text.split('\n');
  const imports = [], exportsList = [], ipc = [], routes = [], endpoints = [], secrets = [], sinks = [], envVars = [], base64 = [], functions = [];
  const seen = new Set();
  const add = (arr, key, item) => {
    const k = key + '|' + (item.line || '');
    if (seen.has(k)) return;
    seen.add(k);
    if (source) item.source = source;
    arr.push(item);
  };

  let m;
  // imports / requires
  const reqRe = /\b(?:const|let|var)\s+([^=;\n]+?)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)/g;
  while ((m = reqRe.exec(text))) {
    add(imports, 'req:' + m[2] + lineOf(text, m.index), { module: m[2], specifier: m[1].trim().replace(/\s+/g, ' '), kind: 'require', line: lineOf(text, m.index) });
  }
  const reqRe2 = /\brequire\(\s*['"]([^'"]+)['"]\s*\)/g;
  while ((m = reqRe2.exec(text))) {
    add(imports, 'req2:' + m[1] + lineOf(text, m.index), { module: m[1], specifier: '', kind: 'require', line: lineOf(text, m.index) });
  }
  const impRe = /\bimport\s+(?:([\s\S]*?)\s+from\s+)?['"]([^'"]+)['"]/g;
  while ((m = impRe.exec(text))) {
    add(imports, 'imp:' + m[2] + lineOf(text, m.index), { module: m[2], specifier: (m[1] || '').trim(), kind: 'import', line: lineOf(text, m.index) });
  }
  const dynImpRe = /\bimport\(\s*['"]([^'"]+)['"]\s*\)/g;
  while ((m = dynImpRe.exec(text))) {
    add(imports, 'dyn:' + m[1] + lineOf(text, m.index), { module: m[1], specifier: '', kind: 'dynamic import', line: lineOf(text, m.index) });
  }
  // exports
  const expRe = /\b(?:module\.)?exports(?:\.([A-Za-z_$][\w$]*))?\s*=|^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|const|let|var|class)?\s*([A-Za-z_$][\w$]*)?/gm;
  while ((m = expRe.exec(text))) {
    const name = m[1] || m[2] || 'default';
    add(exportsList, 'exp:' + name + lineOf(text, m.index), { name, line: lineOf(text, m.index) });
  }
  // ipc
  while ((m = IPC_MAIN_RE.exec(text))) add(ipc, 'main:' + m[2], { direction: 'renderer → main', action: m[1], channel: m[2], line: lineOf(text, m.index), snippet: snippetAt(text, m.index) });
  while ((m = IPC_RENDERER_RE.exec(text))) add(ipc, 'rend:' + m[2], { direction: 'renderer → main', action: m[1], channel: m[2], line: lineOf(text, m.index), snippet: snippetAt(text, m.index) });
  while ((m = BRIDGE_RE.exec(text))) add(ipc, 'bridge:' + m[1], { direction: 'preload → page', action: 'exposeInMainWorld', channel: m[1], line: lineOf(text, m.index), snippet: snippetAt(text, m.index) });
  // routes
  while ((m = ROUTE_RE.exec(text))) add(routes, 'route:' + m[1] + m[2], { method: m[1].toUpperCase(), path: m[2], line: lineOf(text, m.index), snippet: snippetAt(text, m.index) });
  // URLs / endpoints
  while ((m = URL_RE.exec(text))) {
    const url = m[0].replace(/[.,;]+$/, '');
    const line = lineOf(text, m.index);
    add(endpoints, 'url:' + url, { url, line, source, snippet: snippetAt(text, m.index), kind: 'string' });
  }
  // secrets by assignment
  while ((m = SECRET_NAME_RE.exec(text))) {
    const line = lineOf(text, m.index);
    if (/process\.env/.test(text.slice(Math.max(0, m.index - 20), m.index + 20))) continue;
    add(secrets, 'sec:' + m[1] + m[2], { name: m[1], value: m[2], line, kind: 'hardcoded assignment', snippet: snippetAt(text, m.index), source });
  }
  while ((m = SECRET_INLINE_RE.exec(text))) {
    const line = lineOf(text, m.index);
    add(secrets, 'inline:' + m[1], { name: 'inline pattern', value: m[1], line, kind: 'inline token', snippet: snippetAt(text, m.index), source });
  }
  // env vars
  while ((m = ENV_RE.exec(text))) {
    const nm = m[1] || m[2];
    add(envVars, 'env:' + nm, { name: nm, line: lineOf(text, m.index), snippet: snippetAt(text, m.index), source });
  }
  // sinks
  const sinkPatterns = [
    { re: /\beval\s*\(/g, name: 'eval()' }, { re: /new\s+Function\s*\(|(?<![\w.])Function\s*\(/g, name: 'Function constructor' },
    { re: /\bchild_process\b/g, name: 'child_process' }, { re: /\.exec(Sync)?\s*\(/g, name: '.exec()' }, { re: /\.spawn(Sync)?\s*\(/g, name: '.spawn()' },
    { re: /\.innerHTML\s*=/g, name: 'innerHTML assignment' }, { re: /\.outerHTML\s*=/g, name: 'outerHTML assignment' },
    { re: /document\.write(ln)?\s*\(/g, name: 'document.write()' }, { re: /\bvm\.runIn\w*\(/g, name: 'vm.runIn*' },
    { re: /\batob\s*\(/g, name: 'atob()' }, { re: /Buffer\.from\([^)]*['"]base64['"]/g, name: 'Buffer.from(..., base64)' },
    { re: /dangerouslySetInnerHTML/g, name: 'dangerouslySetInnerHTML' }, { re: /setTimeout\(\s*['"`]/g, name: 'setTimeout(string)' }
  ];
  for (const sp of sinkPatterns) {
    sp.re.lastIndex = 0;
    while ((m = sp.re.exec(text))) {
      const line = lineOf(text, m.index);
      add(sinks, 'sink:' + sp.name + line + m.index, { name: sp.name, line, severity: classifyLineSev(sp.name), snippet: snippetAt(text, m.index), source });
    }
  }
  // base64 blobs
  const b64Re = /(?:Buffer\.from|atob)\(\s*['"]([A-Za-z0-9+/=]{16,})['"]|['"]([A-Za-z0-9+/]{32,}={0,2})['"]/g;
  while ((m = b64Re.exec(text))) {
    const val = m[1] || m[2];
    const off = m.index + (m[0].indexOf(val));
    const line = lineOf(text, off);
    add(base64, 'b64:' + val.slice(0, 24), { value: val, length: val.length, line, snippet: snippetAt(text, off), source });
  }
  // functions
  const fnRe = /\b(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>/g;
  while ((m = fnRe.exec(text))) {
    const name = m[1] || m[3];
    const params = (m[2] ?? m[4] ?? '').trim();
    add(functions, 'fn:' + name, { name, params: params ? params.split(',').map((s) => s.trim()) : [], line: lineOf(text, m.index), kind: m[1] ? 'function' : 'arrow' });
  }

  // de-duplicate secrets by value, keeping the assignment form
  const seenSecretVals = new Set();
  for (let i = 0; i < secrets.length; i++) {
    const s = secrets[i];
    if (seenSecretVals.has(s.value)) { secrets.splice(i, 1); i--; continue; }
    seenSecretVals.add(s.value);
  }

  const lineLengths = lines.map((l) => l.length);
  const maxLine = Math.max(0, ...lineLengths);
  const longLines = lineLengths.filter((n) => n > 240).length;
  const nonEmpty = lines.filter((l) => l.trim()).length;
  return {
    source, lines: lines.length, bytes: new TextEncoder().encode(text).length,
    imports, exports: exportsList, ipc, routes, endpoints, secrets, sinks, envVars, base64, functions,
    stats: {
      nonEmpty, maxLine, longLines, commentLines: lines.filter((l) => /^\s*(\/\/|\/\*|\*)/.test(l)).length,
      hexEscapes: (text.match(/\\x[0-9a-fA-F]{2}/g) || []).length,
      evalCount: sinks.filter((s) => /eval|Function/.test(s.name)).length,
      urlCount: endpoints.length, sinkCount: sinks.length, secretCount: secrets.length, importCount: imports.length
    }
  };
}

export function analyzeHar(har) {
  const rawEntries = har?.log?.entries || har?.entries || [];
  const entries = [];
  const hostMap = new Map(), methodMap = new Map();
  let failed = 0, authCount = 0, corsWildcard = 0, totalTime = 0, totalBytes = 0;
  const flags = [];
  rawEntries.forEach((e, i) => {
    const req = e.request || {}, res = e.response || {};
    let urlObj;
    try { urlObj = new URL(req.url); } catch { urlObj = { host: '', pathname: req.url, searchParams: new URLSearchParams() }; }
    const headers = Object.fromEntries((req.headers || []).map((h) => [String(h.name).toLowerCase(), h.value]));
    const resHeaders = Object.fromEntries((res.headers || []).map((h) => [String(h.name).toLowerCase(), h.value]));
    const authHeaders = Object.entries(headers).filter(([k]) => /authorization|cookie|x-api-key|x-.*(token|secret)|x-courier|idempotency-key/.test(k));
    const setCookies = (res.headers || []).filter((h) => String(h.name).toLowerCase() === 'set-cookie').map((h) => h.value);
    const cors = (resHeaders['access-control-allow-origin'] || '') === '*';
    const query = (e.request?.queryString || []).map((q) => ({ name: q.name, value: q.value }));
    const status = res.status || 0;
    if (status >= 400) failed++;
    if (authHeaders.length) authCount++;
    if (cors) corsWildcard++;
    const time = Math.round(e.time || 0);
    totalTime += time;
    const reqSize = (e.request?.bodySize || 0) + (e.request?.headersSize || 0);
    const resSize = (e.response?.bodySize || 0) + (e.response?.headersSize || 0);
    totalBytes += resSize;
    const mime = res.content?.mimeType || (res.headers || []).find((h) => String(h.name).toLowerCase() === 'content-type')?.value || '';
    const method = (req.method || 'GET').toUpperCase();
    const host = urlObj.host;
    const path = urlObj.pathname + (urlObj.search || '');
    hostMap.set(host, (hostMap.get(host) || 0) + 1);
    methodMap.set(method, (methodMap.get(method) || 0) + 1);
    entries.push({
      index: i + 1, method, url: req.url, host, path, query, status, statusText: res.statusText || '',
      time, mime, reqSize, resSize,
      authHeaders: authHeaders.map(([k, v]) => ({ name: k, value: String(v) })),
      setCookies, cors,
      requestHeaders: Object.entries(headers).map(([name, value]) => ({ name, value })),
      responseHeaders: Object.entries(resHeaders).map(([name, value]) => ({ name, value: String(value) })),
      postText: req.postData?.text || '', responseText: res.content?.text || '',
      startedDateTime: e.startedDateTime || ''
    });
    // per-entry flags
    if (query.some((q) => /token|key|secret|auth|session|password/i.test(q.name))) {
      flags.push({ severity: 'high', title: `Credential-shaped query parameter in request #${i + 1}`, detail: `${method} ${host}${path}`, entry: i + 1 });
    }
    if (req.url.startsWith('http://')) flags.push({ severity: 'medium', title: `Plaintext HTTP request #${i + 1}`, detail: req.url, entry: i + 1 });
    if (cors) flags.push({ severity: 'medium', title: `CORS wildcard response #${i + 1}`, detail: `${method} ${host}${path} returns access-control-allow-origin: *`, entry: i + 1 });
    if (status >= 400) flags.push({ severity: status >= 500 ? 'high' : 'medium', title: `Request #${i + 1} failed with ${status} ${res.statusText || ''}`.trim(), detail: `${method} ${host}${path}${res.content?.text ? ' — ' + String(res.content.text).slice(0, 120) : ''}`, entry: i + 1 });
    if (authHeaders.some(([k]) => k === 'authorization')) flags.push({ severity: 'info', title: `Bearer/auth header on request #${i + 1}`, detail: `${method} ${host}${path}`, entry: i + 1 });
    if (/\bdebug\b|trace|verbose/i.test(req.postData?.text || '')) flags.push({ severity: 'low', title: `Debug-looking payload in request #${i + 1}`, detail: String(req.postData?.text || '').slice(0, 140), entry: i + 1 });
    if (setCookies.some((c) => /httponly/i.test(c) === false)) flags.push({ severity: 'low', title: `Cookie without HttpOnly on request #${i + 1}`, detail: `${host} set-cookie`, entry: i + 1 });
  });
  const hosts = [...hostMap.entries()].map(([host, count]) => ({ host, count })).sort((a, b) => b.count - a.count);
  const methods = [...methodMap.entries()].map(([method, count]) => ({ method, count }));
  return {
    entries, hosts, methods,
    summary: { requests: entries.length, hosts: hosts.length, failed, authCount, corsWildcard, totalTime, totalBytes },
    flags
  };
}

export function analyzeJson(text) {
  let doc;
  try { doc = JSON.parse(text); } catch (e) { return { error: e.message }; }
  let nodes = 0, depth = 0, strings = 0;
  const topKeys = [];
  const walk = (v, d) => {
    nodes++; depth = Math.max(depth, d);
    if (d > 12) return;
    if (typeof v === 'string') { strings++; return; }
    if (Array.isArray(v)) { for (const x of v.slice(0, 500)) walk(x, d + 1); }
    else if (v && typeof v === 'object') {
      const keys = Object.keys(v);
      if (d === 0) topKeys.push(...keys.slice(0, 50));
      for (const k of keys.slice(0, 200)) walk(v[k], d + 1);
    }
  };
  walk(doc, 0);
  const urls = Array.from(new Set((text.match(/https?:\/\/[^\s"'\\<>]+/g) || []).slice(0, 50)));
  return { type: Array.isArray(doc) ? 'array' : typeof doc, topKeys, nodes, depth, strings, urls, bytes: text.length };
}
