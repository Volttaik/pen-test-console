const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

// Fly.io expects port 8080 unless PORT says otherwise. Locally the default stays 3000.
const PORT = Number(process.env.PORT) || (process.env.FLY_APP_NAME ? 8080 : 3000);
const HOST = process.env.HOST || '0.0.0.0';
const LOCAL_BASE = `http://127.0.0.1:${PORT}`;
const PORTAL = `${LOCAL_BASE}/portal`;
const DEFAULT_TARGET = `http://localhost:${PORT}`;
const PUBLIC_DIR = path.join(__dirname, 'public');
const UA =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36';

function readJson(file) {
  return JSON.parse(fs.readFileSync(path.join(__dirname, file), 'utf8'));
}

let usersCache = { mtime: -1, list: null };

function getUsers() {
  // Cache the list and reload it when users.json changes on disk.
  const file = path.join(__dirname, 'users.json');
  const mtime = fs.statSync(file).mtimeMs;
  if (mtime !== usersCache.mtime || !usersCache.list) {
    const data = readJson('users.json');
    usersCache = { mtime, list: Array.isArray(data) ? data : [data] };
  }
  return usersCache.list;
}

function findUser(users, login) {
  const target = (login || '').toLowerCase();
  return users.find((u) => (u.login || '').toLowerCase() === target) || null;
}

function publicProfile(user) {
  if (!user) return null;
  return {
    login: user.login || '',
    fullName: user.fullName || '',
    email: user.email || '',
    phone: user.phone || '',
    passwordSet: Boolean(user.password),
  };
}

function decodeEntities(text) {
  return text
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&#x27;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .trim();
}

// Read a value from a fieldname table cell, e.g. <td class="fieldname"> Email: </td><td> value </td>
function tableField(html, label) {
  const re = new RegExp(
    `class="fieldname"[^>]*>\\s*${label}:?\\s*</td>\\s*<td[^>]*>([\\s\\S]*?)</td>`,
    'i'
  );
  const match = html.match(re);
  if (!match) return '';
  return decodeEntities(match[1].replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim();
}

function saveProfile(login, updates) {
  const file = path.join(__dirname, 'users.json');
  const users = getUsers().slice();
  let user = findUser(users, login);
  if (!user) {
    user = { login, password: '' };
    users.push(user);
  }
  if (updates.fullName) user.fullName = updates.fullName;
  if (updates.email) user.email = updates.email;
  if (updates.phone) user.phone = updates.phone;
  fs.writeFileSync(file, JSON.stringify(users, null, 2) + '\n');
  return user;
}

// ---------- Access password gate ----------

const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

function sha256(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

// Built-in access password (stored as a hash). Set ACCESS_PASSWORD to override it.
const ACCESS_PASSWORD_HASH = process.env.ACCESS_PASSWORD
  ? sha256(process.env.ACCESS_PASSWORD)
  : 'dff7413f26239d3c8995e6365bff3e2b1eec60c9b28a72d9cc67e925940aed7e';

// Session cookies are signed, so they survive a restart and work on every machine.
const SESSION_SECRET = process.env.SESSION_SECRET || ACCESS_PASSWORD_HASH;

function ensureDataFiles() {
  const credsFile = path.join(__dirname, 'creds.json');
  const usersFile = path.join(__dirname, 'users.json');
  if (!fs.existsSync(credsFile)) {
    if (process.env.CREDS_JSON) fs.writeFileSync(credsFile, process.env.CREDS_JSON);
    else fs.copyFileSync(path.join(__dirname, 'creds.example.json'), credsFile);
  }
  if (!fs.existsSync(usersFile)) {
    if (process.env.USERS_JSON) fs.writeFileSync(usersFile, process.env.USERS_JSON);
    else fs.copyFileSync(path.join(__dirname, 'users.example.json'), usersFile);
  }
}

function signSession(expires) {
  const payload = String(expires);
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('hex');
  return `${payload}.${sig}`;
}

function getSession(req) {
  const token = parseCookies(req).console_session || '';
  const dot = token.lastIndexOf('.');
  if (dot <= 0) return null;
  const payload = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('hex');
  const a = Buffer.from(sig, 'hex');
  const b = Buffer.from(expected, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  const expires = Number(payload);
  if (!Number.isFinite(expires) || expires < Date.now()) return null;
  return token;
}

function passwordMatches(input) {
  const a = Buffer.from(sha256(input), 'hex');
  const b = Buffer.from(ACCESS_PASSWORD_HASH, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// ---------- Local test portal (backed by users.json) ----------

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function htmlPage(body) {
  return `<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>WAeUP.Kofa Test Portal</title></head>
<body>${body}</body>
</html>`;
}

const LOGIN_FORM_HTML =
  '<h1>Login</h1><form method="post" action="/portal/login"><input name="form.login"><input type="password" name="form.password"><button>Login</button></form>';

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    const key = part.slice(0, i).trim();
    const value = part.slice(i + 1).trim();
    if (key) out[key] = decodeURIComponent(value);
  }
  return out;
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
    });
    req.on('end', () => resolve(data));
  });
}

async function handlePortal(req, res, pathname) {
  if (pathname === '/portal/login' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(htmlPage(LOGIN_FORM_HTML + '<p>Test portal login page.</p>'));
    return true;
  }

  if (pathname === '/portal/login' && req.method === 'POST') {
    const form = new URLSearchParams(await readBody(req));
    const login = form.get('form.login') || '';
    const password = form.get('form.password') || '';
    const user = findUser(getUsers(), login);
    const ok = Boolean(user && user.password === password);

    if (ok) {
      res.setHeader('Set-Cookie', `mock_session=${encodeURIComponent(user.login)}; Path=/; HttpOnly`);
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(
      htmlPage(
        ok
          ? '<h1>Login</h1><p>You logged in as a student.</p>'
          : LOGIN_FORM_HTML + '<p>Invalid user name or password.</p>'
      )
    );
    return true;
  }

  const match = /^\/portal\/students\/([^/]+)\/(edit_personal|index|@@logout)$/.exec(pathname);
  if (match && req.method === 'GET') {
    const wanted = decodeURIComponent(match[1]);
    const view = match[2];
    const session = parseCookies(req).mock_session || '';
    const user = findUser(getUsers(), wanted);
    const loggedIn = Boolean(user && session && session.toLowerCase() === user.login.toLowerCase());

    if (view === '@@logout') {
      res.setHeader('Set-Cookie', 'mock_session=; Path=/; Max-Age=0');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(htmlPage('<h1>Login</h1><p>You have logged out.</p>'));
      return true;
    }

    if (!loggedIn) {
      res.writeHead(302, { Location: `${PORTAL}/login` });
      res.end();
      return true;
    }

    const id = encodeURIComponent(user.login);
    const logout = `<a href="/portal/students/${id}/@@logout">Logout</a>`;

    if (view === 'edit_personal') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        htmlPage(`
<nav>${logout}</nav>
<ol class="kofa-breadcrumbs">
  <li><a href="/portal/index">Home</a></li>
  <li><a href="/portal/students">Students</a></li>
  <li><a href="/portal/students/${id}/index">${escapeHtml(user.fullName || '')}</a></li>
</ol>
<main><h1>Edit personal data</h1><p>You logged in as a student.</p></main>`)
      );
      return true;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(
      htmlPage(`
<nav>${logout}</nav>
<table>
  <tr><td class="fieldname"> Email: </td><td> ${escapeHtml(user.email || '')} </td></tr>
  <tr><td class="fieldname"> Phone: </td><td> ${escapeHtml(user.phone || '')} </td></tr>
</table>`)
    );
    return true;
  }

  return false;
}

// ---------- Login flow against the local portal (used by the old login API) ----------

async function portalLogin(login, password) {
  const body = new URLSearchParams({
    'form.login': login,
    'form.password': password,
    camefrom: '',
    SUBMIT: 'Login',
  });

  const post = await fetch(PORTAL + '/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': UA },
    body: body.toString(),
    redirect: 'manual',
  });

  await post.text();

  const setCookies = post.headers.getSetCookie ? post.headers.getSetCookie() : [];
  const cookie = setCookies.map((c) => c.split(';')[0]).join('; ');
  if (!cookie) {
    return { ok: false, message: 'The portal did not accept these credentials.' };
  }

  const studentBase = `${PORTAL}/students/${encodeURIComponent(login)}`;
  const pageUrl = `${studentBase}/edit_personal`;
  const headers = { 'User-Agent': UA, Cookie: cookie };
  const [page, home] = await Promise.all([
    fetch(pageUrl, { headers, redirect: 'manual' }),
    fetch(`${studentBase}/index`, { headers, redirect: 'manual' }),
  ]);
  const html = (await page.text()).replace(/\s+/g, ' ');
  const homeHtml = (await home.text()).replace(/\s+/g, ' ');

  const loggedIn =
    page.status === 200 && html.includes('/@@logout') && !html.includes('form.login');
  if (!loggedIn) {
    return { ok: false, message: 'The portal did not accept these credentials.' };
  }

  const escaped = login.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const nameMatch = html.match(new RegExp(`/students/${escaped}/index[^>]*>([^<]+)<`));
  const studentName = nameMatch ? decodeEntities(nameMatch[1]) : '';
  const email = home.status === 200 ? tableField(homeHtml, 'Email') : '';
  const phone = home.status === 200 ? tableField(homeHtml, 'Phone') : '';

  const logoutMatch = html.match(/href="([^"]*@@logout)"/);
  if (logoutMatch) {
    const logoutUrl = new URL(logoutMatch[1], PORTAL).toString();
    await fetch(logoutUrl, { headers: { 'User-Agent': UA, Cookie: cookie } }).catch(() => {});
  }

  return {
    ok: true,
    message: studentName
      ? `Login successful. The portal shows: ${studentName}.`
      : 'Login successful. The portal accepted these credentials.',
    studentName,
    email,
    phone,
    pageUrl,
  };
}

// ---------- Pen-test engine control ----------

const pentest = {
  child: null,
  running: false,
  targetUrl: DEFAULT_TARGET,
  attempts: 0,
  rate: 0,
  currentTarget: '',
  guess: 0,
  span: 0,
  targetIndex: 0,
  targetCount: 0,
  hits: 0,
  offlineRetries: 0,
  pass: 0,
  startedAt: null,
  logs: [],
  recentHits: [],
  lastError: null,
};

function pushLog(line) {
  const text = String(line).trim();
  if (!text) return;
  pentest.logs.push(text);
  const overflow = pentest.logs.length - 80;
  if (overflow > 0) pentest.logs.splice(0, overflow);
}

function isAllowedTargetHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  const local = ['localhost', '127.0.0.1', '::1', '0.0.0.0'];
  const extra = String(process.env.ALLOWED_TARGET_HOSTS || '')
    .split(',')
    .map((h) => h.trim().toLowerCase().replace(/^\[|\]$/g, ''))
    .filter(Boolean);
  return host === '::1' || local.includes(host) || extra.includes(host);
}

function normalizeTarget(input) {
  const text = String(input || '').trim();
  if (!text) return { error: 'Enter a target URL.' };
  let url;
  try {
    url = new URL(text);
  } catch {
    return { error: 'That is not a valid URL.' };
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { error: 'The URL must start with http:// or https://.' };
  }
  if (url.username || url.password) {
    return { error: 'Do not put a username or password in the URL.' };
  }
  const host = url.hostname.toLowerCase();
  if (!isAllowedTargetHost(host)) {
    return {
      error:
        'This target is not allowed. Use a local address, or add the host to ALLOWED_TARGET_HOSTS on the server.',
    };
  }
  const clean = (url.origin + url.pathname).replace(/\/+$/, '');
  return { url: /\/login$/i.test(clean) ? clean : `${clean}/login` };
}

function startPentest(inputUrl) {
  if (pentest.child) {
    return { ok: false, message: 'The engine is already running.' };
  }
  const { url, error } = normalizeTarget(inputUrl);
  if (error) return { ok: false, message: error };

  pentest.targetUrl = url;
  pentest.attempts = 0;
  pentest.rate = 0;
  pentest.currentTarget = '';
  pentest.guess = 0;
  pentest.span = 0;
  pentest.targetIndex = 0;
  pentest.targetCount = 0;
  pentest.hits = 0;
  pentest.offlineRetries = 0;
  pentest.pass = 0;
  pentest.logs = [];
  pentest.recentHits = [];
  pentest.lastError = null;
  pentest.startedAt = Date.now();
  pentest.running = true;

  pushLog(`Starting engine against ${url}?login=...&password=...`);

  const child = spawn(
    process.execPath,
    [path.join(__dirname, 'engine.js'), '--target', url, '--events'],
    { cwd: __dirname, stdio: ['ignore', 'pipe', 'pipe'] }
  );
  pentest.child = child;

  const handleLine = (line) => {
    if (line.startsWith('EVENT ')) {
      let evt;
      try {
        evt = JSON.parse(line.slice(6));
      } catch {
        return;
      }
      if (evt.type === 'progress') {
        pentest.attempts = evt.attempts;
        pentest.rate = evt.rate;
        pentest.currentTarget = evt.target;
        pentest.guess = evt.guess;
        pentest.span = evt.span;
        pentest.targetIndex = evt.targetIndex;
        pentest.targetCount = evt.targetCount;
        pentest.hits = evt.hits;
        pentest.offlineRetries = evt.offlineRetries;
      } else if (evt.type === 'hit') {
        if (evt.hits > pentest.hits) pentest.hits = evt.hits;
        pentest.recentHits.unshift({
          login: evt.login,
          password: evt.password,
          fullName: evt.fullName || '',
          email: evt.email || '',
          phone: evt.phone || '',
          at: evt.at || new Date().toISOString(),
        });
        if (pentest.recentHits.length > 50) pentest.recentHits.length = 50;
      } else if (evt.type === 'pass') {
        pentest.pass = evt.pass;
        pentest.targetIndex = 0;
        pentest.guess = 0;
      } else if (evt.type === 'stopped') {
        pentest.attempts = evt.attempts;
        pentest.hits = evt.hits;
      }
      return;
    }
    pushLog(line);
  };

  const readLines = (stream) => {
    let buf = '';
    stream.setEncoding('utf8');
    stream.on('data', (chunk) => {
      buf += chunk;
      const parts = buf.split(/\r?\n/);
      buf = parts.pop() || '';
      for (const part of parts) handleLine(part);
    });
    stream.on('end', () => {
      if (buf.trim()) handleLine(buf);
    });
  };
  readLines(child.stdout);
  readLines(child.stderr);

  child.on('error', (err) => {
    pentest.lastError = err.message;
    pentest.running = false;
    pentest.child = null;
    pushLog('Engine failed to start: ' + err.message);
  });

  child.on('close', (code, signal) => {
    if (pentest.child === child) pentest.child = null;
    pentest.running = false;
    pushLog(
      `Engine stopped (${signal ? 'signal ' + signal : 'exit ' + code}). Attempts: ${pentest.attempts}, hits: ${pentest.hits}.`
    );
  });

  return { ok: true, message: 'Engine started.' };
}

function stopPentest() {
  const child = pentest.child;
  if (!child) return { ok: false, message: 'The engine is not running.' };
  try {
    child.kill('SIGINT');
  } catch {
    // Ignore if the process already ended.
  }
  setTimeout(() => {
    if (pentest.child === child) {
      try {
        child.kill('SIGKILL');
      } catch {
        // Ignore if the process already ended.
      }
    }
  }, 1500);
  return { ok: true, message: 'Stopping engine...' };
}

function pentestStatus() {
  return {
    running: pentest.running,
    targetUrl: pentest.targetUrl,
    defaultTargetUrl: DEFAULT_TARGET,
    attempts: pentest.attempts,
    rate: pentest.rate,
    currentTarget: pentest.currentTarget,
    guess: pentest.guess,
    span: pentest.span,
    targetIndex: pentest.targetIndex,
    targetCount: pentest.targetCount,
    hits: pentest.hits,
    offlineRetries: pentest.offlineRetries,
    pass: pentest.pass,
    startedAt: pentest.startedAt,
    recentHits: pentest.recentHits,
    logs: pentest.logs,
    lastError: pentest.lastError,
  };
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(data));
}

function sendDownload(res, filename, body) {
  res.writeHead(200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Disposition': `attachment; filename="${filename}"`,
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

ensureDataFiles();

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');

    if (url.pathname.startsWith('/portal')) {
      const handled = await handlePortal(req, res, url.pathname);
      if (handled) return;
    }

    // Local test portal: GET /login?login=...&password=...
    if (
      url.pathname === '/login' &&
      req.method === 'GET' &&
      url.searchParams.has('login') &&
      url.searchParams.has('password')
    ) {
      const login = url.searchParams.get('login') || '';
      const password = url.searchParams.get('password') || '';
      const user = findUser(getUsers(), login);
      const ok = Boolean(user && user.password === password);
      if (ok) {
        sendJson(res, 200, {
          ok: true,
          login: user.login,
          fullName: user.fullName || '',
          email: user.email || '',
          phone: user.phone || '',
        });
      } else {
        sendJson(res, 401, { ok: false });
      }
      return;
    }

    if (url.pathname === '/login' && req.method === 'GET') {
      if (getSession(req)) {
        res.writeHead(302, { Location: '/' });
        res.end();
        return;
      }
      const html = fs.readFileSync(path.join(PUBLIC_DIR, 'login.html'));
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }

    if (url.pathname === '/api/auth/login' && req.method === 'POST') {
      let payload = {};
      try {
        payload = JSON.parse((await readBody(req)) || '{}');
      } catch {
        payload = {};
      }
      if (!passwordMatches(payload.password || '')) {
        sendJson(res, 401, { ok: false, message: 'Wrong password.' });
        return;
      }
      const token = signSession(Date.now() + SESSION_TTL_MS);
      res.setHeader(
        'Set-Cookie',
        `console_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
      );
      sendJson(res, 200, { ok: true });
      return;
    }

    if (url.pathname === '/api/auth/logout' && req.method === 'POST') {
      res.setHeader('Set-Cookie', 'console_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax');
      sendJson(res, 200, { ok: true });
      return;
    }

    if (url.pathname === '/' && req.method === 'GET') {
      if (!getSession(req)) {
        res.writeHead(302, { Location: '/login' });
        res.end();
        return;
      }
      const html = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'));
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(html);
      return;
    }

    if (url.pathname.startsWith('/api/') && !getSession(req)) {
      sendJson(res, 401, { ok: false, message: 'Login required.' });
      return;
    }

    if (url.pathname === '/api/pentest/status' && req.method === 'GET') {
      sendJson(res, 200, pentestStatus());
      return;
    }

    if (url.pathname === '/api/pentest/start' && req.method === 'POST') {
      let payload = {};
      try {
        payload = JSON.parse((await readBody(req)) || '{}');
      } catch {
        payload = {};
      }
      const result = startPentest(payload.targetUrl);
      sendJson(res, result.ok ? 200 : 400, result);
      return;
    }

    if (url.pathname === '/api/pentest/stop' && req.method === 'POST') {
      const result = stopPentest();
      sendJson(res, result.ok ? 200 : 400, result);
      return;
    }

    if (url.pathname === '/api/download/users.json' && req.method === 'GET') {
      sendDownload(res, 'users.json', fs.readFileSync(path.join(__dirname, 'users.json')));
      return;
    }

    if (url.pathname === '/api/download/creds.json' && req.method === 'GET') {
      sendDownload(res, 'creds.json', fs.readFileSync(path.join(__dirname, 'creds.json')));
      return;
    }

    if (url.pathname === '/api/download/summary.json' && req.method === 'GET') {
      const cracked = getUsers()
        .filter((u) => u.cracked)
        .map((u) => ({
          login: u.login,
          password: u.password,
          fullName: u.fullName || '',
          email: u.email || '',
          phone: u.phone || '',
          crackedAt: u.crackedAt || null,
        }));
      const summary = {
        generatedAt: new Date().toISOString(),
        targetUrl: pentest.targetUrl,
        running: pentest.running,
        attempts: pentest.attempts,
        hits: pentest.hits,
        passes: pentest.pass,
        crackedCount: cracked.length,
        cracked,
      };
      sendDownload(res, 'pentest-summary.json', JSON.stringify(summary, null, 2) + '\n');
      return;
    }

    if (url.pathname === '/api/profile' && req.method === 'GET') {
      const creds = readJson('creds.json');
      const user = findUser(getUsers(), creds.login);
      sendJson(res, 200, { profile: publicProfile(user) });
      return;
    }

    if (url.pathname === '/api/login' && req.method === 'POST') {
      const creds = readJson('creds.json');
      if (!creds.login || !creds.password) {
        sendJson(res, 400, {
          ok: false,
          message: 'creds.json must contain "login" and "password".',
        });
        return;
      }
      const result = await portalLogin(creds.login, creds.password);
      if (result.ok) {
        const user = saveProfile(creds.login, result);
        result.profile = publicProfile(user);
        if (result.email || result.phone) {
          result.message += ' Email and phone saved to users.json.';
        }
      }
      sendJson(res, result.ok ? 200 : 401, result);
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    console.error(err);
    sendJson(res, 500, { ok: false, message: 'Server error: ' + err.message });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Platform running at http://localhost:${PORT}`);
});
