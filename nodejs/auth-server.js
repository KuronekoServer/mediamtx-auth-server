/*
Simple HTTP auth server for MediaMTX.
Spec: MediaMTX will POST JSON body:
{
  "user": "user",
  "password": "password",
  "token": "token",
  "ip": "ip",
  "action": "publish|read|playback|api|metrics|pprof",
  "path": "path",
  "protocol": "rtsp|rtmp|hls|webrtc|srt",
  "id": "id",
  "query": "query"
}
If 2xx -> allowed, otherwise denied.
*/

const fs = require('fs');
const path = require('path');
const express = require('express');

const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 8888;
const LOG_LEVEL = process.env.LOG_LEVEL || 'info';
const POLICY_PATH = process.env.POLICY_PATH || path.join(__dirname, 'policies.json');

// Simple logger
function log(level, msg, obj) {
  const levels = ['error','warn','info','debug'];
  if (levels.indexOf(level) <= levels.indexOf(LOG_LEVEL)) {
    const line = `[${new Date().toISOString()}] ${level.toUpperCase()} ${msg}` + (obj ? ` ${JSON.stringify(obj)}` : '');
    console.log(line);
  }
}

function loadPolicies() {
  try {
    const txt = fs.readFileSync(POLICY_PATH, 'utf8');
    const p = JSON.parse(txt);
    if (!Array.isArray(p.users)) throw new Error('policies.users must be an array');
    return p;
  } catch (e) {
    log('error', 'Failed to load policies', { error: String(e), POLICY_PATH });
    throw e;
  }
}

let policies = null;
function refreshPolicies() {
  policies = loadPolicies();
}
refreshPolicies();

// Very simple credential check: plaintext password comparison.
// For production, replace with hashed passwords or external IdP.
function verifyUser(user, password) {
  const u = policies.users.find(u => (u.user === user || (u.user === 'any' && (user === '' || user === 'any' || user == null))));
  if (!u) return { ok: false };
  if (u.user !== 'any' && typeof u.pass === 'string') {
    if (password !== u.pass) return { ok: false };
  }
  return { ok: true, entry: u };
}

function ipAllowed(entry, ip) {
  if (!entry || !Array.isArray(entry.ips) || entry.ips.length === 0) return true; // empty means any
  // naive match: exact IP match or CIDR v4 with /32 only
  return entry.ips.some(rule => rule === ip);
}

function permissionAllowed(entry, action, reqPath) {
  if (!entry || !Array.isArray(entry.permissions)) return false;
  return entry.permissions.some(p => {
    if (p.action !== action) return false;
    if (p.path == null || p.path === '') return true; // empty path means any
    if (typeof p.path === 'string' && p.path.startsWith('~')) {
      const pattern = p.path.substring(1);
      try {
        return new RegExp(pattern).test(reqPath || '');
      } catch (_) {
        return false;
      }
    }
    return p.path === reqPath;
  });
}

const app = express();
app.use(express.json({ limit: '100kb' }));

app.get('/healthz', (req, res) => res.status(200).send('ok'));
app.post('/reload', (req, res) => {
  try {
    refreshPolicies();
    return res.status(200).json({ status: 'reloaded' });
  } catch (e) {
    return res.status(500).json({ error: String(e) });
  }
});

app.post('/auth', (req, res) => {
  const body = req.body || {};
  const { user = '', password = '', token = '', ip = '', action = '', path: reqPath = '', protocol = '', id = '', query = '' } = body;

  // Minimal validation
  if (!action) {
    log('warn', 'Missing action', body);
    return res.status(400).json({ error: 'missing action' });
  }

  // 1) User/password (simple)
  const v = verifyUser(user, password);
  if (!v.ok) {
    log('warn', 'Auth failed: invalid user/password', { user });
    return res.status(401).json({ error: 'unauthorized' });
  }

  // 2) IP check
  if (!ipAllowed(v.entry, ip)) {
    log('warn', 'IP not allowed', { user, ip });
    return res.status(403).json({ error: 'ip not allowed' });
  }

  // 3) Permission check
  if (!permissionAllowed(v.entry, action, reqPath)) {
    log('warn', 'Permission denied', { user, action, path: reqPath });
    return res.status(403).json({ error: 'permission denied' });
  }

  log('info', 'Auth success', { user, action, path: reqPath, protocol });
  return res.status(200).json({ ok: true });
});

app.use((err, req, res, next) => {
  log('error', 'Unhandled error', { error: String(err) });
  res.status(500).json({ error: 'internal error' });
});

app.listen(PORT, () => {
  log('info', `Auth server listening on :${PORT}`, { POLICY_PATH });
});
