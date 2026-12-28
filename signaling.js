/* ==========================================================================
   GENIUS DROP — Free Zero-Dependency Public Signaling & Nearby Discovery Server
   - Pure Node.js (built-in http + crypto only — zero npm dependencies!)
   - Tracks ONLY devices with Public mode ON (no file storage, zero DB bills!)
   - Groups nearby users by: Room Code, Coarse Geo (~1.1 km grid), or Hashed Public IP
   - Enforces mandatory Accept/Decline signaling + anti-spam decline cooldown
   - Ready to run locally OR deploy free to Render / Fly.io / Railway / any Node host
   ========================================================================== */

'use strict';

const http = require('http');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 47892);
const HOST = process.env.HOST || '0.0.0.0';
const WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const DECLINE_COOLDOWN_MS = 5000;
const MAX_REQUESTS_PER_MIN = 8;
const MAX_FRAME_BYTES = 256 * 1024; // signaling JSON only — files go direct P2P!
const MAX_CLIENTS = 2000;
const ACCEPTED_TTL_MS = 10 * 60 * 1000;

const clients = new Map(); // clientId -> { ... }
const declineCooldowns = new Map(); // "senderId->targetId" -> expiresAtMs
const acceptedTransfers = new Map(); // transferId -> { senderId, targetId, expiresAt }

function hashIp(rawIp) {
  const ip = String(rawIp || '0.0.0.0').replace(/^::ffff:/, '');
  // Group IPv4 /32 (same Wi-Fi/NAT gateway shares the same public IP!) or IPv6 /64
  const bucket = ip.includes(':') ? ip.split(':').slice(0, 4).join(':') : ip;
  return crypto.createHash('sha256').update('gd-ip:' + bucket).digest('hex').slice(0, 16);
}

function sanitizeText(v, maxLen, fallback) {
  const s = String(v == null ? '' : v).replace(/[\x00-\x1f\x7f]/g, '').trim();
  return (s || fallback || '').slice(0, maxLen);
}

function normalizeRoom(v) {
  return String(v || '').toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 24);
}

function parseGeoBucket(obj) {
  if (!obj || typeof obj.lat !== 'number' || typeof obj.lng !== 'number') return null;
  if (!Number.isFinite(obj.lat) || !Number.isFinite(obj.lng)) return null;
  // Round to ~0.01 deg (~1.1 km grid) — exact coordinates are never stored or shared!
  return { lat: Math.round(obj.lat * 100), lng: Math.round(obj.lng * 100) };
}

function isNearby(a, b) {
  if (a.id === b.id || !a.publicEnabled || !b.publicEnabled) return false;
  if (a.scope === 'room' || b.scope === 'room') {
    return a.scope === 'room' && b.scope === 'room' && Boolean(a.room) && a.room === b.room;
  }
  if (a.scope === 'global' || b.scope === 'global') {
    return a.scope === 'global' && b.scope === 'global';
  }
  // Scope === 'nearby': match coarse ~1.1km geo grid (adjacent cells = ~2-3km radius) OR same public IP/Wi-Fi NAT
  if (a.geoBucket && b.geoBucket) {
    if (Math.abs(a.geoBucket.lat - b.geoBucket.lat) <= 1 && Math.abs(a.geoBucket.lng - b.geoBucket.lng) <= 1) {
      return true;
    }
  }
  return a.ipHash === b.ipHash;
}

/* ---------------- RFC 6455 Minimal WebSocket Codec ---------------- */
function sendWsJson(client, obj) {
  if (!client || !client.socket || client.socket.destroyed) return;
  const payload = Buffer.from(JSON.stringify(obj), 'utf8');
  let header;
  if (payload.length < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x81; // FIN + text
    header[1] = payload.length;
  } else if (payload.length < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(payload.length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(payload.length), 2);
  }
  try { client.socket.write(Buffer.concat([header, payload])); } catch (_) {}
}

function sendWsControl(socket, opcode, payload) {
  if (!socket || socket.destroyed) return;
  const body = payload || Buffer.alloc(0);
  const header = Buffer.from([0x80 | opcode, body.length & 0x7f]);
  try { socket.write(Buffer.concat([header, body])); } catch (_) {}
}

function parseWsFrames(client, chunk, onMessage, onClose) {
  client.buf = Buffer.concat([client.buf, chunk]);
  while (client.buf.length >= 2) {
    const b0 = client.buf[0];
    const b1 = client.buf[1];
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let offset = 2;

    if (len === 126) {
      if (client.buf.length < 4) return;
      len = client.buf.readUInt16BE(2);
      offset = 4;
    } else if (len === 127) {
      if (client.buf.length < 10) return;
      const bigLen = client.buf.readBigUInt64BE(2);
      if (bigLen > BigInt(MAX_FRAME_BYTES)) { onClose(); return; }
      len = Number(bigLen);
      offset = 10;
    }

    if (len > MAX_FRAME_BYTES) { onClose(); return; }
    const maskLen = masked ? 4 : 0;
    if (client.buf.length < offset + maskLen + len) return;

    let payload = client.buf.subarray(offset + maskLen, offset + maskLen + len);
    if (masked) {
      const mask = client.buf.subarray(offset, offset + 4);
      const unmasked = Buffer.alloc(len);
      for (let i = 0; i < len; i++) unmasked[i] = payload[i] ^ mask[i & 3];
      payload = unmasked;
    }
    client.buf = client.buf.subarray(offset + maskLen + len);

    if (opcode === 0x8) { // close
      sendWsControl(client.socket, 0x8);
      onClose();
      return;
    } else if (opcode === 0x9) { // ping
      sendWsControl(client.socket, 0xA, payload.subarray(0, 125));
    } else if (opcode === 0xA) { // pong
      client.lastSeen = Date.now();
    } else if (opcode === 0x1) { // text
      client.lastSeen = Date.now();
      try { onMessage(JSON.parse(payload.toString('utf8'))); } catch (_) {}
    }
  }
}

/* ---------------- Discovery Broadcast & Relay ---------------- */
function publicPeerListFor(target) {
  if (!target.publicEnabled) return [];
  const out = [];
  for (const peer of clients.values()) {
    if (isNearby(target, peer)) {
      out.push({
        id: peer.id,
        name: peer.name,
        platform: peer.platform,
        scope: peer.scope,
        room: peer.scope === 'room' ? peer.room : '',
        isPublic: true
      });
      if (out.length >= 60) break;
    }
  }
  return out;
}

function broadcastPeerLists() {
  for (const c of clients.values()) {
    sendWsJson(c, { type: 'peers', peers: publicPeerListFor(c) });
  }
}

function handleMessage(client, msg) {
  if (!msg || typeof msg !== 'object') return;
  const type = String(msg.type || '');

  if (type === 'register' || type === 'set_public') {
    if (msg.name) client.name = sanitizeText(msg.name, 48, client.name);
    if (msg.platform === 'android' || msg.platform === 'windows' || msg.platform === 'web') {
      client.platform = msg.platform;
    }
    if (typeof msg.publicEnabled === 'boolean') client.publicEnabled = msg.publicEnabled;
    if (msg.scope === 'room' || msg.scope === 'nearby' || msg.scope === 'global') client.scope = msg.scope;
    if (typeof msg.room === 'string') client.room = normalizeRoom(msg.room);
    if (msg.geo === null) client.geoBucket = null;
    else if (msg.geo && typeof msg.geo === 'object') client.geoBucket = parseGeoBucket(msg.geo);

    if (client.scope === 'room' && !client.room) client.publicEnabled = false;
    sendWsJson(client, {
      type: 'registered',
      id: client.id,
      publicEnabled: client.publicEnabled,
      scope: client.scope,
      room: client.room,
      geoActive: Boolean(client.geoBucket)
    });
    broadcastPeerLists();
    return;
  }

  if (type === 'refresh_peers') {
    sendWsJson(client, { type: 'peers', peers: publicPeerListFor(client) });
    return;
  }

  if (type === 'ping') {
    sendWsJson(client, { type: 'pong', ts: Date.now() });
    return;
  }

  // Mandatory Accept/Decline gate before WebRTC offer starts!
  if (type === 'offer_request') {
    const target = clients.get(String(msg.to || ''));
    if (!client.publicEnabled || !target || !target.publicEnabled || !isNearby(client, target)) {
      sendWsJson(client, { type: 'offer_error', transferId: msg.transferId, error: 'Device is offline or not in Public range.' });
      return;
    }
    const cdKey = `${client.id}->${target.id}`;
    const cdUntil = declineCooldowns.get(cdKey) || 0;
    if (Date.now() < cdUntil) {
      sendWsJson(client, { type: 'offer_error', transferId: msg.transferId, error: 'Please wait a moment before sending again.' });
      return;
    }
    const now = Date.now();
    client.reqTimes = client.reqTimes.filter((t) => now - t < 60000);
    if (client.reqTimes.length >= MAX_REQUESTS_PER_MIN) {
      sendWsJson(client, { type: 'offer_error', transferId: msg.transferId, error: 'Too many requests — slow down.' });
      return;
    }
    client.reqTimes.push(now);

    const files = Array.isArray(msg.files)
      ? msg.files.slice(0, 50).map((f) => ({ name: sanitizeText(f && f.name, 140, 'File'), size: Math.max(0, Number((f && f.size) || 0)) }))
      : [];
    sendWsJson(target, {
      type: 'incoming_request',
      transferId: sanitizeText(msg.transferId, 32, crypto.randomBytes(6).toString('hex')),
      fromId: client.id,
      fromName: client.name,
      fromPlatform: client.platform,
      fileCount: Math.max(1, Number(msg.fileCount || files.length || 1)),
      totalSize: Math.max(0, Number(msg.totalSize || 0)),
      files
    });
    return;
  }

  if (type === 'offer_decision') {
    const sender = clients.get(String(msg.to || ''));
    const tid = sanitizeText(msg.transferId, 32, '');
    const allow = Boolean(msg.allow);
    if (!allow && sender) {
      declineCooldowns.set(`${sender.id}->${client.id}`, Date.now() + DECLINE_COOLDOWN_MS);
    }
    if (allow && sender && tid) {
      acceptedTransfers.set(tid, { senderId: sender.id, targetId: client.id, expiresAt: Date.now() + ACCEPTED_TTL_MS });
    }
    if (sender) {
      sendWsJson(sender, {
        type: 'offer_decision',
        transferId: tid,
        fromId: client.id,
        fromName: client.name,
        allow
      });
    }
    return;
  }

  // Relay WebRTC SDP / ICE messages strictly between explicitly accepted pairs
  if (type === 'rtc_offer' || type === 'rtc_answer' || type === 'rtc_ice' || type === 'rtc_cancel') {
    const tid = sanitizeText(msg.transferId, 32, '');
    const targetId = String(msg.to || '');
    const grant = acceptedTransfers.get(tid);
    if (!grant || grant.expiresAt < Date.now()) return;
    const validPair = (grant.senderId === client.id && grant.targetId === targetId) ||
                      (grant.targetId === client.id && grant.senderId === targetId);
    if (!validPair) return;
    const target = clients.get(targetId);
    if (!target) return;
    if (type === 'rtc_cancel') acceptedTransfers.delete(tid);
    sendWsJson(target, {
      type,
      transferId: tid,
      fromId: client.id,
      sdp: msg.sdp || null,
      candidate: msg.candidate || null
    });
  }
}

/* ---------------- HTTP + WebSocket Server ---------------- */
const server = http.createServer((req, res) => {
  if (req.url === '/health' || req.url === '/') {
    let publicUsers = 0;
    const rooms = new Set();
    for (const c of clients.values()) {
      if (c.publicEnabled) {
        publicUsers++;
        if (c.scope === 'room' && c.room) rooms.add(c.room);
      }
    }
    const body = JSON.stringify({ ok: true, service: 'genius-drop-signaling', publicUsers, activeRooms: rooms.size, uptimeSec: Math.round(process.uptime()) });
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
    res.end(body);
    return;
  }
  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: false }));
});

server.on('upgrade', (req, socket) => {
  const key = req.headers['sec-websocket-key'];
  if (!key || clients.size >= MAX_CLIENTS) { socket.destroy(); return; }
  const accept = crypto.createHash('sha1').update(key + WS_MAGIC).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );
  socket.setNoDelay(true);

  const clientId = 'pub-' + crypto.randomBytes(6).toString('hex');
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const remoteIp = forwarded || req.socket.remoteAddress || '0.0.0.0';

  const client = {
    id: clientId,
    socket,
    name: 'Genius Device',
    platform: 'windows',
    publicEnabled: false,
    scope: 'global',
    room: '',
    geoBucket: null,
    ipHash: hashIp(remoteIp),
    lastSeen: Date.now(),
    reqTimes: [],
    buf: Buffer.alloc(0)
  };
  clients.set(clientId, client);

  let closed = false;
  const closeClient = () => {
    if (closed) return;
    closed = true;
    clients.delete(clientId);
    try { socket.destroy(); } catch (_) {}
    broadcastPeerLists();
  };

  socket.on('data', (chunk) => parseWsFrames(client, chunk, (msg) => handleMessage(client, msg), closeClient));
  socket.on('close', closeClient);
  socket.on('end', closeClient);
  socket.on('error', closeClient);

  sendWsJson(client, { type: 'welcome', id: clientId });
});

// Keepalive ping & prune stale connections
setInterval(() => {
  const now = Date.now();
  for (const c of clients.values()) {
    if (now - c.lastSeen > 75000) {
      try { c.socket.destroy(); } catch (_) {}
      clients.delete(c.id);
    } else {
      sendWsControl(c.socket, 0x9);
    }
  }
  for (const [k, exp] of declineCooldowns.entries()) {
    if (exp < now) declineCooldowns.delete(k);
  }
  for (const [tid, g] of acceptedTransfers.entries()) {
    if (g.expiresAt < now || !clients.has(g.senderId) || !clients.has(g.targetId)) acceptedTransfers.delete(tid);
  }
}, 25000);

server.listen(PORT, HOST, () => {
  console.log(`[Genius Drop Signaling] listening on ws://${HOST}:${PORT} (health: /health)`);
});
