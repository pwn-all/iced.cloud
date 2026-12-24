#!/usr/bin/env node
// Reproducible WAN Reconnect Storm & Multi-Hour Continuous Soak Generator for iced.cloud.
// Supports two modes:
//   MODE=storm : Ramp TARGET_ROOMS (2*N TLS 1.3 WSS), hold, simultaneously sever 100% of sockets
//                at STORM_AT_EPOCH_MS, wait STORM_GAP_MS, then reconnect all Host + Peer WS in a
//                thundering-herd burst and report exact recovery percentiles & restoration rate.
//   MODE=soak  : Hold STEADY_ROOMS live TLS 1.3 WSS for SOAK_SECS (e.g. 600s, 14400s, 86400s),
//                continuously churn fresh rooms at CHURN_ROOMS_PER_MIN, and fire periodic
//                reconnect waves every WAVE_INTERVAL_SECS (reconnecting WAVE_FRACTION of held rooms).

import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';

const MODE = process.env.MODE || 'storm';
const TARGET_HOST = process.env.TARGET_HOST || '127.0.0.1';
const TARGET_PORT = Number(process.env.TARGET_PORT || 18443);
const USE_TLS = process.env.USE_TLS !== '0';
const SERVER_IDX = Number(process.env.SERVER_IDX || 0);
const CONCURRENCY = Number(process.env.CONCURRENCY || 80);
const ORIGIN = `${USE_TLS ? 'https' : 'http'}://${TARGET_HOST}:${TARGET_PORT}`;

// Storm params
const TARGET_ROOMS = Number(process.env.TARGET_ROOMS || 1000);
const HOLD_PRE_SECS = Number(process.env.HOLD_PRE_SECS || 15);
const HOLD_POST_SECS = Number(process.env.HOLD_POST_SECS || 20);
const STORM_AT_EPOCH_MS = Number(process.env.STORM_AT_EPOCH_MS || 0);
const STORM_GAP_MS = Number(process.env.STORM_GAP_MS || 1500);

// Soak params
const STEADY_ROOMS = Number(process.env.STEADY_ROOMS || 250);
const SOAK_SECS = Number(process.env.SOAK_SECS || 600);
const CHURN_CONCURRENCY = Number(process.env.CHURN_CONCURRENCY || 4);
const WAVE_INTERVAL_SECS = Number(process.env.WAVE_INTERVAL_SECS || 120);
const WAVE_FRACTION = Number(process.env.WAVE_FRACTION || 0.25);

const httpAgent = USE_TLS
  ? new https.Agent({
      keepAlive: true,
      maxSockets: Math.max(CONCURRENCY * 2, 256),
      maxFreeSockets: 128,
      rejectUnauthorized: false,
    })
  : new http.Agent({
      keepAlive: true,
      maxSockets: Math.max(CONCURRENCY * 2, 256),
      maxFreeSockets: 128,
    });

function postJson(path, body, xff) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(body));
    const mod = USE_TLS ? https : http;
    const req = mod.request(
      {
        host: TARGET_HOST,
        port: TARGET_PORT,
        path,
        method: 'POST',
        agent: httpAgent,
        rejectUnauthorized: false,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': payload.length,
          Origin: ORIGIN,
          'X-Forwarded-For': xff,
        },
        timeout: 20000,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          if (res.statusCode >= 200 && res.statusCode < 300) {
            try {
              resolve(JSON.parse(text));
            } catch (e) {
              reject(new Error(`bad json ${res.statusCode}: ${text.slice(0, 120)}`));
            }
          } else {
            reject(new Error(`HTTP ${res.statusCode} ${path}: ${text.slice(0, 140)}`));
          }
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`HTTP timeout ${path}`)));
    req.on('error', reject);
    req.end(payload);
  });
}

class MinimalWs {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.waiters = [];
    this.queue = [];
    this.closed = false;
    this.pings = 0;

    socket.on('data', (chunk) => this._onData(chunk));
    socket.on('close', () => {
      this.closed = true;
      for (const w of this.waiters.splice(0)) w.reject(new Error('ws closed'));
    });
    socket.on('error', (err) => {
      this.closed = true;
      for (const w of this.waiters.splice(0)) w.reject(err);
    });
  }

  static connect(xff) {
    return new Promise((resolve, reject) => {
      const socket = USE_TLS
        ? tls.connect({ host: TARGET_HOST, port: TARGET_PORT, rejectUnauthorized: false })
        : net.createConnection({ host: TARGET_HOST, port: TARGET_PORT });
      socket.setNoDelay(true);
      const timer = setTimeout(() => {
        socket.destroy();
        reject(new Error('ws connect timeout'));
      }, 20000);

      let hdrBuf = Buffer.alloc(0);
      const key = crypto.randomBytes(16).toString('base64');

      const onHdr = (chunk) => {
        hdrBuf = Buffer.concat([hdrBuf, chunk]);
        const idx = hdrBuf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        clearTimeout(timer);
        socket.off('data', onHdr);
        const hdr = hdrBuf.subarray(0, idx).toString('utf8');
        if (!hdr.startsWith('HTTP/1.1 101')) {
          socket.destroy();
          reject(new Error(`ws upgrade failed: ${hdr.split('\r\n')[0]}`));
          return;
        }
        const ws = new MinimalWs(socket);
        const rest = hdrBuf.subarray(idx + 4);
        if (rest.length > 0) ws._onData(rest);
        resolve(ws);
      };

      const sendUpgrade = () => {
        socket.write(
          `GET /api/v1/signaling HTTP/1.1\r\n` +
            `Host: ${TARGET_HOST}:${TARGET_PORT}\r\n` +
            `Origin: ${ORIGIN}\r\n` +
            `X-Forwarded-For: ${xff}\r\n` +
            `Upgrade: websocket\r\n` +
            `Connection: Upgrade\r\n` +
            `Sec-WebSocket-Key: ${key}\r\n` +
            `Sec-WebSocket-Version: 13\r\n\r\n`
        );
      };
      socket.on(USE_TLS ? 'secureConnect' : 'connect', sendUpgrade);
      socket.on('data', onHdr);
      socket.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  sendFrame(opcode, payloadBuf) {
    if (this.closed) return;
    const len = payloadBuf.length;
    const mask = crypto.randomBytes(4);
    let hdrLen = 6;
    if (len >= 126 && len <= 65535) hdrLen = 8;
    else if (len > 65535) hdrLen = 14;
    const frame = Buffer.allocUnsafe(hdrLen + len);
    frame[0] = 0x80 | opcode;
    let off = 2;
    if (len < 126) {
      frame[1] = 0x80 | len;
    } else if (len <= 65535) {
      frame[1] = 0x80 | 126;
      frame.writeUInt16BE(len, 2);
      off = 4;
    } else {
      frame[1] = 0x80 | 127;
      frame.writeBigUInt64BE(BigInt(len), 2);
      off = 10;
    }
    mask.copy(frame, off);
    off += 4;
    for (let i = 0; i < len; i++) {
      frame[off + i] = payloadBuf[i] ^ mask[i & 3];
    }
    this.socket.write(frame);
  }

  sendJson(obj) {
    this.sendFrame(0x1, Buffer.from(JSON.stringify(obj), 'utf8'));
  }

  _onData(chunk) {
    this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
    while (this.buf.length >= 2) {
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        len = Number(this.buf.readBigUInt64BE(2));
        off = 10;
      }
      if (masked) off += 4;
      if (this.buf.length < off + len) return;
      const payload = Buffer.from(this.buf.subarray(off, off + len));
      this.buf = this.buf.subarray(off + len);

      if (opcode === 0x9) {
        this.pings += 1;
        this.sendFrame(0xa, payload);
      } else if (opcode === 0x8) {
        this.closed = true;
        this.socket.end();
        return;
      } else if (opcode === 0x1) {
        let msg;
        try {
          msg = JSON.parse(payload.toString('utf8'));
        } catch {
          continue;
        }
        if (msg.type === 'ping') {
          this.pings += 1;
          this.sendJson({ type: 'pong' });
          continue;
        }
        let matched = false;
        for (let i = 0; i < this.waiters.length; i++) {
          if (this.waiters[i].pred(msg)) {
            const w = this.waiters.splice(i, 1)[0];
            clearTimeout(w.timer);
            w.resolve(msg);
            matched = true;
            break;
          }
        }
        if (!matched) {
          this.queue.push(msg);
          if (this.queue.length > 32) this.queue.shift();
        }
      }
    }
  }

  waitFor(pred, timeoutMs = 20000) {
    for (let i = 0; i < this.queue.length; i++) {
      if (pred(this.queue[i])) return Promise.resolve(this.queue.splice(i, 1)[0]);
    }
    if (this.closed) return Promise.reject(new Error('ws closed'));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.findIndex((w) => w.timer === timer);
        if (idx >= 0) this.waiters.splice(idx, 1);
        reject(new Error('ws wait timeout'));
      }, timeoutMs);
      this.waiters.push({ pred, resolve, reject, timer });
    });
  }

  destroy() {
    this.closed = true;
    this.socket.destroy();
  }
}

function ipFor(idx, salt = 0) {
  const n = (SERVER_IDX * 500000 + salt * 100000 + idx) % (250 * 250 * 250);
  const a = 10 + (SERVER_IDX % 4);
  const b = (Math.floor(n / 62500) % 250) + 1;
  const c = (Math.floor(n / 250) % 250) + 1;
  const d = (n % 250) + 1;
  return `${a}.${b}.${c}.${d}`;
}

function pct(arr, p) {
  if (!arr.length) return 0;
  const s = [...arr].sort((a, b) => a - b);
  return Math.round(s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))] * 10) / 10;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function createAndJoinRoom(idx, salt = 0, ttl = 3600) {
  const hostIp = ipFor(idx * 2 + 1, salt);
  const peerIp = ipFor(idx * 2 + 2, salt);
  let hostWs = null;
  let peerWs = null;
  try {
    const created = await postJson(
      '/api/v1/rooms',
      { connection_mode: 'local_network_only', explicit_relay_consent: false, ttl_seconds: ttl },
      hostIp
    );
    hostWs = await MinimalWs.connect(hostIp);
    hostWs.sendJson({ type: 'auth_host', room_id: created.room_id, host_token: created.host_token });
    await hostWs.waitFor((m) => m.type === 'authenticated');

    const adm = await postJson(
      '/api/v1/rooms/admission',
      { room_id: created.room_id, browser_family: 'Chrome', os_label: 'Linux' },
      peerIp
    );
    peerWs = await MinimalWs.connect(peerIp);
    peerWs.sendJson({ type: 'auth_peer', room_id: created.room_id, admission_token: adm.admission_token });
    const [pj] = await Promise.all([
      hostWs.waitFor((m) => m.type === 'peer_joined'),
      peerWs.waitFor((m) => m.type === 'authenticated'),
    ]);
    const peerId = pj.peer_id || adm.peer_id;

    const t0 = performance.now();
    peerWs.sendJson({ type: 'crypto_client_hello', payload: 'pake-hello' });
    await hostWs.waitFor((m) => m.type === 'crypto_client_hello');
    const relayMs = performance.now() - t0;

    hostWs.sendJson({
      type: 'host_auth_outcome',
      peer_id: peerId,
      authenticated: true,
      sas_code: 'AAAA-BBBB-CCCC',
    });
    await peerWs.waitFor((m) => m.type === 'peer_auth_updated');
    hostWs.sendJson({ type: 'host_approve_peer', peer_id: peerId });
    await peerWs.waitFor((m) => m.type === 'peer_approved');

    return {
      roomId: created.room_id,
      hostToken: created.host_token,
      expiresAt: Date.parse(created.expires_at),
      hostIp,
      peerIp,
      hostWs,
      peerWs,
      relayMs,
    };
  } catch (err) {
    if (hostWs) hostWs.destroy();
    if (peerWs) peerWs.destroy();
    throw err;
  }
}

async function reconnectRoom(room) {
  const t0 = performance.now();
  let newHostWs = null;
  let newPeerWs = null;
  try {
    // Reconnect Host WS first (reclaims host lease with bumped fencing generation)
    newHostWs = await MinimalWs.connect(room.hostIp);
    newHostWs.sendJson({ type: 'auth_host', room_id: room.roomId, host_token: room.hostToken });
    await newHostWs.waitFor((m) => m.type === 'authenticated');

    // Re-admit & reconnect Peer WS over fresh TLS 1.3 handshake
    const adm = await postJson(
      '/api/v1/rooms/admission',
      { room_id: room.roomId, browser_family: 'Chrome', os_label: 'Linux' },
      room.peerIp
    );
    newPeerWs = await MinimalWs.connect(room.peerIp);
    newPeerWs.sendJson({ type: 'auth_peer', room_id: room.roomId, admission_token: adm.admission_token });
    await Promise.all([
      newHostWs.waitFor((m) => m.type === 'peer_joined'),
      newPeerWs.waitFor((m) => m.type === 'authenticated'),
    ]);
    const dtMs = performance.now() - t0;
    room.hostWs = newHostWs;
    room.peerWs = newPeerWs;
    return dtMs;
  } catch (err) {
    if (newHostWs) newHostWs.destroy();
    if (newPeerWs) newPeerWs.destroy();
    throw err;
  }
}

async function runPool(items, concurrency, fn) {
  let next = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (true) {
      const i = next++;
      if (i >= items.length) return;
      await fn(items[i], i);
    }
  });
  await Promise.all(workers);
}

async function runStormMode() {
  const rooms = [];
  const initErrors = new Map();
  const tRamp0 = performance.now();
  await runPool(Array.from({ length: TARGET_ROOMS }, (_, i) => i), CONCURRENCY, async (i) => {
    try {
      rooms.push(await createAndJoinRoom(i, 1));
    } catch (e) {
      const k = String(e.message || e).slice(0, 80);
      initErrors.set(k, (initErrors.get(k) || 0) + 1);
    }
  });
  console.log(
    JSON.stringify({
      phase: 'storm_pre_ramp',
      server_idx: SERVER_IDX,
      target_rooms: TARGET_ROOMS,
      established_rooms: rooms.length,
      open_ws: rooms.length * 2,
      ramp_secs: Math.round((performance.now() - tRamp0) / 10) / 100,
      errors: [...initErrors.entries()].slice(0, 5),
    })
  );

  // Wait until synchronized storm trigger time (or HOLD_PRE_SECS)
  if (STORM_AT_EPOCH_MS > Date.now()) {
    await sleep(STORM_AT_EPOCH_MS - Date.now());
  } else {
    await sleep(HOLD_PRE_SECS * 1000);
  }

  // THUNDERING HERD: simultaneously sever 100% of TLS 1.3 sockets!
  for (const r of rooms) {
    r.hostWs.destroy();
    r.peerWs.destroy();
  }
  await sleep(STORM_GAP_MS);

  const tStorm0 = performance.now();
  const recLatencies = [];
  const recErrors = new Map();
  let restored = 0;
  await runPool(rooms, CONCURRENCY, async (r) => {
    try {
      const ms = await reconnectRoom(r);
      recLatencies.push(ms);
      restored += 1;
    } catch (e) {
      const k = String(e.message || e).slice(0, 80);
      recErrors.set(k, (recErrors.get(k) || 0) + 1);
    }
  });
  const stormWallSecs = Math.round((performance.now() - tStorm0) / 10) / 100;

  await sleep(HOLD_POST_SECS * 1000);
  let aliveAfter = 0;
  let totalPings = 0;
  for (const r of rooms) {
    if (!r.hostWs.closed) aliveAfter += 1;
    if (!r.peerWs.closed) aliveAfter += 1;
    totalPings += r.hostWs.pings + r.peerWs.pings;
    r.hostWs.destroy();
    r.peerWs.destroy();
  }

  console.log(
    JSON.stringify({
      phase: 'storm_complete',
      server_idx: SERVER_IDX,
      storm_rooms: rooms.length,
      restored_rooms: restored,
      restored_ws: restored * 2,
      restoration_pct: Math.round((restored / Math.max(rooms.length, 1)) * 10000) / 100,
      storm_wall_secs: stormWallSecs,
      reconnects_per_sec: Math.round(((restored * 2) / Math.max(stormWallSecs, 0.1)) * 10) / 10,
      reconnect_ms: {
        p50: pct(recLatencies, 50),
        p95: pct(recLatencies, 95),
        p99: pct(recLatencies, 99),
      },
      alive_ws_after_post_hold: aliveAfter,
      pings_after_storm: totalPings,
      errors: [...recErrors.entries()].slice(0, 5),
    })
  );
  process.exit(0);
}

async function runSoakMode() {
  const heldRooms = [];
  const initErrors = new Map();
  await runPool(Array.from({ length: STEADY_ROOMS }, (_, i) => i), CONCURRENCY, async (i) => {
    try {
      heldRooms.push(await createAndJoinRoom(i, 2, SOAK_SECS + 900));
    } catch (e) {
      const k = String(e.message || e).slice(0, 80);
      initErrors.set(k, (initErrors.get(k) || 0) + 1);
    }
  });

  const startMs = Date.now();
  const endMs = startMs + SOAK_SECS * 1000;
  if (heldRooms.some((r) => r.expiresAt < endMs)) {
    throw new Error(
      `The server ends rooms before the soak does. Set ICED_MAX_ROOM_LIFETIME_SECS to ${SOAK_SECS + 900} or more, or lower SOAK_SECS.`
    );
  }
  let churnOk = 0;
  let churnFail = 0;
  let waveCount = 0;
  let waveRestored = 0;
  let waveFailed = 0;
  const relaySamples = [];
  const waveLatencies = [];
  let churnSeq = 10000;

  // Background continuous room-lifecycle churn workers
  const churnWorkers = Array.from({ length: CHURN_CONCURRENCY }, async () => {
    while (Date.now() < endMs) {
      const id = churnSeq++;
      let r = null;
      try {
        r = await createAndJoinRoom(id, 3);
        if (relaySamples.length < 5000) relaySamples.push(r.relayMs);
        await sleep(500);
        const res = await postJson(
          '/api/v1/rooms/close',
          { room_id: r.roomId, host_token: r.hostToken },
          r.hostIp
        );
        if (res.closed !== true) throw new Error('room not closed');
        churnOk += 1;
      } catch {
        churnFail += 1;
        await sleep(250);
      } finally {
        r?.hostWs.destroy();
        r?.peerWs.destroy();
      }
    }
  });

  // Periodic reconnect waves across a slice of held rooms
  let waveOffset = 0;
  while (heldRooms.length > 0 && Date.now() + WAVE_INTERVAL_SECS * 1000 <= endMs) {
    await sleep(WAVE_INTERVAL_SECS * 1000);
    if (Date.now() >= endMs) break;
    waveCount += 1;
    const sliceLen = Math.max(1, Math.floor(heldRooms.length * WAVE_FRACTION));
    const batch = [];
    for (let k = 0; k < sliceLen; k++) {
      batch.push(heldRooms[(waveOffset + k) % heldRooms.length]);
    }
    waveOffset = (waveOffset + sliceLen) % Math.max(heldRooms.length, 1);

    for (const r of batch) {
      r.hostWs.destroy();
      r.peerWs.destroy();
    }
    await sleep(1000);
    await runPool(batch, Math.min(CONCURRENCY, 40), async (r) => {
      try {
        const ms = await reconnectRoom(r);
        waveLatencies.push(ms);
        waveRestored += 1;
      } catch {
        waveFailed += 1;
      }
    });
  }

  // Wait remaining soak time
  if (Date.now() < endMs) {
    await sleep(endMs - Date.now());
  }
  await Promise.all(churnWorkers);

  let aliveHeldWs = 0;
  let heldPings = 0;
  for (const r of heldRooms) {
    if (!r.hostWs.closed) aliveHeldWs += 1;
    if (!r.peerWs.closed) aliveHeldWs += 1;
    heldPings += r.hostWs.pings + r.peerWs.pings;
    r.hostWs.destroy();
    r.peerWs.destroy();
  }

  console.log(
    JSON.stringify({
      phase: 'soak_complete',
      server_idx: SERVER_IDX,
      duration_secs: Math.round((Date.now() - startMs) / 1000),
      held_rooms: heldRooms.length,
      alive_held_ws_at_end: aliveHeldWs,
      held_pings_answered: heldPings,
      churn_rooms_ok: churnOk,
      churn_rooms_fail: churnFail,
      reconnect_waves: waveCount,
      wave_rooms_restored: waveRestored,
      wave_rooms_failed: waveFailed,
      churn_wan_relay_ms: {
        p50: pct(relaySamples, 50),
        p95: pct(relaySamples, 95),
        p99: pct(relaySamples, 99),
      },
      wave_reconnect_ms: {
        p50: pct(waveLatencies, 50),
        p95: pct(waveLatencies, 95),
        p99: pct(waveLatencies, 99),
      },
      init_errors: [...initErrors.entries()].slice(0, 5),
    })
  );
  process.exit(0);
}

if (MODE === 'soak') {
  runSoakMode().catch((e) => {
    console.error(e);
    process.exit(1);
  });
} else {
  runStormMode().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
