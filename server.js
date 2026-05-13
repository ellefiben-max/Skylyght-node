const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { DatabaseSync } = require("node:sqlite");

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, "public");
const DATA_DIR = path.join(ROOT, "data");
const DB_FILE = process.env.SKYLIGHT_DB_PATH || path.join(DATA_DIR, "skylight.sqlite");
const PIN_FILE = path.join(DATA_DIR, "web-admin-pin.txt");
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || "127.0.0.1";
const MAX_BODY = 128 * 1024;
const SESSION_MS = 8 * 60 * 60 * 1000;
const PIN_LOCK_MS = 60 * 1000;
const PIN_MAX_FAILS = 5;

fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(DB_FILE);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS app_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS boards (
    board_id TEXT PRIMARY KEY,
    board_secret_hash TEXT NOT NULL DEFAULT '',
    claimed INTEGER NOT NULL DEFAULT 0,
    device_name TEXT NOT NULL DEFAULT 'Skylight 100',
    group_name TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT 'waveshare-main',
    firmware_version TEXT NOT NULL DEFAULT 'unknown',
    pairing_code TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT,
    cloud_json TEXT NOT NULL,
    status_json TEXT NOT NULL,
    settings_json TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    board_id TEXT NOT NULL REFERENCES boards(board_id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    acked_at TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_commands_board_pending ON commands(board_id, acked_at, id);
  CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    board_id TEXT NOT NULL REFERENCES boards(board_id) ON DELETE CASCADE,
    ts TEXT NOT NULL,
    src TEXT NOT NULL,
    lvl TEXT NOT NULL,
    msg TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_logs_board_id ON logs(board_id, id);
  CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event TEXT NOT NULL,
    details_json TEXT NOT NULL
  );
`);

const sessions = new Map();
const pinFailures = new Map();

function getAdminPin() {
  if (process.env.SKYLIGHT_WEB_PIN) return process.env.SKYLIGHT_WEB_PIN;
  if (fs.existsSync(PIN_FILE)) return fs.readFileSync(PIN_FILE, "utf8").trim();
  const pin = String(crypto.randomInt(100000, 999999));
  fs.writeFileSync(PIN_FILE, pin, { mode: 0o600 });
  console.log(`[security] Generated Skylight web admin PIN: ${pin}`);
  console.log("[security] Set SKYLIGHT_WEB_PIN in production instead of using the generated development PIN.");
  return pin;
}

const ADMIN_PIN = getAdminPin();

function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

function hashSecret(secret) {
  return crypto.createHash("sha256").update(String(secret)).digest("hex");
}

function readState() {
  const state = defaultState();
  const active = db.prepare("SELECT value FROM app_meta WHERE key = 'activeBoardId'").get();
  state.activeBoardId = active ? active.value : null;

  const boardRows = db.prepare("SELECT * FROM boards").all();
  for (const row of boardRows) {
    state.boards[row.board_id] = {
      boardId: row.board_id,
      boardSecretHash: row.board_secret_hash,
      claimed: !!row.claimed,
      firmwareVersion: row.firmware_version,
      model: row.model,
      deviceName: row.device_name,
      groupName: row.group_name,
      pairingCode: row.pairing_code,
      cloud: JSON.parse(row.cloud_json),
      status: JSON.parse(row.status_json),
      settings: JSON.parse(row.settings_json),
      logs: [],
      commands: [],
      commandSeq: 0,
      lastSeenAt: row.last_seen_at
    };
  }

  for (const board of Object.values(state.boards)) {
    board.logs = db.prepare("SELECT ts, src, lvl, msg FROM logs WHERE board_id = ? ORDER BY id DESC LIMIT 200").all(board.boardId).reverse();
    board.commands = db.prepare("SELECT id, type, payload_json, created_at FROM commands WHERE board_id = ? AND acked_at IS NULL ORDER BY id ASC").all(board.boardId)
      .map(c => ({ id: c.id, type: c.type, payload: JSON.parse(c.payload_json), createdAt: c.created_at }));
    board.commandSeq = board.commands.reduce((max, c) => Math.max(max, Number(c.id) || 0), 0);
  }
  state.audit = db.prepare("SELECT ts, event, details_json FROM audit ORDER BY id DESC LIMIT 500").all()
    .reverse()
    .map(row => ({ ts: row.ts, event: row.event, ...JSON.parse(row.details_json) }));
  return state;
}

function writeState(state) {
  db.exec("BEGIN IMMEDIATE");
  try {
    if (state.activeBoardId) {
      db.prepare("INSERT INTO app_meta(key,value) VALUES('activeBoardId', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
        .run(state.activeBoardId);
    }
    const upsertBoard = db.prepare(`
      INSERT INTO boards(board_id, board_secret_hash, claimed, device_name, group_name, model, firmware_version, pairing_code, last_seen_at, cloud_json, status_json, settings_json)
      VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(board_id) DO UPDATE SET
        board_secret_hash = excluded.board_secret_hash,
        claimed = excluded.claimed,
        device_name = excluded.device_name,
        group_name = excluded.group_name,
        model = excluded.model,
        firmware_version = excluded.firmware_version,
        pairing_code = excluded.pairing_code,
        last_seen_at = excluded.last_seen_at,
        cloud_json = excluded.cloud_json,
        status_json = excluded.status_json,
        settings_json = excluded.settings_json
    `);
    for (const b of Object.values(state.boards)) {
      upsertBoard.run(
        b.boardId,
        b.boardSecretHash || "",
        b.claimed ? 1 : 0,
        b.deviceName || "Skylight 100",
        b.groupName || "",
        b.model || "waveshare-main",
        b.firmwareVersion || "unknown",
        b.pairingCode || "",
        b.lastSeenAt || null,
        JSON.stringify(b.cloud || {}),
        JSON.stringify(b.status || {}),
        JSON.stringify(b.settings || {})
      );

      db.prepare("DELETE FROM logs WHERE board_id = ?").run(b.boardId);
      const insertLog = db.prepare("INSERT INTO logs(board_id, ts, src, lvl, msg) VALUES(?, ?, ?, ?, ?)");
      for (const log of (b.logs || []).slice(-200)) {
        insertLog.run(b.boardId, log.ts || nowIso(), String(log.src || ""), String(log.lvl || "INFO"), String(log.msg || ""));
      }
    }
    db.prepare("DELETE FROM audit").run();
    const insertAudit = db.prepare("INSERT INTO audit(ts, event, details_json) VALUES(?, ?, ?)");
    for (const row of (state.audit || []).slice(-500)) {
      const { ts, event, ...details } = row;
      insertAudit.run(ts || nowIso(), event || "event", JSON.stringify(details));
    }
    db.exec("COMMIT");
  } catch (err) {
    db.exec("ROLLBACK");
    throw err;
  }
}

function defaultState() {
  return {
    activeBoardId: null,
    boards: {},
    audit: []
  };
}

function nowIso() {
  return new Date().toISOString();
}

function defaultBoard(boardId = "demo") {
  const d = new Date();
  return {
    boardId,
    boardSecretHash: "",
    claimed: false,
    firmwareVersion: "unknown",
    model: "waveshare-main",
    deviceName: "Skylight 100",
    groupName: "",
    pairingCode: "",
    cloud: {
      boardId,
      pairingCode: "",
      cloudUrl: "",
      deviceName: "Skylight 100",
      groupName: "",
      cloudEnabled: true,
      claimed: false,
      pushErrorsEnabled: true,
      lastCloudStatus: "Waiting for board heartbeat",
      lastCloudAttemptMs: 0,
      lastCloudOkMs: 0
    },
    status: {
      time: {
        valid: true,
        ntpSynced: false,
        year: d.getFullYear(),
        month: d.getMonth() + 1,
        day: d.getDate(),
        hour: d.getHours(),
        minute: d.getMinutes(),
        second: d.getSeconds(),
        dateText: d.toLocaleDateString(),
        timeText: d.toLocaleTimeString(),
        timestamp: nowIso()
      },
      rtcHealth: {
        present: true,
        timeValid: true,
        lostPower: false,
        i2cHealthy: true,
        faultActive: false,
        acknowledged: true,
        faultBits: 0,
        summary: "Cloud shadow"
      },
      sun: { sunrise: "06:00", sunset: "19:00", fromAPI: false },
      wifi: { apSSID: "SKYLIGHT100", apIP: "", staIP: "", clients: 0, apRunning: false, staConnected: true },
      location: { cityName: "Milwaukee", tzLabel: "Central", lat: 43.0389, lon: -87.9065, tz: -6, autoDst: true },
      fw: "unknown",
      freeMem: 0,
      freePsram: 0,
      logCount: 0,
      relays: [
        { id: 1, name: "Light 1", isLight: true, isFan: false, on: false, mode: 0, modeLabel: "AUTO", wattage: 0, overrideUntil: 0, overrideActive: false, overrideText: "" },
        { id: 2, name: "Light 2", isLight: true, isFan: false, on: false, mode: 0, modeLabel: "AUTO", wattage: 0, overrideUntil: 0, overrideActive: false, overrideText: "" },
        { id: 3, name: "Light 3", isLight: true, isFan: false, on: false, mode: 0, modeLabel: "AUTO", wattage: 0, overrideUntil: 0, overrideActive: false, overrideText: "" },
        { id: 4, name: "Fan 1", isLight: false, isFan: true, on: false, mode: 0, modeLabel: "AUTO", wattage: 0, overrideUntil: 0, overrideActive: false, overrideText: "" },
        { id: 5, name: "Fan 2", isLight: false, isFan: true, on: false, mode: 0, modeLabel: "AUTO", wattage: 0, overrideUntil: 0, overrideActive: false, overrideText: "" },
        { id: 6, name: "Fan 3", isLight: false, isFan: true, on: false, mode: 0, modeLabel: "AUTO", wattage: 0, overrideUntil: 0, overrideActive: false, overrideText: "" }
      ],
      lightSchedules: [
        { relayId: 1, enabled: true, onTrigger: 0, onOffsetMin: 0, onFixed: "19:00", offTrigger: 1, offOffsetMin: 0, offFixed: "06:30" },
        { relayId: 2, enabled: true, onTrigger: 0, onOffsetMin: 0, onFixed: "19:00", offTrigger: 1, offOffsetMin: 0, offFixed: "06:30" },
        { relayId: 3, enabled: true, onTrigger: 0, onOffsetMin: 0, onFixed: "19:00", offTrigger: 1, offOffsetMin: 0, offFixed: "06:30" }
      ],
      fanSchedule: { enabled: true, hoursPerDay: 5, intervalMin: 15, windowType: 0, windowStartOffsetMin: 0, windowEndOffsetMin: 0, winStart: "08:00", winEnd: "17:00" },
      fanRelaySchedules: []
    },
    settings: {
      apSSID: "SKYLIGHT100",
      apPass: "",
      wifiSsid: "",
      wifiPass: "",
      lat: 43.0389,
      lon: -87.9065,
      tz: -6,
      autoDst: true,
      cityName: "Milwaukee",
      tzLabel: "Central",
      cloud: {}
    },
    logs: [],
    commands: [],
    commandSeq: 0,
    lastSeenAt: null
  };
}

function activeBoard(state) {
  if (!state.activeBoardId) {
    const b = defaultBoard("demo");
    state.activeBoardId = b.boardId;
    state.boards[b.boardId] = b;
  }
  if (!state.boards[state.activeBoardId]) state.boards[state.activeBoardId] = defaultBoard(state.activeBoardId);
  return state.boards[state.activeBoardId];
}

function json(res, code, body, extra = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(code, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...securityHeaders(),
    ...extra
  });
  res.end(payload);
}

function text(res, code, body) {
  res.writeHead(code, { "Content-Type": "text/plain; charset=utf-8", ...securityHeaders() });
  res.end(body);
}

function securityHeaders() {
  return {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
  };
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", chunk => {
      body += chunk;
      if (body.length > MAX_BODY) {
        reject(Object.assign(new Error("Request body too large"), { status: 413 }));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!body) return resolve({});
      try { resolve(JSON.parse(body)); }
      catch { reject(Object.assign(new Error("Invalid JSON"), { status: 400 })); }
    });
    req.on("error", reject);
  });
}

function clientKey(req) {
  return req.socket.remoteAddress || "unknown";
}

function checkPin(req) {
  const key = clientKey(req);
  const failure = pinFailures.get(key);
  if (failure && failure.count >= PIN_MAX_FAILS && Date.now() - failure.lockedAt < PIN_LOCK_MS) {
    return false;
  }
  const supplied = req.headers["x-admin-pin"];
  const ok = safeEqual(supplied, ADMIN_PIN);
  if (ok) {
    pinFailures.delete(key);
    return true;
  }
  const next = failure || { count: 0, lockedAt: 0 };
  next.count += 1;
  if (next.count >= PIN_MAX_FAILS) next.lockedAt = Date.now();
  pinFailures.set(key, next);
  return false;
}

function requirePin(req, res) {
  if (checkPin(req)) return true;
  json(res, 403, { status: "error", message: "Invalid admin PIN" });
  return false;
}

function validateBoard(req, board) {
  const id = req.headers["x-skylight-board-id"];
  const secret = req.headers["x-skylight-board-secret"];
  return id && secret && id === board.boardId && safeEqual(hashSecret(secret), board.boardSecretHash);
}

function queueCommand(board, type, payload) {
  const createdAt = nowIso();
  const result = db.prepare("INSERT INTO commands(board_id, type, payload_json, created_at) VALUES(?, ?, ?, ?)")
    .run(board.boardId, type, JSON.stringify(payload || {}), createdAt);
  const cmd = { id: Number(result.lastInsertRowid), type, payload, createdAt };
  board.commands.push(cmd);
  return cmd;
}

function audit(state, event, details = {}) {
  state.audit.push({ ts: nowIso(), event, ...details });
  state.audit = state.audit.slice(-500);
}

function boardFromHeadersOrActive(req, state) {
  const id = req.headers["x-skylight-board-id"] || state.activeBoardId || "demo";
  if (!state.activeBoardId) state.activeBoardId = id;
  if (!state.boards[id]) state.boards[id] = defaultBoard(id);
  return state.boards[id];
}

function updateClock(board) {
  const d = new Date();
  board.status.time = {
    ...board.status.time,
    year: d.getFullYear(),
    month: d.getMonth() + 1,
    day: d.getDate(),
    hour: d.getHours(),
    minute: d.getMinutes(),
    second: d.getSeconds(),
    dateText: d.toLocaleDateString(),
    timeText: d.toLocaleTimeString(),
    timestamp: nowIso()
  };
}

function coerceInt(v, min, max, fallback = min) {
  const n = Number.parseInt(v, 10);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function validHHMM(s) {
  return typeof s === "string" && /^\d{2}:\d{2}$/.test(s) &&
    Number(s.slice(0, 2)) <= 23 && Number(s.slice(3, 5)) <= 59;
}

function serveStatic(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const cleanPath = url.pathname === "/" ? "/index.html" : decodeURIComponent(url.pathname);
  const filePath = path.normalize(path.join(PUBLIC_DIR, cleanPath));
  if (!filePath.startsWith(PUBLIC_DIR)) return text(res, 403, "Forbidden");
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) return false;
  const ext = path.extname(filePath).toLowerCase();
  const types = { ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "application/javascript; charset=utf-8", ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml" };
  res.writeHead(200, { "Content-Type": types[ext] || "application/octet-stream", "Cache-Control": ext === ".html" ? "no-store" : "public, max-age=3600", ...securityHeaders() });
  fs.createReadStream(filePath).pipe(res);
  return true;
}

async function handleApi(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const state = readState();
  const board = boardFromHeadersOrActive(req, state);

  if (req.method === "OPTIONS") return json(res, 204, {});

  if (url.pathname === "/api/boards" && req.method === "GET") {
    if (!state.activeBoardId || Object.keys(state.boards).length === 0) {
      activeBoard(state);
      writeState(state);
    }
    return json(res, 200, {
      activeBoardId: state.activeBoardId,
      boards: Object.values(state.boards).map(b => ({
        boardId: b.boardId,
        deviceName: b.deviceName,
        groupName: b.groupName,
        model: b.model,
        firmwareVersion: b.firmwareVersion,
        lastSeenAt: b.lastSeenAt,
        claimed: b.claimed,
        pendingCommands: b.commands.length
      }))
    });
  }

  if (url.pathname === "/api/boards/bootstrap" && req.method === "POST") {
    const body = await readBody(req);
    if (!body.boardId || !body.boardSecret) return json(res, 400, { status: "error", message: "Missing board identity" });
    const b = state.boards[body.boardId] || defaultBoard(body.boardId);
    if (b.boardSecretHash && !safeEqual(b.boardSecretHash, hashSecret(body.boardSecret))) {
      return json(res, 403, { status: "error", message: "Board secret rejected" });
    }
    b.boardSecretHash = hashSecret(body.boardSecret);
    b.boardId = body.boardId;
    b.pairingCode = String(body.pairingCode || b.pairingCode || "");
    b.deviceName = String(body.deviceName || b.deviceName || "Skylight 100").slice(0, 80);
    b.groupName = String(body.groupName || b.groupName || "").slice(0, 80);
    b.model = String(body.model || b.model || "waveshare-main").slice(0, 80);
    b.firmwareVersion = String(body.firmwareVersion || body.fw || b.firmwareVersion || "").slice(0, 80);
    b.claimed = true;
    b.lastSeenAt = nowIso();
    b.cloud = { ...b.cloud, ...body, boardSecret: undefined, claimed: true, lastCloudStatus: "Cloud connected" };
    b.status.cloud = b.cloud;
    b.status.fw = b.firmwareVersion;
    state.boards[b.boardId] = b;
    state.activeBoardId = b.boardId;
    audit(state, "board.bootstrap", { boardId: b.boardId });
    writeState(state);
    return json(res, 200, { status: "ok", claimed: true });
  }

  if (url.pathname === "/api/boards/heartbeat" && req.method === "POST") {
    const body = await readBody(req);
    if (!validateBoard(req, board)) return json(res, 403, { status: "error", message: "Board auth failed" });
    board.lastSeenAt = nowIso();
    board.claimed = true;
    board.status.cloud = { ...board.status.cloud, ...body, claimed: true, lastCloudStatus: "Cloud connected" };
    board.cloud = { ...board.cloud, ...body, claimed: true, lastCloudStatus: "Cloud connected" };
    board.status.wifi = { ...board.status.wifi, staConnected: !!body.wifiConnected, staIP: body.staIp || board.status.wifi.staIP };
    board.status.logCount = Number(body.logCount || board.logs.length || 0);
    audit(state, "board.heartbeat", { boardId: board.boardId });
    writeState(state);
    return json(res, 200, { status: "ok", claimed: true, commandsPending: board.commands.length });
  }

  if (url.pathname === "/api/boards/logs" && req.method === "POST") {
    const body = await readBody(req);
    if (!validateBoard(req, board)) return json(res, 403, { status: "error", message: "Board auth failed" });
    board.logs = Array.isArray(body.logs) ? body.logs.slice(-200) : board.logs;
    board.status.logCount = board.logs.length;
    board.lastSeenAt = nowIso();
    writeState(state);
    return json(res, 200, { status: "ok" });
  }

  if (url.pathname === "/api/boards/error" && req.method === "POST") {
    const body = await readBody(req);
    if (!validateBoard(req, board)) return json(res, 403, { status: "error", message: "Board auth failed" });
    board.logs.push({ ts: nowIso(), src: body.source || "CLOUD", lvl: body.severity || "ERROR", msg: body.message || "Board error" });
    board.logs = board.logs.slice(-200);
    board.lastSeenAt = nowIso();
    writeState(state);
    return json(res, 200, { status: "ok" });
  }

  if (url.pathname === "/api/boards/commands" && req.method === "GET") {
    if (!validateBoard(req, board)) return json(res, 403, { status: "error", message: "Board auth failed" });
    return json(res, 200, { commands: board.commands });
  }

  if (url.pathname === "/api/boards/commands/ack" && req.method === "POST") {
    const body = await readBody(req);
    if (!validateBoard(req, board)) return json(res, 403, { status: "error", message: "Board auth failed" });
    const acked = new Set(Array.isArray(body.ids) ? body.ids.map(Number) : []);
    board.commands = board.commands.filter(c => !acked.has(c.id));
    const ack = db.prepare("UPDATE commands SET acked_at = ? WHERE board_id = ? AND id = ?");
    for (const id of acked) ack.run(nowIso(), board.boardId, id);
    writeState(state);
    return json(res, 200, { status: "ok" });
  }

  if (url.pathname === "/api/status" && req.method === "GET") {
    updateClock(board);
    board.status.cloud = board.cloud;
    return json(res, 200, board.status);
  }

  if (url.pathname === "/api/settings" && req.method === "GET") {
    return json(res, 200, { ...board.settings, cloud: board.cloud });
  }

  if (url.pathname === "/api/cities" && req.method === "GET") {
    return json(res, 200, { cities: [
      { index: 0, city: "Milwaukee", tzLabel: "Central", lat: 43.0389, lon: -87.9065, tz: -6, autoDst: true },
      { index: 1, city: "Chicago", tzLabel: "Central", lat: 41.8781, lon: -87.6298, tz: -6, autoDst: true },
      { index: 2, city: "New York", tzLabel: "Eastern", lat: 40.7128, lon: -74.0060, tz: -5, autoDst: true },
      { index: 3, city: "Los Angeles", tzLabel: "Pacific", lat: 34.0522, lon: -118.2437, tz: -8, autoDst: true }
    ] });
  }

  if (url.pathname === "/api/log" && req.method === "GET") {
    const max = coerceInt(url.searchParams.get("max"), 1, 200, 100);
    return json(res, 200, { log: board.logs.slice(-max).reverse() });
  }

  if (url.pathname === "/api/schedule/fans" && req.method === "GET") {
    const relayId = Number(url.searchParams.get("relayId"));
    if (relayId) {
      const custom = board.status.fanRelaySchedules.find(s => Number(s.relayId) === relayId);
      return json(res, 200, custom || { relayId, ...board.status.fanSchedule, custom: false });
    }
    return json(res, 200, { fanSchedule: board.status.fanSchedule, relaySchedules: board.status.fanRelaySchedules });
  }

  if (url.pathname === "/api/schedule/lights" && req.method === "GET") {
    const relayId = Number(url.searchParams.get("relayId"));
    if (relayId) return json(res, 200, { light: board.status.lightSchedules.find(s => Number(s.relayId) === relayId) || null });
    return json(res, 200, { lights: board.status.lightSchedules });
  }

  const writeRoutes = new Set([
    "/api/relay", "/api/settings", "/api/cloud", "/api/log/clear", "/api/time",
    "/api/schedule/lights", "/api/schedule/fans", "/api/reboot", "/api/reset", "/api/rtc/ack"
  ]);
  if (writeRoutes.has(url.pathname) && req.method === "POST") {
    if (!requirePin(req, res)) return;
    const body = await readBody(req);

    if (url.pathname === "/api/relay") {
      const relayId = coerceInt(body.relayId, 1, 6, 0);
      const mode = coerceInt(body.mode, 0, 2, 0);
      const relay = board.status.relays.find(r => Number(r.id) === relayId);
      if (!relay) return json(res, 404, { status: "error", message: "Relay not found" });
      relay.mode = mode;
      relay.modeLabel = ["AUTO", "MANUAL_ON", "MANUAL_OFF"][mode];
      relay.on = mode === 1 ? true : mode === 2 ? false : relay.on;
      relay.overrideUntil = Number(body.override || 0);
      queueCommand(board, "relay.setMode", { relayId, mode, override: relay.overrideUntil });
      audit(state, "ui.relay", { boardId: board.boardId, relayId, mode });
      writeState(state);
      return json(res, 200, { status: "ok", message: "Relay command queued" });
    }

    if (url.pathname === "/api/schedule/lights") {
      const normalize = s => ({
        relayId: Number(s.relayId || 0),
        enabled: s.enabled !== false,
        onTrigger: coerceInt(s.onTrigger, 0, 2, 0),
        onOffsetMin: coerceInt(s.onOffsetMin ?? s.onOffset, -720, 720, 0),
        onFixed: validHHMM(s.onFixed) ? s.onFixed : "19:00",
        offTrigger: coerceInt(s.offTrigger, 0, 2, 1),
        offOffsetMin: coerceInt(s.offOffsetMin ?? s.offOffset, -720, 720, 0),
        offFixed: validHHMM(s.offFixed) ? s.offFixed : "06:30"
      });
      if (body.relayId) {
        const relayId = Number(body.relayId);
        const next = normalize({ ...(body.schedule || body), relayId });
        board.status.lightSchedules = board.status.lightSchedules.map(s => Number(s.relayId) === relayId ? next : s);
      } else if (Array.isArray(body.lights)) {
        board.status.lightSchedules = body.lights.map((s, i) => normalize({ ...s, relayId: s.relayId || i + 1 })).slice(0, 3);
      } else {
        return json(res, 400, { status: "error", message: "Missing lights array" });
      }
      queueCommand(board, "schedule.lights", body);
      writeState(state);
      return json(res, 200, { status: "ok", message: "Lights schedule command queued" });
    }

    if (url.pathname === "/api/schedule/fans") {
      const target = body.schedule || body.fanSchedule || body;
      const next = {
        enabled: target.enabled !== false,
        hoursPerDay: coerceInt(target.hoursPerDay, 1, 24, 5),
        intervalMin: coerceInt(target.intervalMin, 1, 240, 15),
        windowType: coerceInt(target.windowType, 0, 1, 0),
        windowStartOffsetMin: coerceInt(target.windowStartOffsetMin ?? target.sunriseOffsetMin, -720, 720, 0),
        windowEndOffsetMin: coerceInt(target.windowEndOffsetMin ?? target.sunsetOffsetMin, -720, 720, 0),
        winStart: validHHMM(target.winStart) ? target.winStart : "08:00",
        winEnd: validHHMM(target.winEnd) ? target.winEnd : "17:00"
      };
      if (body.relayId) {
        const relayId = Number(body.relayId);
        board.status.fanRelaySchedules = board.status.fanRelaySchedules.filter(s => Number(s.relayId) !== relayId);
        board.status.fanRelaySchedules.push({ relayId, ...next, custom: true });
      } else {
        board.status.fanSchedule = next;
      }
      queueCommand(board, "schedule.fans", body);
      writeState(state);
      return json(res, 200, { status: "ok", message: "Fan schedule command queued" });
    }

    if (url.pathname === "/api/settings") {
      board.settings = {
        ...board.settings,
        wifiSsid: String(body.wifiSsid || "").slice(0, 32),
        lat: Math.max(-90, Math.min(90, Number(body.lat || 0))),
        lon: Math.max(-180, Math.min(180, Number(body.lon || 0))),
        tz: coerceInt(body.tz, -12, 14, -6),
        autoDst: body.autoDst !== false,
        cityName: String(body.cityName || "").slice(0, 80)
      };
      if (typeof body.wifiPass === "string" && body.wifiPass.length) board.settings.wifiPass = "********";
      board.status.location = { ...board.status.location, cityName: board.settings.cityName, lat: board.settings.lat, lon: board.settings.lon, tz: board.settings.tz, autoDst: board.settings.autoDst };
      queueCommand(board, "settings.update", body);
      writeState(state);
      return json(res, 200, { status: "ok", message: "Settings command queued" });
    }

    if (url.pathname === "/api/cloud") {
      board.cloud = {
        ...board.cloud,
        cloudEnabled: !!body.cloudEnabled,
        cloudUrl: String(body.cloudUrl || "").slice(0, 160),
        deviceName: String(body.deviceName || board.deviceName).slice(0, 80),
        groupName: String(body.groupName || "").slice(0, 80),
        pushErrorsEnabled: body.pushErrorsEnabled !== false
      };
      board.deviceName = board.cloud.deviceName;
      board.groupName = board.cloud.groupName;
      board.status.cloud = board.cloud;
      queueCommand(board, "cloud.update", body);
      writeState(state);
      return json(res, 200, { status: "ok", message: "Cloud settings command queued" });
    }

    if (url.pathname === "/api/log/clear") {
      board.logs = [];
      queueCommand(board, "log.clear", {});
      writeState(state);
      return json(res, 200, { status: "ok", message: "Log clear command queued" });
    }

    if (url.pathname === "/api/time") {
      queueCommand(board, "time.set", body);
      writeState(state);
      return json(res, 200, { status: "ok", message: "RTC command queued" });
    }

    if (url.pathname === "/api/reboot" || url.pathname === "/api/reset" || url.pathname === "/api/rtc/ack") {
      if (url.pathname === "/api/reset") {
        return json(res, 403, { status: "error", message: "Remote factory reset is disabled for safety" });
      }
      const type = url.pathname === "/api/reboot" ? "system.reboot" : url.pathname === "/api/reset" ? "system.factoryReset" : "rtc.ack";
      queueCommand(board, type, {});
      writeState(state);
      return json(res, 200, { status: "ok", message: "Command queued" });
    }
  }

  return json(res, 404, { status: "error", message: "Route not found" });
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.url.startsWith("/api/")) return await handleApi(req, res);
    if (serveStatic(req, res)) return;
    text(res, 404, "Not found");
  } catch (err) {
    json(res, err.status || 500, { status: "error", message: err.status ? err.message : "Internal server error" });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Skylight Cloud website running at http://${HOST}:${PORT}`);
});
