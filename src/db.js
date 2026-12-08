import { DatabaseSync } from 'node:sqlite';
import { config, ensureDataDir } from './config.js';

let dbInstance = null;

function hasColumn(db, table, column) {
  return db.prepare(`PRAGMA table_info(${table})`).all().some((c) => c.name === column);
}

export function getDb(customPath) {
  if (dbInstance && !customPath) return dbInstance;
  if (!customPath) ensureDataDir();

  const db = new DatabaseSync(customPath || config.dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      last_seen_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS configs (
      id TEXT PRIMARY KEY,
      member_name TEXT NOT NULL,
      device_label TEXT NOT NULL,
      proton_key_name TEXT NOT NULL,
      server_label TEXT NOT NULL DEFAULT '',
      endpoint TEXT NOT NULL DEFAULT '',
      features_json TEXT NOT NULL DEFAULT '[]',
      encrypted_conf TEXT,
      status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
      notes TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      revoked_at INTEGER
    );

    CREATE TABLE IF NOT EXISTS invites (
      id TEXT PRIMARY KEY,
      config_id TEXT NOT NULL REFERENCES configs(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      pin_hash TEXT,
      expires_at INTEGER NOT NULL,
      claimed_at INTEGER,
      revoked_at INTEGER,
      failed_pin_attempts INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_invites_config ON invites(config_id);
    CREATE INDEX IF NOT EXISTS idx_invites_token ON invites(token_hash);

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      event_type TEXT NOT NULL,
      summary TEXT NOT NULL,
      actor_ip TEXT NOT NULL DEFAULT 'unknown',
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

    CREATE TABLE IF NOT EXISTS login_challenges (
      token_hash TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS member_limits (
      name_key TEXT PRIMARY KEY,
      device_limit INTEGER NOT NULL CHECK (device_limit BETWEEN 1 AND 100)
    );
  `);

  if (!hasColumn(db, 'configs', 'slot_no')) {
    db.exec('ALTER TABLE configs ADD COLUMN slot_no INTEGER');
  }
  if (!hasColumn(db, 'configs', 'port_forwarding')) {
    db.exec('ALTER TABLE configs ADD COLUMN port_forwarding INTEGER NOT NULL DEFAULT 0');
  }
  if (!hasColumn(db, 'configs', 'proton_serial')) {
    db.exec('ALTER TABLE configs ADD COLUMN proton_serial TEXT');
  }
  if (!hasColumn(db, 'configs', 'proton_deleted')) {
    db.exec('ALTER TABLE configs ADD COLUMN proton_deleted INTEGER NOT NULL DEFAULT 0');
  }

  if (!customPath) dbInstance = db;
  return db;
}

export function getSetting(db, key, fallback = null) {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
  return row ? row.value : fallback;
}

export function setSetting(db, key, value) {
  db.prepare(`
    INSERT INTO settings (key, value) VALUES (?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value
  `).run(key, String(value));
}

export function deleteSetting(db, key) {
  db.prepare('DELETE FROM settings WHERE key = ?').run(key);
}

const AUDIT_RETENTION = 500;

export function logAudit(db, eventType, summary, actorIp = 'unknown') {
  db.prepare(
    'INSERT INTO audit_logs (event_type, summary, actor_ip, created_at) VALUES (?, ?, ?, ?)'
  ).run(eventType, String(summary).slice(0, 300), actorIp, Date.now());
  db.prepare(
    'DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT ?)'
  ).run(AUDIT_RETENTION);
}

export function purgeExpiredSessions(db, idleMs) {
  const now = Date.now();
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now);
  if (idleMs) {
    db.prepare('DELETE FROM sessions WHERE last_seen_at <= ?').run(now - idleMs);
  }
  db.prepare('DELETE FROM login_challenges WHERE expires_at <= ?').run(now);
}

export function closeDb() {
  if (!dbInstance) return;
  try {
    dbInstance.close();
  } catch {}
  dbInstance = null;
}
