-- Adit Cleaner local database, schema version 1.
-- Tables marked (phase N) are created now so later modules do not need a migration.

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_info (
    version     INTEGER NOT NULL,
    applied_at  TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_sessions (
    id                TEXT PRIMARY KEY,
    mode              TEXT NOT NULL,
    started_at        TEXT NOT NULL,
    finished_at       TEXT,
    status            TEXT NOT NULL,
    files_inspected   INTEGER NOT NULL DEFAULT 0,
    bytes_inspected   INTEGER NOT NULL DEFAULT 0,
    files_skipped     INTEGER NOT NULL DEFAULT 0,
    threats_found     INTEGER NOT NULL DEFAULT 0,
    elevated          INTEGER NOT NULL DEFAULT 0,
    defender_used     INTEGER NOT NULL DEFAULT 0,
    coverage          TEXT,
    error             TEXT
);
CREATE INDEX IF NOT EXISTS ix_scan_sessions_started ON scan_sessions(started_at DESC);

CREATE TABLE IF NOT EXISTS detections (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL REFERENCES scan_sessions(id) ON DELETE CASCADE,
    path            TEXT NOT NULL,
    container_path  TEXT,
    sha256          TEXT,
    size_bytes      INTEGER,
    verdict         TEXT NOT NULL,
    risk            TEXT NOT NULL,
    category        TEXT,
    language        TEXT,
    summary         TEXT,
    second_opinion  TEXT,
    detected_at     TEXT NOT NULL,
    user_action     TEXT NOT NULL DEFAULT 'None'
);
CREATE INDEX IF NOT EXISTS ix_detections_session ON detections(session_id);
CREATE INDEX IF NOT EXISTS ix_detections_sha ON detections(sha256);

CREATE TABLE IF NOT EXISTS detection_findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    detection_id  INTEGER NOT NULL REFERENCES detections(id) ON DELETE CASCADE,
    rule_id       TEXT NOT NULL,
    title         TEXT NOT NULL,
    source        TEXT NOT NULL,
    risk          TEXT NOT NULL,
    category      TEXT,
    line          INTEGER,
    excerpt       TEXT
);

CREATE TABLE IF NOT EXISTS skipped_items (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  TEXT NOT NULL REFERENCES scan_sessions(id) ON DELETE CASCADE,
    path        TEXT NOT NULL,
    reason      TEXT NOT NULL,
    detail      TEXT
);

-- Mirror of quarantine metadata (authoritative, signed copy lives next to the quarantined data).
CREATE TABLE IF NOT EXISTS quarantine_records (
    id               TEXT PRIMARY KEY,
    original_path    TEXT NOT NULL,
    sha256           TEXT NOT NULL,
    size_bytes       INTEGER,
    quarantined_at   TEXT NOT NULL,
    reason           TEXT NOT NULL,
    threat_name      TEXT,
    risk             TEXT,
    state            TEXT NOT NULL DEFAULT 'Quarantined', -- Quarantined | Restored | Deleted
    state_changed_at TEXT
);

CREATE TABLE IF NOT EXISTS security_alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    module      TEXT NOT NULL,
    risk        TEXT NOT NULL,
    title       TEXT NOT NULL,
    evidence    TEXT,
    acknowledged INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS system_snapshots (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    taken_at    TEXT NOT NULL,
    json        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          TEXT NOT NULL,
    user_name   TEXT NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL,
    detail      TEXT
);
CREATE INDEX IF NOT EXISTS ix_audit_at ON audit_log(at DESC);

-- (phase 6) Junk cleaner
CREATE TABLE IF NOT EXISTS cleaning_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    cleaned_at      TEXT NOT NULL,
    category        TEXT NOT NULL,
    files_removed   INTEGER NOT NULL,
    bytes_recovered INTEGER NOT NULL
);

-- (phase 6) Software inspector
CREATE TABLE IF NOT EXISTS software_inventory (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at   TEXT NOT NULL,
    name          TEXT NOT NULL,
    publisher     TEXT,
    version       TEXT,
    install_date  TEXT,
    install_dir   TEXT,
    size_bytes    INTEGER,
    architecture  TEXT,
    signed        INTEGER
);

-- (phase 5) Network monitor
CREATE TABLE IF NOT EXISTS network_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at   TEXT NOT NULL,
    process_name  TEXT,
    pid           INTEGER,
    exe_path      TEXT,
    protocol      TEXT,
    local_ep      TEXT,
    remote_ep     TEXT,
    state         TEXT,
    risk          TEXT,
    indicators    TEXT
);

-- (phase 7) Update center
CREATE TABLE IF NOT EXISTS update_history (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    updated_at   TEXT NOT NULL,
    component    TEXT NOT NULL,
    from_version TEXT,
    to_version   TEXT NOT NULL,
    sha256       TEXT,
    verified     INTEGER NOT NULL,
    result       TEXT NOT NULL
);

-- (v0.2) Hacking-detection audit runs
CREATE TABLE IF NOT EXISTS audit_runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    run_at        TEXT NOT NULL,
    days          INTEGER NOT NULL,
    overall_risk  TEXT NOT NULL,
    indicators    INTEGER NOT NULL,
    unreadable    TEXT,
    duration_ms   INTEGER NOT NULL
);

-- (v0.4) Notification center (results of scheduled runs and updates)
CREATE TABLE IF NOT EXISTS notifications (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    source      TEXT NOT NULL,
    risk        TEXT NOT NULL,
    title       TEXT NOT NULL,
    body        TEXT,
    is_read     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_notifications_unread ON notifications(is_read, created_at DESC);

-- (v0.5) Point-in-time snapshots for comparison: kind = hardware | network | system
CREATE TABLE IF NOT EXISTS snapshots (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL,
    taken_at    TEXT NOT NULL,
    json        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_snapshots_kind ON snapshots(kind, id DESC);
