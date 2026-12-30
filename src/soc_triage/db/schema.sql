-- SOC Alert Triage & Incident Case Manager — SQLite schema
-- Owner: Farah (Phase 1). Schema version: 1
--
-- Conventions
--   * Timestamps are ISO-8601 UTC text, e.g. 2026-11-22T09:15:00Z
--   * JSON payloads are stored as TEXT and checked with json_valid()
--   * Every table that people change is covered by audit_log (written by the app layer)
--   * Full-text search (FTS5) tables are added in Phase 2 by the cases/search module

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- Metadata
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS schema_version (
    version     INTEGER NOT NULL,
    applied_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- One row per pipeline run, for reproducibility (run manifest).
CREATE TABLE IF NOT EXISTS runs (
    run_id           TEXT PRIMARY KEY,
    started_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    finished_at      TEXT,
    dataset_file     TEXT,
    dataset_sha256   TEXT CHECK (dataset_sha256 IS NULL OR length(dataset_sha256) = 64),
    config_sha256    TEXT CHECK (config_sha256  IS NULL OR length(config_sha256)  = 64),
    ruleset_version  TEXT,
    seed             INTEGER,
    rows_accepted    INTEGER NOT NULL DEFAULT 0 CHECK (rows_accepted    >= 0),
    rows_quarantined INTEGER NOT NULL DEFAULT 0 CHECK (rows_quarantined >= 0)
);

-- ---------------------------------------------------------------------------
-- Ingestion
-- ---------------------------------------------------------------------------
-- Validated alerts. Field meanings are defined in docs/data_dictionary.md (Adham).
CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY,
    alert_id     TEXT    NOT NULL UNIQUE,          -- id from the source file
    timestamp    TEXT    NOT NULL,                 -- when the event happened (UTC)
    source       TEXT    NOT NULL,                 -- e.g. auth, edr, firewall, proxy
    event_type   TEXT    NOT NULL,                 -- e.g. login_failed, process_start
    user         TEXT,
    host         TEXT,
    src_ip       TEXT,
    dst_ip       TEXT,
    dst_port     INTEGER CHECK (dst_port IS NULL OR dst_port BETWEEN 0 AND 65535),
    process      TEXT,
    file_hash    TEXT,
    bytes_out    INTEGER CHECK (bytes_out IS NULL OR bytes_out >= 0),
    geo_country  TEXT,
    severity     TEXT CHECK (severity IS NULL OR severity IN ('info', 'low', 'medium', 'high', 'critical')),  -- what the sensor reported
    mitre_technique TEXT,                          -- ATT&CK id sent by the sensor, e.g. T1059; NULL = triage infers it
    raw          TEXT,                             -- original line, for evidence
    label        TEXT CHECK (label IS NULL OR label IN ('benign', 'malicious')),  -- ground truth (synthetic data only)
    scenario     TEXT,                             -- synthetic scenario name, for evaluation
    run_id       TEXT REFERENCES runs(run_id),
    ingested_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- Rows that failed validation are kept, never silently dropped.
CREATE TABLE IF NOT EXISTS quarantine (
    id             INTEGER PRIMARY KEY,
    source_file    TEXT    NOT NULL,
    row_number     INTEGER NOT NULL CHECK (row_number >= 0),
    raw_row        TEXT    NOT NULL,
    reason_code    TEXT    NOT NULL CHECK (reason_code IN (
                       'MISSING_FIELD', 'BAD_TYPE', 'BAD_IP', 'BAD_TIMESTAMP',
                       'BAD_ENUM', 'DUPLICATE_ID', 'OVERSIZE', 'PARSE_ERROR')),
    reason_detail  TEXT,
    run_id         TEXT REFERENCES runs(run_id),
    quarantined_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- ---------------------------------------------------------------------------
-- Detection
-- ---------------------------------------------------------------------------
-- Rule catalogue, loaded from rules/*.yaml (Zeyad).
CREATE TABLE IF NOT EXISTS rules (
    rule_id          TEXT PRIMARY KEY,                -- e.g. R001_BRUTE_FORCE
    name             TEXT NOT NULL,
    description      TEXT NOT NULL,
    severity         TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    weight           REAL NOT NULL DEFAULT 1.0 CHECK (weight > 0),
    mitre_technique  TEXT,                            -- e.g. T1110
    version          TEXT NOT NULL DEFAULT '1',
    enabled          INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
);

-- One row each time a rule fires on an alert. Stores the "why it fired" explanation.
CREATE TABLE IF NOT EXISTS detections (
    id              INTEGER PRIMARY KEY,
    alert_id        INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    rule_id         TEXT    NOT NULL REFERENCES rules(rule_id),
    score           REAL    NOT NULL CHECK (score BETWEEN 0 AND 100),
    severity        TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    explanation     TEXT    NOT NULL,
    matched_fields  TEXT    CHECK (matched_fields IS NULL OR json_valid(matched_fields)),
    observed_value  TEXT,
    threshold       TEXT,
    run_id          TEXT REFERENCES runs(run_id),
    detected_at     TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (alert_id, rule_id, run_id)
);

-- ---------------------------------------------------------------------------
-- Case management
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cases (
    id           INTEGER PRIMARY KEY,
    title        TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'New' CHECK (status IN (
                     'New', 'Triaged', 'Investigating', 'Contained', 'Closed', 'False Positive')),
    severity     TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    assigned_to  TEXT,
    summary      TEXT,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    closed_at    TEXT,
    CHECK ((status IN ('Closed', 'False Positive')) = (closed_at IS NOT NULL))
);

-- Many-to-many: which alerts belong to which case.
CREATE TABLE IF NOT EXISTS case_alerts (
    case_id   INTEGER NOT NULL REFERENCES cases(id)  ON DELETE CASCADE,
    alert_id  INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    added_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    PRIMARY KEY (case_id, alert_id)
);

-- Analyst review of one alert (brief section F): True Positive / False Positive / Needs Review,
-- plus per-alert severity and investigation status. Kept apart from alerts.label, which is the
-- synthetic ground truth used only for evaluation and is never shown to or set by the analyst.
-- One row per alert; every change is also written to audit_log (entity_type 'alert').
CREATE TABLE IF NOT EXISTS alert_reviews (
    alert_id        INTEGER PRIMARY KEY REFERENCES alerts(id) ON DELETE CASCADE,
    classification  TEXT NOT NULL DEFAULT 'Needs Review' CHECK (classification IN (
                        'True Positive', 'False Positive', 'Needs Review')),
    severity        TEXT CHECK (severity IS NULL OR severity IN ('low', 'medium', 'high', 'critical')),
    status          TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open', 'Investigating', 'Resolved')),
    analyst         TEXT NOT NULL CHECK (length(trim(analyst)) > 0),
    comment         TEXT,
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS notes (
    id          INTEGER PRIMARY KEY,
    case_id     INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    author      TEXT    NOT NULL,
    body        TEXT    NOT NULL CHECK (length(trim(body)) > 0),
    created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS evidence (
    id           INTEGER PRIMARY KEY,
    case_id      INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    kind         TEXT    NOT NULL CHECK (kind IN ('alert', 'note', 'file', 'log_excerpt')),
    description  TEXT    NOT NULL,
    alert_id     INTEGER REFERENCES alerts(id),
    file_name    TEXT,
    sha256       TEXT    CHECK (sha256 IS NULL OR length(sha256) = 64),
    content      TEXT,
    added_by     TEXT    NOT NULL,
    added_at     TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    CHECK (kind <> 'file'  OR sha256   IS NOT NULL),
    CHECK (kind <> 'alert' OR alert_id IS NOT NULL)
);

-- Append-only history of every change made through the app.
CREATE TABLE IF NOT EXISTS audit_log (
    id           INTEGER PRIMARY KEY,
    entity_type  TEXT NOT NULL CHECK (entity_type IN ('case', 'note', 'evidence', 'alert', 'rule')),
    entity_id    TEXT NOT NULL,
    action       TEXT NOT NULL CHECK (action IN ('create', 'update', 'delete', 'status_change', 'assign', 'link', 'export')),
    field        TEXT,
    old_value    TEXT,
    new_value    TEXT,
    actor        TEXT NOT NULL,
    at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- The audit log is append-only: block edits and deletes at the database level.
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

-- ---------------------------------------------------------------------------
-- Indexes for the queries the dashboard and correlation run most
-- ---------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp   ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_host_time   ON alerts(host, timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_user_time   ON alerts(user, timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip      ON alerts(src_ip);
CREATE INDEX IF NOT EXISTS idx_detections_rule    ON detections(rule_id);
CREATE INDEX IF NOT EXISTS idx_detections_alert   ON detections(alert_id);
CREATE INDEX IF NOT EXISTS idx_cases_status       ON cases(status);
CREATE INDEX IF NOT EXISTS idx_case_alerts_alert  ON case_alerts(alert_id);
CREATE INDEX IF NOT EXISTS idx_alert_reviews_class ON alert_reviews(classification);
CREATE INDEX IF NOT EXISTS idx_audit_entity       ON audit_log(entity_type, entity_id);
