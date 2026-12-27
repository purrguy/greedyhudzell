-- Feature failure reports posted by the hub to /api/session/feature-fail.
CREATE TABLE IF NOT EXISTS feature_failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feature TEXT,
    function_name TEXT,
    error TEXT,
    stack TEXT,
    username TEXT,
    user_id TEXT,
    discord_id TEXT,
    discord_name TEXT,
    key TEXT,
    hwid TEXT,
    executor TEXT,
    sunc TEXT,
    place_id TEXT,
    place_version TEXT,
    game_id TEXT,
    job_id TEXT,
    ip TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feature_failures_created ON feature_failures(created_at);
