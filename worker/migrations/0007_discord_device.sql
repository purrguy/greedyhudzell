-- Discord browser-cookie binding: persistent device token -> Discord account,
-- plus keys obtained before verification so they can be bound retroactively.
CREATE TABLE IF NOT EXISTS discord_device_links (
    device_token TEXT PRIMARY KEY,
    discord_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_key_bindings (
    device_token TEXT NOT NULL,
    key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (device_token, key)
);
CREATE INDEX IF NOT EXISTS idx_pending_key_bindings_token ON pending_key_bindings(device_token);
