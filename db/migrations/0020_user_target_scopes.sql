-- Admin-managed allowlist of targets per platform user. No row, or
-- restricted=false, means the user may test any target.
CREATE TABLE IF NOT EXISTS user_target_scopes (
    user_id    TEXT PRIMARY KEY,
    restricted BOOLEAN NOT NULL DEFAULT false,
    entries    JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
