-- Commands an administrator forbids a user's agents to run.
ALTER TABLE user_target_scopes ADD COLUMN IF NOT EXISTS blocked_commands JSONB NOT NULL DEFAULT '[]'::jsonb;
