-- Per-user ownership columns for companies and conversations (tasks already has owner_user_id).
ALTER TABLE companies ADD COLUMN IF NOT EXISTS owner_user_id TEXT NOT NULL DEFAULT '';
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS owner_user_id TEXT NOT NULL DEFAULT '';

-- Attribute existing pre-isolation rows to local-devlp (or local-admin if local-devlp doesn't exist)
-- so newly registered operator accounts start completely isolated with an empty workspace.
UPDATE companies
SET owner_user_id = CASE
    WHEN EXISTS (SELECT 1 FROM platform_users WHERE id = 'local-devlp') THEN 'local-devlp'
    ELSE 'local-admin'
END
WHERE owner_user_id = '';

UPDATE tasks
SET owner_user_id = CASE
    WHEN EXISTS (SELECT 1 FROM platform_users WHERE id = 'local-devlp') THEN 'local-devlp'
    ELSE 'local-admin'
END
WHERE owner_user_id = '';

UPDATE conversations
SET owner_user_id = CASE
    WHEN EXISTS (SELECT 1 FROM platform_users WHERE id = 'local-devlp') THEN 'local-devlp'
    ELSE 'local-admin'
END
WHERE owner_user_id = '';

CREATE INDEX IF NOT EXISTS idx_companies_owner ON companies(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_conversations_owner ON conversations(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_tasks_owner ON tasks(owner_user_id);
