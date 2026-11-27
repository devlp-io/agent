-- Platform users, role-based access, credit ledger, model pricing, payments,
-- remote CLI device tokens, and audit logs.

CREATE TABLE IF NOT EXISTS platform_users (
    id                      TEXT PRIMARY KEY,
    email                   TEXT NOT NULL UNIQUE,
    display_name            TEXT NOT NULL DEFAULT '',
    role                    TEXT NOT NULL DEFAULT 'operator' CHECK (role IN ('admin', 'operator')),
    status                  TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    email_verified          BOOLEAN NOT NULL DEFAULT FALSE,
    credit_balance_micros   BIGINT NOT NULL DEFAULT 0 CHECK (credit_balance_micros >= 0),
    reserved_balance_micros BIGINT NOT NULL DEFAULT 0 CHECK (reserved_balance_micros >= 0),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS credit_transactions (
    id                   BIGSERIAL PRIMARY KEY,
    user_id              TEXT NOT NULL REFERENCES platform_users(id) ON DELETE CASCADE,
    tx_type              TEXT NOT NULL CHECK (tx_type IN ('purchase', 'reserve', 'charge', 'release', 'admin_adjust')),
    amount_micros        BIGINT NOT NULL,
    balance_after_micros BIGINT NOT NULL,
    description          TEXT NOT NULL DEFAULT '',
    payment_id           BIGINT,
    task_id              BIGINT,
    idempotency_key      TEXT UNIQUE,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_credit_tx_user ON credit_transactions(user_id, id DESC);

CREATE TABLE IF NOT EXISTS model_pricing (
    id                      BIGSERIAL PRIMARY KEY,
    model_pattern           TEXT NOT NULL,
    input_per_1m_micros     BIGINT NOT NULL CHECK (input_per_1m_micros >= 0),
    output_per_1m_micros    BIGINT NOT NULL CHECK (output_per_1m_micros >= 0),
    cached_input_per_1m_micros BIGINT NOT NULL DEFAULT 0 CHECK (cached_input_per_1m_micros >= 0),
    multiplier              DOUBLE PRECISION NOT NULL DEFAULT 2.0 CHECK (multiplier >= 1.0),
    version                 INTEGER NOT NULL DEFAULT 1,
    active                  BOOLEAN NOT NULL DEFAULT TRUE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_model_pricing_active ON model_pricing(active, model_pattern, version DESC);

INSERT INTO model_pricing (model_pattern, input_per_1m_micros, output_per_1m_micros, cached_input_per_1m_micros, multiplier, version, active)
SELECT 'deepseek-chat', 270000, 1100000, 70000, 2.0, 1, TRUE
WHERE NOT EXISTS (SELECT 1 FROM model_pricing WHERE model_pattern = 'deepseek-chat' AND active = TRUE);

INSERT INTO model_pricing (model_pattern, input_per_1m_micros, output_per_1m_micros, cached_input_per_1m_micros, multiplier, version, active)
SELECT 'deepseek-flash', 270000, 1100000, 70000, 2.0, 1, TRUE
WHERE NOT EXISTS (SELECT 1 FROM model_pricing WHERE model_pattern = 'deepseek-flash' AND active = TRUE);

INSERT INTO model_pricing (model_pattern, input_per_1m_micros, output_per_1m_micros, cached_input_per_1m_micros, multiplier, version, active)
SELECT 'deepseek-reasoner', 550000, 2190000, 140000, 2.0, 1, TRUE
WHERE NOT EXISTS (SELECT 1 FROM model_pricing WHERE model_pattern = 'deepseek-reasoner' AND active = TRUE);

INSERT INTO model_pricing (model_pattern, input_per_1m_micros, output_per_1m_micros, cached_input_per_1m_micros, multiplier, version, active)
SELECT 'deepseek-v4-pro', 550000, 2190000, 140000, 2.0, 1, TRUE
WHERE NOT EXISTS (SELECT 1 FROM model_pricing WHERE model_pattern = 'deepseek-v4-pro' AND active = TRUE);

INSERT INTO model_pricing (model_pattern, input_per_1m_micros, output_per_1m_micros, cached_input_per_1m_micros, multiplier, version, active)
SELECT 'claude-sonnet-4-5', 3000000, 15000000, 300000, 2.0, 1, TRUE
WHERE NOT EXISTS (SELECT 1 FROM model_pricing WHERE model_pattern = 'claude-sonnet-4-5' AND active = TRUE);

INSERT INTO model_pricing (model_pattern, input_per_1m_micros, output_per_1m_micros, cached_input_per_1m_micros, multiplier, version, active)
SELECT 'gpt-4o', 2500000, 10000000, 1250000, 2.0, 1, TRUE
WHERE NOT EXISTS (SELECT 1 FROM model_pricing WHERE model_pattern = 'gpt-4o' AND active = TRUE);

INSERT INTO model_pricing (model_pattern, input_per_1m_micros, output_per_1m_micros, cached_input_per_1m_micros, multiplier, version, active)
SELECT 'gemini-2.5-flash', 300000, 2500000, 75000, 2.0, 1, TRUE
WHERE NOT EXISTS (SELECT 1 FROM model_pricing WHERE model_pattern = 'gemini-2.5-flash' AND active = TRUE);

CREATE TABLE IF NOT EXISTS billing_usage_events (
    id                   BIGSERIAL PRIMARY KEY,
    user_id              TEXT NOT NULL REFERENCES platform_users(id) ON DELETE CASCADE,
    task_id              BIGINT,
    model                TEXT NOT NULL,
    pricing_version      INTEGER NOT NULL DEFAULT 1,
    input_tokens         INTEGER NOT NULL DEFAULT 0,
    output_tokens        INTEGER NOT NULL DEFAULT 0,
    cached_tokens        INTEGER NOT NULL DEFAULT 0,
    provider_cost_micros BIGINT NOT NULL DEFAULT 0,
    user_charge_micros   BIGINT NOT NULL DEFAULT 0,
    gross_margin_micros  BIGINT NOT NULL DEFAULT 0,
    idempotency_key      TEXT UNIQUE,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_billing_usage_user ON billing_usage_events(user_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_billing_usage_task ON billing_usage_events(task_id, id DESC);

CREATE TABLE IF NOT EXISTS payments (
    id            BIGSERIAL PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES platform_users(id) ON DELETE CASCADE,
    amount_micros BIGINT NOT NULL CHECK (amount_micros >= 4000000),
    status        TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'failed', 'refunded')),
    provider      TEXT NOT NULL DEFAULT 'stripe',
    provider_ref  TEXT UNIQUE,
    checkout_url  TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_payments_user ON payments(user_id, id DESC);

CREATE TABLE IF NOT EXISTS cli_connect_tokens (
    id         BIGSERIAL PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES platform_users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS cli_devices (
    id           BIGSERIAL PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES platform_users(id) ON DELETE CASCADE,
    device_id    TEXT NOT NULL,
    device_name  TEXT NOT NULL DEFAULT '',
    os           TEXT NOT NULL DEFAULT '',
    arch         TEXT NOT NULL DEFAULT '',
    token_hash   TEXT NOT NULL UNIQUE,
    status       TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_cli_devices_user ON cli_devices(user_id, id DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
    id            BIGSERIAL PRIMARY KEY,
    actor_user_id TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL,
    target_type   TEXT NOT NULL DEFAULT '',
    target_id     TEXT NOT NULL DEFAULT '',
    detail        TEXT NOT NULL DEFAULT '',
    ip            TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(id DESC);

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS owner_user_id TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS reserved_credits_micros BIGINT NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS actual_credits_micros BIGINT NOT NULL DEFAULT 0;

