CREATE TABLE IF NOT EXISTS tenants (
  id             BIGSERIAL PRIMARY KEY,
  tenant_name    TEXT NOT NULL,
  admin_name     TEXT NOT NULL,
  admin_email    TEXT NOT NULL UNIQUE,
  admin_password TEXT NOT NULL,
  phone          TEXT,
  address        TEXT,
  status         TEXT NOT NULL DEFAULT 'active',
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
  id         BIGSERIAL PRIMARY KEY,
  tenant_id  BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  email      TEXT NOT NULL UNIQUE,
  password   TEXT NOT NULL,
  access     JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS card_names (
  id        BIGSERIAL PRIMARY KEY,
  tenant_id BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name      TEXT NOT NULL,
  UNIQUE(tenant_id, name)
);

CREATE TABLE IF NOT EXISTS card_types (
  id        BIGSERIAL PRIMARY KEY,
  tenant_id BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name      TEXT NOT NULL,
  UNIQUE(tenant_id, name)
);

CREATE TABLE IF NOT EXISTS applications (
  id                 BIGSERIAL PRIMARY KEY,
  tenant_id          BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name               TEXT NOT NULL,
  rate               NUMERIC(12,2) NOT NULL DEFAULT 0,
  bank_withdraw_rate NUMERIC(12,2) NOT NULL DEFAULT 0,
  opening_balance    NUMERIC(14,2) NOT NULL DEFAULT 0,
  UNIQUE(tenant_id, name)
);

CREATE TABLE IF NOT EXISTS card_rates (
  id        BIGSERIAL PRIMARY KEY,
  tenant_id BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  card_type TEXT NOT NULL,
  value     NUMERIC(8,2) NOT NULL DEFAULT 0,
  UNIQUE(tenant_id, card_type)
);

CREATE TABLE IF NOT EXISTS customer_charges (
  id        BIGSERIAL PRIMARY KEY,
  tenant_id BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  card_type TEXT NOT NULL,
  percent   NUMERIC(8,2) NOT NULL DEFAULT 0,
  UNIQUE(tenant_id, card_type)
);

CREATE TABLE IF NOT EXISTS banks (
  id             BIGSERIAL PRIMARY KEY,
  tenant_id      BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  bank_name      TEXT NOT NULL,
  account_number TEXT NOT NULL,
  ifsc           TEXT NOT NULL,
  UNIQUE(tenant_id, account_number, ifsc)
);

CREATE TABLE IF NOT EXISTS user_cards (
  id          BIGSERIAL PRIMARY KEY,
  tenant_id   BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  owner_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  card_name   TEXT NOT NULL,
  last4       TEXT NOT NULL,
  card_type   TEXT NOT NULL,
  full_number TEXT NOT NULL,
  phone       TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS pending_bills (
  id               BIGSERIAL PRIMARY KEY,
  tenant_id        BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  owner_id         BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  owner_name       TEXT NOT NULL,
  card_name        TEXT NOT NULL,
  card_type        TEXT NOT NULL,
  last4            TEXT NOT NULL,
  total_amount     NUMERIC(14,2) NOT NULL DEFAULT 0,
  remaining_amount NUMERIC(14,2) NOT NULL DEFAULT 0,
  last_date        TEXT,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS saved_payments (
  id                     BIGSERIAL PRIMARY KEY,
  bill_id                BIGINT NOT NULL REFERENCES pending_bills(id) ON DELETE CASCADE,
  paid                   NUMERIC(14,2) NOT NULL,
  application            TEXT NOT NULL,
  rate_at_time           NUMERIC(12,2) NOT NULL DEFAULT 0,
  deduction              NUMERIC(14,2) NOT NULL DEFAULT 0,
  app_opening_before     NUMERIC(14,2),
  app_balance_after      NUMERIC(14,2),
  date                   TEXT,
  bill_total_at_time     NUMERIC(14,2),
  bill_remaining_at_time NUMERIC(14,2)
);

CREATE TABLE IF NOT EXISTS saved_received (
  id                     BIGSERIAL PRIMARY KEY,
  bill_id                BIGINT NOT NULL REFERENCES pending_bills(id) ON DELETE CASCADE,
  amount                 NUMERIC(14,2) NOT NULL,
  application            TEXT NOT NULL,
  charge                 NUMERIC(14,2) NOT NULL DEFAULT 0,
  card_type_at_time      TEXT,
  app_opening_before     NUMERIC(14,2),
  app_balance_after      NUMERIC(14,2),
  date                   TEXT,
  bill_total_at_time     NUMERIC(14,2),
  bill_remaining_at_time NUMERIC(14,2)
);

CREATE TABLE IF NOT EXISTS withdrawals (
  id                 BIGSERIAL PRIMARY KEY,
  tenant_id          BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  owner_id           BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  owner_name         TEXT NOT NULL,
  bank_id            BIGINT,
  bank_name          TEXT,
  account_number     TEXT,
  ifsc               TEXT,
  application        TEXT,
  withdraw_amount    NUMERIC(14,2) NOT NULL,
  rate_at_time       NUMERIC(12,2) NOT NULL DEFAULT 0,
  rate_deduction     NUMERIC(12,2) NOT NULL DEFAULT 0,
  total_debit        NUMERIC(14,2) NOT NULL DEFAULT 0,
  app_opening_before NUMERIC(14,2),
  app_balance_after  NUMERIC(14,2),
  date               TEXT
);

CREATE TABLE IF NOT EXISTS profiles (
  user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  name    TEXT,
  phone   TEXT,
  aadhar  TEXT,
  pan     TEXT
);

CREATE TABLE IF NOT EXISTS notifications (
  id         BIGSERIAL PRIMARY KEY,
  tenant_id  BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind       TEXT,
  title      TEXT,
  meta       TEXT,
  read       BOOLEAN NOT NULL DEFAULT false,

  CREATE TABLE IF NOT EXISTS superadmins (
  id         BIGSERIAL PRIMARY KEY,
  name       TEXT NOT NULL,
  email      TEXT NOT NULL UNIQUE,
  password   TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO superadmins (name, email, password)
VALUES ('Super Admin', 'super', 'super123')
ON CONFLICT (email) DO NOTHING;
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
