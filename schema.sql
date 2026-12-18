CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('superadmin','admin','user')),
  tenant_id BIGINT,
  status TEXT NOT NULL DEFAULT 'active',
  phone TEXT,
  aadhar TEXT,
  pan TEXT,
  access_json TEXT NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (tenant_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS master_card_names (
  tenant_id BIGINT NOT NULL,
  name TEXT NOT NULL,
  PRIMARY KEY (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS master_card_types (
  tenant_id BIGINT NOT NULL,
  name TEXT NOT NULL,
  PRIMARY KEY (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS master_applications (
  id BIGSERIAL PRIMARY KEY,
  tenant_id BIGINT NOT NULL,
  name TEXT NOT NULL,
  rate DOUBLE PRECISION NOT NULL DEFAULT 0,
  bank_withdraw_rate DOUBLE PRECISION NOT NULL DEFAULT 0,
  opening_balance DOUBLE PRECISION NOT NULL DEFAULT 0,
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS master_card_rates (
  tenant_id BIGINT NOT NULL,
  card_type TEXT NOT NULL,
  value DOUBLE PRECISION NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, card_type)
);

CREATE TABLE IF NOT EXISTS master_customer_charges (
  tenant_id BIGINT NOT NULL,
  card_type TEXT NOT NULL,
  percent DOUBLE PRECISION NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, card_type)
);

CREATE TABLE IF NOT EXISTS banks (
  id BIGSERIAL PRIMARY KEY,
  tenant_id BIGINT NOT NULL,
  bank_name TEXT NOT NULL,
  account_number TEXT NOT NULL,
  ifsc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_cards (
  id BIGSERIAL PRIMARY KEY,
  tenant_id BIGINT NOT NULL,
  owner_id BIGINT NOT NULL,
  card_name TEXT NOT NULL,
  card_number_enc TEXT NOT NULL,
  card_number_last4 TEXT NOT NULL,
  card_type TEXT NOT NULL,
  phone TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS bills (
  id BIGSERIAL PRIMARY KEY,
  tenant_id BIGINT NOT NULL,
  owner_id BIGINT NOT NULL,
  owner_name TEXT NOT NULL,
  card_name TEXT NOT NULL,
  card_type TEXT NOT NULL,
  last4 TEXT NOT NULL,
  total_amount DOUBLE PRECISION NOT NULL,
  remaining_amount DOUBLE PRECISION NOT NULL,
  last_date TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS bill_payments (
  id BIGSERIAL PRIMARY KEY,
  bill_id BIGINT NOT NULL,
  paid DOUBLE PRECISION NOT NULL,
  application TEXT,
  deduction DOUBLE PRECISION,
  rate_at_time DOUBLE PRECISION,
  app_opening_before DOUBLE PRECISION,
  app_balance_after DOUBLE PRECISION,
  date TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (bill_id) REFERENCES bills(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS bill_received (
  id BIGSERIAL PRIMARY KEY,
  bill_id BIGINT NOT NULL,
  amount DOUBLE PRECISION NOT NULL,
  application TEXT,
  charge DOUBLE PRECISION,
  app_opening_before DOUBLE PRECISION,
  app_balance_after DOUBLE PRECISION,
  bill_remaining_at_time DOUBLE PRECISION,
  date TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (bill_id) REFERENCES bills(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS notifications (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL,
  tenant_id BIGINT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'info',
  title TEXT NOT NULL,
  meta TEXT,
  is_read SMALLINT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_log (
  id BIGSERIAL PRIMARY KEY,
  ts TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  user_id BIGINT,
  email TEXT,
  tenant_id BIGINT,
  action TEXT NOT NULL,
  detail TEXT
);

CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_cards_tenant ON user_cards(tenant_id);
CREATE INDEX IF NOT EXISTS idx_cards_owner ON user_cards(owner_id);
CREATE INDEX IF NOT EXISTS idx_bills_tenant ON bills(tenant_id);
CREATE INDEX IF NOT EXISTS idx_bills_owner ON bills(owner_id);
CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_log(tenant_id);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
