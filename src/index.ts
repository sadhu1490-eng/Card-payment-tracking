import 'dotenv/config';
import express, { Request, Response, NextFunction } from 'express';
import session from 'express-session';
import helmet from 'helmet';
import bcrypt from 'bcrypt';
import path from 'path';
import { pool, qOne, qAll, qRun, qInsert, initSchema } from './db';
import { encryptCard, decryptCard, last4 } from './crypto';

declare module 'express-session' {
  interface SessionData {
    userId?: number;
    email?: string;
    role?: string;
    tenantId?: number;
    name?: string;
    access?: Record<string, boolean>;
    impersonatingTenantId?: number | null;
  }
}

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error('\nERROR: SESSION_SECRET must be set in .env (min 32 chars).\n');
  process.exit(1);
}

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const DEMO_MODE = process.env.DEMO_MODE === 'true';

if (IS_PROD) app.set('trust proxy', 1);

app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
  hsts: IS_PROD ? { maxAge: 31536000, includeSubDomains: true, preload: true } : false,
}));

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

app.use(session({
  name: 'ccs.sid',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: 'strict',
    maxAge: 15 * 60 * 1000,
  },
}));

app.use(express.static(path.join(__dirname, '..', 'public'), {
  index: 'index.html',
  setHeaders: (res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
  },
}));

async function audit(req: Request, action: string, detail?: string): Promise<void> {
  try {
    await qRun(
      'INSERT INTO audit_log (user_id, email, tenant_id, action, detail) VALUES ($1,$2,$3,$4,$5)',
      [req.session.userId || null, req.session.email || null, req.session.tenantId || null, action, detail || null]
    );
  } catch (e: any) { console.error('audit:', e.message); }
}

function requireAuth(req: Request, res: Response, next: NextFunction) {
  if (!req.session || !req.session.userId) return res.status(401).json({ error: 'Not authenticated' });
  next();
}

function requireRole(...roles: string[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.session || !req.session.userId) return res.status(401).json({ error: 'Not authenticated' });
    if (!req.session.role || !roles.includes(req.session.role)) return res.status(403).json({ error: 'Forbidden' });
    next();
  };
}

function effRole(req: Request): string {
  if (req.session.role === 'superadmin' && req.session.impersonatingTenantId) return 'admin';
  return req.session.role || '';
}

function effTenant(req: Request): number {
  if (req.session.role === 'superadmin' && req.session.impersonatingTenantId) {
    return req.session.impersonatingTenantId;
  }
  return req.session.tenantId || 0;
}

function checkPasswordStrength(p: string): { ok: boolean; reason?: string } {
  if (!p || p.length < 8) return { ok: false, reason: 'At least 8 characters' };
  if (!/[A-Z]/.test(p)) return { ok: false, reason: 'At least one uppercase letter' };
  if (!/[a-z]/.test(p)) return { ok: false, reason: 'At least one lowercase letter' };
  if (!/[0-9]/.test(p)) return { ok: false, reason: 'At least one digit' };
  return { ok: true };
}

const loginAttempts = new Map<string, { times: number[]; lockUntil: number }>();

function checkRateLimit(email: string): { blocked: boolean; retryAfter?: number; remaining?: number } {
  const now = Date.now();
  const windowMs = 5 * 60 * 1000;
  const max = 5;
  let rec = loginAttempts.get(email);
  if (!rec) { rec = { times: [], lockUntil: 0 }; loginAttempts.set(email, rec); }
  if (rec.lockUntil > now) return { blocked: true, retryAfter: Math.ceil((rec.lockUntil - now) / 1000) };
  rec.times = rec.times.filter(t => now - t < windowMs);
  if (rec.times.length >= max) {
    rec.lockUntil = now + windowMs;
    return { blocked: true, retryAfter: Math.ceil(windowMs / 1000) };
  }
  return { blocked: false, remaining: max - rec.times.length };
}
function recordLoginFailure(email: string) {
  let rec = loginAttempts.get(email);
  if (!rec) { rec = { times: [], lockUntil: 0 }; loginAttempts.set(email, rec); }
  rec.times.push(Date.now());
}
function resetLoginAttempts(email: string) { loginAttempts.delete(email); }

app.get('/api/health', async (_req, res) => {
  try { await qOne('SELECT 1'); res.json({ ok: true, db: 'up', ts: new Date().toISOString() }); }
  catch { res.status(503).json({ ok: false, db: 'down' }); }
});

app.get('/api/config', (_req, res) => res.json({ demoMode: DEMO_MODE }));

app.post('/api/login', async (req: Request, res: Response) => {
  const body = req.body as { email?: string; password?: string };
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

  const rl = checkRateLimit(email);
  if (rl.blocked) return res.status(429).json({ error: `Too many attempts. Try again in ${rl.retryAfter}s.` });

  const user = await qOne('SELECT * FROM users WHERE LOWER(email) = $1', [email]);
  const dummyHash = '$2b$12$invalidhashfordummycheck000000000000000000000000000000';
  const hashToCheck = user ? user.password_hash : dummyHash;
  const ok = await bcrypt.compare(password, hashToCheck);

  if (!user || !ok) {
    recordLoginFailure(email);
    await audit(req, 'login_failed', email);
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  if (user.status !== 'active') {
    await audit(req, 'login_disabled', email);
    return res.status(403).json({ error: 'Account disabled' });
  }

  resetLoginAttempts(email);

  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'Session error' });
    req.session.userId = user.id;
    req.session.email = user.email;
    req.session.role = user.role;
    req.session.tenantId = user.tenant_id || user.id;
    req.session.impersonatingTenantId = null;
    req.session.access = JSON.parse(user.access_json || '{}');
    req.session.name = user.name;

    req.session.save(async (err2) => {
      if (err2) return res.status(500).json({ error: 'Session save error' });
      await audit(req, 'login', user.email);
      res.json({
        id: user.id, name: user.name, email: user.email, role: user.role,
        tenantId: user.tenant_id || user.id,
        access: JSON.parse(user.access_json || '{}'),
      });
    });
  });
});

app.post('/api/logout', (req, res) => {
  if (req.session && req.session.userId) audit(req, 'logout', req.session.email);
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/me', requireAuth, (req, res) => {
  res.json({
    id: req.session.userId, name: req.session.name, email: req.session.email,
    role: req.session.role, tenantId: req.session.tenantId,
    access: req.session.access || {},
    impersonatingTenantId: req.session.impersonatingTenantId || null,
  });
});

app.post('/api/impersonate/:tenantId', requireRole('superadmin'), async (req, res) => {
  const tenantId = Number(req.params.tenantId);
  const t = await qOne("SELECT id, name, email FROM users WHERE id = $1 AND role = 'admin'", [tenantId]);
  if (!t) return res.status(404).json({ error: 'Tenant not found' });
  req.session.impersonatingTenantId = tenantId;
  await audit(req, 'impersonate_start', `tenant_id=${tenantId}`);
  res.json({ ok: true, tenant: { id: t.id, tenantName: t.name, name: t.name, email: t.email } });
});

app.post('/api/impersonate/end', requireRole('superadmin'), async (req, res) => {
  req.session.impersonatingTenantId = null;
  await audit(req, 'impersonate_end', '');
  res.json({ ok: true });
});

/* =================== MASTER DATA =================== */
app.get('/api/master', requireAuth, async (req, res) => {
  const tid = effTenant(req);
  if (!tid) return res.json({ cardNames: [], cardTypes: [], applications: [], cardRates: [], customerCharges: [] });

  const [cardNames, cardTypes, applications, cardRates, customerCharges] = await Promise.all([
    qAll<{ name: string }>('SELECT name FROM master_card_names WHERE tenant_id = $1 ORDER BY name', [tid]),
    qAll<{ name: string }>('SELECT name FROM master_card_types WHERE tenant_id = $1 ORDER BY name', [tid]),
    qAll('SELECT id, name, rate, bank_withdraw_rate AS "bankWithdrawRate", opening_balance AS "openingBalance", frozen FROM master_applications WHERE tenant_id = $1 ORDER BY name', [tid]),
    qAll('SELECT card_type AS "cardType", value FROM master_card_rates WHERE tenant_id = $1', [tid]),
    qAll('SELECT card_type AS "cardType", percent FROM master_customer_charges WHERE tenant_id = $1', [tid]),
  ]);

  res.json({
    cardNames: cardNames.map(r => r.name),
    cardTypes: cardTypes.map(r => r.name),
    applications, cardRates, customerCharges,
  });
});

app.post('/api/master/card-names', requireRole('admin', 'superadmin'), async (req, res) => {
  const name = String((req.body as any).name || '').trim();
  if (!name) return res.status(400).json({ error: 'Name required' });
  await qRun('INSERT INTO master_card_names (tenant_id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING', [effTenant(req), name]);
  res.json({ ok: true });
});

app.delete('/api/master/card-names/:name', requireRole('admin', 'superadmin'), async (req, res) => {
  await qRun('DELETE FROM master_card_names WHERE tenant_id = $1 AND name = $2', [effTenant(req), req.params.name]);
  res.json({ ok: true });
});

app.post('/api/master/card-types', requireRole('admin', 'superadmin'), async (req, res) => {
  const name = String((req.body as any).name || '').trim();
  if (!name) return res.status(400).json({ error: 'Name required' });
  await qRun('INSERT INTO master_card_types (tenant_id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING', [effTenant(req), name]);
  res.json({ ok: true });
});

app.delete('/api/master/card-types/:name', requireRole('admin', 'superadmin'), async (req, res) => {
  await qRun('DELETE FROM master_card_types WHERE tenant_id = $1 AND name = $2', [effTenant(req), req.params.name]);
  res.json({ ok: true });
});

app.post('/api/master/applications', requireRole('admin', 'superadmin'), async (req, res) => {
  const b = req.body as { name?: string; rate?: number; bankWithdrawRate?: number };
  if (!b.name) return res.status(400).json({ error: 'Name required' });
  await qRun(
    'INSERT INTO master_applications (tenant_id, name, rate, bank_withdraw_rate) VALUES ($1, $2, $3, $4)',
    [effTenant(req), String(b.name).trim(), Number(b.rate) || 0, Number(b.bankWithdrawRate) || 0]
  );
  res.json({ ok: true });
});

app.delete('/api/master/applications/:name', requireRole('admin', 'superadmin'), async (req, res) => {
  const tid = effTenant(req);
  const appRow = await qOne('SELECT * FROM master_applications WHERE tenant_id = $1 AND name = $2', [tid, req.params.name]);
  if (!appRow) return res.status(404).json({ error: 'Not found' });
  if (appRow.frozen) return res.status(400).json({ error: 'Application is frozen. Unfreeze it first to delete.' });
  await qRun('DELETE FROM master_applications WHERE tenant_id = $1 AND name = $2', [tid, req.params.name]);
  res.json({ ok: true });
});

app.patch('/api/master/applications/:name', requireRole('admin', 'superadmin'), async (req, res) => {
  const tid = effTenant(req);
  const appRow = await qOne('SELECT * FROM master_applications WHERE tenant_id = $1 AND name = $2', [tid, req.params.name]);
  if (!appRow) return res.status(404).json({ error: 'Not found' });

  const b = req.body as { rate?: number; bankWithdrawRate?: number; openingBalance?: number; frozen?: boolean };

  /* Frozen guard: only allow unfreeze ({ frozen: false } alone) */
  if (appRow.frozen) {
    const bodyKeys = Object.keys(req.body || {});
    const onlyUnfreeze = b.frozen === false && bodyKeys.length === 1;
    if (!onlyUnfreeze) {
      return res.status(400).json({ error: 'Application is frozen. Unfreeze it first to edit.' });
    }
  }

  const updates: Record<string, unknown> = {};
  if (b.rate !== undefined) updates.rate = Number(b.rate);
  if (b.bankWithdrawRate !== undefined) updates.bank_withdraw_rate = Number(b.bankWithdrawRate);
  if (b.openingBalance !== undefined) updates.opening_balance = Number(b.openingBalance);
  if (b.frozen !== undefined) updates.frozen = !!b.frozen;

  const keys = Object.keys(updates);
  if (keys.length === 0) return res.json({ ok: true });

  const setClause = keys.map((k, i) => `${k} = $${i + 1}`).join(', ');
  const values = keys.map(k => updates[k]);
  await qRun(`UPDATE master_applications SET ${setClause} WHERE id = $${keys.length + 1}`, [...values, appRow.id]);
  res.json({ ok: true });
});

app.post('/api/master/card-rates', requireRole('admin', 'superadmin'), async (req, res) => {
  const b = req.body as { cardType?: string; value?: number };
  if (!b.cardType) return res.status(400).json({ error: 'cardType required' });
  await qRun(
    `INSERT INTO master_card_rates (tenant_id, card_type, value) VALUES ($1, $2, $3)
     ON CONFLICT (tenant_id, card_type) DO UPDATE SET value = EXCLUDED.value`,
    [effTenant(req), b.cardType, Number(b.value) || 0]
  );
  res.json({ ok: true });
});

app.delete('/api/master/card-rates/:type', requireRole('admin', 'superadmin'), async (req, res) => {
  await qRun('DELETE FROM master_card_rates WHERE tenant_id = $1 AND card_type = $2', [effTenant(req), req.params.type]);
  res.json({ ok: true });
});

app.post('/api/master/customer-charges', requireRole('admin', 'superadmin'), async (req, res) => {
  const b = req.body as { cardType?: string; percent?: number };
  if (!b.cardType) return res.status(400).json({ error: 'cardType required' });
  await qRun(
    `INSERT INTO master_customer_charges (tenant_id, card_type, percent) VALUES ($1, $2, $3)
     ON CONFLICT (tenant_id, card_type) DO UPDATE SET percent = EXCLUDED.percent`,
    [effTenant(req), b.cardType, Number(b.percent) || 0]
  );
  res.json({ ok: true });
});

app.delete('/api/master/customer-charges/:type', requireRole('admin', 'superadmin'), async (req, res) => {
  await qRun('DELETE FROM master_customer_charges WHERE tenant_id = $1 AND card_type = $2', [effTenant(req), req.params.type]);
  res.json({ ok: true });
});

/* =================== BANKS =================== */
app.get('/api/banks', requireAuth, async (req, res) => {
  const rows = await qAll(
    'SELECT id, bank_name AS "bankName", account_number AS "accountNumber", ifsc FROM banks WHERE tenant_id = $1',
    [effTenant(req)]
  );
  res.json(rows);
});

app.post('/api/banks', requireRole('admin', 'superadmin'), async (req, res) => {
  const b = req.body as { bankName?: string; accountNumber?: string; ifsc?: string };
  if (!b.bankName || !b.accountNumber || !b.ifsc) return res.status(400).json({ error: 'All fields required' });
  if (!/^\d{9,18}$/.test(b.accountNumber)) return res.status(400).json({ error: 'Account number must be 9–18 digits' });
  if (!/^[A-Z]{4}0[A-Z0-9]{6}$/.test(b.ifsc.toUpperCase())) return res.status(400).json({ error: 'Invalid IFSC' });

  await qRun(
    'INSERT INTO banks (tenant_id, bank_name, account_number, ifsc) VALUES ($1, $2, $3, $4)',
    [effTenant(req), b.bankName.trim(), b.accountNumber, b.ifsc.toUpperCase()]
  );
  res.json({ ok: true });
});

app.delete('/api/banks/:id', requireRole('admin', 'superadmin'), async (req, res) => {
  await qRun('DELETE FROM banks WHERE id = $1 AND tenant_id = $2', [req.params.id, effTenant(req)]);
  res.json({ ok: true });
});

/* =================== TENANTS =================== */
app.get('/api/tenants', requireAuth, async (req, res) => {
  if (req.session.role === 'superadmin') {
    const rows = await qAll("SELECT id, name, email, status, name AS \"tenantName\" FROM users WHERE role = 'admin' ORDER BY id DESC");
    return res.json(rows);
  }
  if (req.session.role === 'admin') {
    const rows = await qAll("SELECT id, name, email, status, name AS \"tenantName\" FROM users WHERE id = $1", [req.session.tenantId]);
    return res.json(rows);
  }
  res.status(403).json({ error: 'Forbidden' });
});

app.post('/api/tenants', requireRole('superadmin'), async (req, res) => {
  const b = req.body as { name?: string; email?: string; password?: string; phone?: string };
  if (!b.name || !b.email || !b.password) return res.status(400).json({ error: 'Name, email, password required' });
  const strength = checkPasswordStrength(b.password);
  if (!strength.ok) return res.status(400).json({ error: 'Password too weak: ' + strength.reason });

  const emailLower = b.email.trim().toLowerCase();
  const existing = await qOne('SELECT 1 FROM users WHERE LOWER(email) = $1', [emailLower]);
  if (existing) return res.status(409).json({ error: 'Email already in use' });

  const hash = await bcrypt.hash(b.password, 12);
  const tid = await qInsert(
    "INSERT INTO users (email, name, password_hash, role, status, phone) VALUES ($1, $2, $3, 'admin', 'active', $4)",
    [emailLower, b.name.trim(), hash, b.phone || null]
  );
  await qRun('UPDATE users SET tenant_id = $1 WHERE id = $2', [tid, tid]);

  for (const t of ['Visa', 'Mastercard', 'RuPay', 'Amex']) {
    await qRun('INSERT INTO master_card_types (tenant_id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING', [tid, t]);
  }
  for (const n of ['Platinum Rewards', 'Gold Card', 'Silver Card']) {
    await qRun('INSERT INTO master_card_names (tenant_id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING', [tid, n]);
  }

  await audit(req, 'create_tenant', `${b.name} <${emailLower}>`);
  res.json({ ok: true, id: tid });
});

app.patch('/api/tenants/:id/status', requireRole('superadmin'), async (req, res) => {
  const status = (req.body as any).status === 'disabled' ? 'disabled' : 'active';
  await qRun("UPDATE users SET status = $1 WHERE id = $2 AND role = 'admin'", [status, req.params.id]);
  await audit(req, 'tenant_status', `id=${req.params.id} status=${status}`);
  res.json({ ok: true });
});

/* =================== USERS =================== */
app.get('/api/users', requireRole('admin', 'superadmin'), async (req, res) => {
  const rows = await qAll(
    "SELECT id, name, email, phone, aadhar, pan, access_json, status FROM users WHERE role = 'user' AND tenant_id = $1 ORDER BY id DESC",
    [effTenant(req)]
  );
  res.json(rows.map((u: any) => ({ ...u, access: JSON.parse(u.access_json || '{}') })));
});

app.post('/api/users', requireRole('admin', 'superadmin'), async (req, res) => {
  const b = req.body as { name?: string; email?: string; password?: string };
  if (!b.name || !b.email || !b.password) return res.status(400).json({ error: 'All fields required' });
  const strength = checkPasswordStrength(b.password);
  if (!strength.ok) return res.status(400).json({ error: 'Password too weak: ' + strength.reason });

  const emailLower = b.email.trim().toLowerCase();
  const existing = await qOne('SELECT 1 FROM users WHERE LOWER(email) = $1', [emailLower]);
  if (existing) return res.status(409).json({ error: 'Email already in use' });

  const hash = await bcrypt.hash(b.password, 12);
  const id = await qInsert(
    "INSERT INTO users (email, name, password_hash, role, tenant_id, status, access_json) VALUES ($1, $2, $3, 'user', $4, 'active', $5)",
    [emailLower, b.name.trim(), hash, effTenant(req), JSON.stringify({
      cardDetails: true, pendingBill: true, bankWithdraw: false,
      customerReport: false, editBill: true, reports: false,
    })]
  );
  await audit(req, 'create_user', `${b.name} <${emailLower}>`);
  res.json({ ok: true, id });
});

app.patch('/api/users/:id/access', requireRole('admin', 'superadmin'), async (req, res) => {
  await qRun(
    "UPDATE users SET access_json = $1 WHERE id = $2 AND role = 'user' AND tenant_id = $3",
    [JSON.stringify((req.body as any).access || {}), req.params.id, effTenant(req)]
  );
  await audit(req, 'update_access', `user_id=${req.params.id}`);
  res.json({ ok: true });
});

app.delete('/api/users/:id', requireRole('admin', 'superadmin'), async (req, res) => {
  await qRun("DELETE FROM users WHERE id = $1 AND role = 'user' AND tenant_id = $2", [req.params.id, effTenant(req)]);
  await audit(req, 'delete_user', `id=${req.params.id}`);
  res.json({ ok: true });
});

/* =================== USER CARDS =================== */
app.get('/api/user-cards', requireAuth, async (req, res) => {
  const role = effRole(req);
  const tid = effTenant(req);
  let rows: any[];
  if (role === 'user') {
    rows = await qAll(
      'SELECT id, owner_id AS "ownerId", card_name AS "cardName", card_number_enc, card_number_last4 AS last4, card_type AS "cardType", phone FROM user_cards WHERE owner_id = $1 AND tenant_id = $2',
      [req.session.userId, tid]
    );
  } else {
    rows = await qAll(
      'SELECT id, owner_id AS "ownerId", card_name AS "cardName", card_number_enc, card_number_last4 AS last4, card_type AS "cardType", phone FROM user_cards WHERE tenant_id = $1',
      [tid]
    );
  }
  res.json(rows.map((r: any) => ({
    id: r.id, ownerId: r.ownerId, cardName: r.cardName,
    fullNumber: decryptCard(r.card_number_enc), last4: r.last4,
    cardType: r.cardType, phone: r.phone,
  })));
});

app.post('/api/user-cards', requireAuth, async (req, res) => {
  if (effRole(req) !== 'user') return res.status(403).json({ error: 'Only users can add their own cards' });
  const tid = effTenant(req);
  const b = req.body as { cardName?: string; cardNumber?: string; cardType?: string; phone?: string };
  if (!b.cardName || !b.cardNumber || !b.cardType || !b.phone) return res.status(400).json({ error: 'All fields required' });
  if (!/^\d{16}$/.test(String(b.cardNumber))) return res.status(400).json({ error: 'Card number must be 16 digits' });
  if (!/^\d{10}$/.test(String(b.phone))) return res.status(400).json({ error: 'Phone must be 10 digits' });

  const cn = await qOne('SELECT 1 FROM master_card_names WHERE tenant_id = $1 AND name = $2', [tid, b.cardName]);
  if (!cn) return res.status(400).json({ error: 'Unknown card name' });
  const ct = await qOne('SELECT 1 FROM master_card_types WHERE tenant_id = $1 AND name = $2', [tid, b.cardType]);
  if (!ct) return res.status(400).json({ error: 'Unknown card type' });

  const id = await qInsert(
    'INSERT INTO user_cards (tenant_id, owner_id, card_name, card_number_enc, card_number_last4, card_type, phone) VALUES ($1,$2,$3,$4,$5,$6,$7)',
    [tid, req.session.userId, b.cardName, encryptCard(b.cardNumber), last4(b.cardNumber), b.cardType, b.phone]
  );
  await audit(req, 'card_added', `id=${id} last4=${last4(b.cardNumber)}`);
  res.json({ ok: true, id });
});

app.patch('/api/user-cards/:id', requireAuth, async (req, res) => {
  if (effRole(req) !== 'user') return res.status(403).json({ error: 'Only users can edit their own cards' });
  const tid = effTenant(req);
  const card = await qOne('SELECT * FROM user_cards WHERE id = $1 AND owner_id = $2 AND tenant_id = $3', [req.params.id, req.session.userId, tid]);
  if (!card) return res.status(404).json({ error: 'Card not found' });

  const b = req.body as { cardName?: string; cardNumber?: string; cardType?: string; phone?: string };
  const updates: Record<string, unknown> = {};

  if (b.cardName) {
    const cn = await qOne('SELECT 1 FROM master_card_names WHERE tenant_id = $1 AND name = $2', [tid, b.cardName]);
    if (!cn) return res.status(400).json({ error: 'Unknown card name' });
    updates.card_name = String(b.cardName).trim();
  }
  if (b.cardType) {
    const ct = await qOne('SELECT 1 FROM master_card_types WHERE tenant_id = $1 AND name = $2', [tid, b.cardType]);
    if (!ct) return res.status(400).json({ error: 'Unknown card type' });
    updates.card_type = String(b.cardType).trim();
  }
  if (b.phone) {
    if (!/^\d{10}$/.test(String(b.phone))) return res.status(400).json({ error: 'Phone must be 10 digits' });
    updates.phone = String(b.phone);
  }
  if (b.cardNumber) {
    if (!/^\d{16}$/.test(String(b.cardNumber))) return res.status(400).json({ error: 'Card number must be 16 digits' });
    updates.card_number_enc = encryptCard(String(b.cardNumber));
    updates.card_number_last4 = last4(String(b.cardNumber));
  }

  const keys = Object.keys(updates);
  if (!keys.length) return res.json({ ok: true });
  const setClause = keys.map((k, i) => `${k} = $${i + 1}`).join(', ');
  const values = keys.map(k => updates[k]);
  await qRun(`UPDATE user_cards SET ${setClause} WHERE id = $${keys.length + 1}`, [...values, card.id]);
  await audit(req, 'card_updated', `id=${card.id}`);
  res.json({ ok: true });
});

app.get('/api/user-cards/:id/reveal', requireAuth, async (req, res) => {
  const role = effRole(req);
  const tid = effTenant(req);
  let card: any;
  if (role === 'user') {
    card = await qOne('SELECT * FROM user_cards WHERE id = $1 AND owner_id = $2 AND tenant_id = $3', [req.params.id, req.session.userId, tid]);
  } else {
    card = await qOne('SELECT * FROM user_cards WHERE id = $1 AND tenant_id = $2', [req.params.id, tid]);
  }
  if (!card) return res.status(404).json({ error: 'Not found' });
  await audit(req, 'card_revealed', `id=${card.id} last4=${card.card_number_last4}`);
  res.json({ fullNumber: decryptCard(card.card_number_enc) });
});

/* =================== BILLS =================== */
app.get('/api/bills', requireAuth, async (req, res) => {
  const role = effRole(req);
  const tid = effTenant(req);
  let bills: any[];
  if (role === 'user') {
    bills = await qAll('SELECT * FROM bills WHERE owner_id = $1 AND tenant_id = $2 ORDER BY id DESC', [req.session.userId, tid]);
  } else {
    bills = await qAll('SELECT * FROM bills WHERE tenant_id = $1 ORDER BY id DESC', [tid]);
  }

  const out = await Promise.all(bills.map(async (b: any) => {
    const [savedPayments, savedReceived] = await Promise.all([
      qAll(
        'SELECT date, paid, application, deduction, rate_at_time AS "rateAtTime", app_opening_before AS "appOpeningBefore", app_balance_after AS "appBalanceAfter" FROM bill_payments WHERE bill_id = $1 ORDER BY id',
        [b.id]
      ),
      qAll(
        'SELECT date, amount, application, charge, app_opening_before AS "appOpeningBefore", app_balance_after AS "appBalanceAfter", bill_remaining_at_time AS "billRemainingAtTime" FROM bill_received WHERE bill_id = $1 ORDER BY id',
        [b.id]
      ),
    ]);
    return {
      id: b.id, ownerId: b.owner_id, ownerName: b.owner_name,
      cardName: b.card_name, cardType: b.card_type, last4: b.last4,
      userCardId: b.user_card_id,
      totalAmount: b.total_amount, remainingAmount: b.remaining_amount, lastDate: b.last_date,
      createdAt: b.created_at,
      savedPayments, savedReceived,
    };
  }));
  res.json(out);
});

app.post('/api/bills', requireAuth, async (req, res) => {
  if (effRole(req) !== 'user') return res.status(403).json({ error: 'Only users can create bills' });
  const tid = effTenant(req);
  const b = req.body as { userCardId?: string | number; amount?: number; lastDate?: string };
  if (!b.userCardId || !(Number(b.amount) > 0)) return res.status(400).json({ error: 'Card and amount required' });

  if (b.lastDate) {
    const today = new Date().toISOString().slice(0, 10);
    if (b.lastDate < today) return res.status(400).json({ error: 'Last date must be today or in the future' });
  }

  const card = await qOne('SELECT * FROM user_cards WHERE id = $1 AND owner_id = $2 AND tenant_id = $3', [b.userCardId, req.session.userId, tid]);
  if (!card) return res.status(404).json({ error: 'Card not found' });

  const existing = await qOne(
    'SELECT id FROM bills WHERE user_card_id = $1 AND owner_id = $2 AND remaining_amount > 0.005',
    [b.userCardId, req.session.userId]
  );
  if (existing) return res.status(409).json({ error: 'You already have a pending bill for this card. Edit the existing bill instead.' });

  const id = await qInsert(
    'INSERT INTO bills (tenant_id, owner_id, owner_name, card_name, card_type, last4, total_amount, remaining_amount, last_date, user_card_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',
    [tid, req.session.userId, req.session.name, card.card_name, card.card_type, card.card_number_last4, Number(b.amount), Number(b.amount), b.lastDate || null, card.id]
  );
  await audit(req, 'bill_created', `bill_id=${id} amount=${b.amount}`);
  res.json({ ok: true, id });
});

app.patch('/api/bills/:id', requireAuth, async (req, res) => {
  if (effRole(req) !== 'user') return res.status(403).json({ error: 'Only users can edit their own bills' });
  const tid = effTenant(req);
  const bill = await qOne('SELECT * FROM bills WHERE id = $1 AND owner_id = $2 AND tenant_id = $3', [req.params.id, req.session.userId, tid]);
  if (!bill) return res.status(404).json({ error: 'Bill not found' });

  const b = req.body as { totalAmount?: number; lastDate?: string };
  const updates: Record<string, unknown> = {};

  if (b.totalAmount !== undefined) {
    const newTotal = Number(b.totalAmount);
    if (!(newTotal >= 0)) return res.status(400).json({ error: 'Invalid total amount' });
    const paidSoFar = Number(bill.total_amount) - Number(bill.remaining_amount);
    if (newTotal < paidSoFar) return res.status(400).json({ error: `Total cannot be less than already paid (₹${paidSoFar})` });
    updates.total_amount = newTotal;
    updates.remaining_amount = newTotal - paidSoFar;
  }

  if (b.lastDate !== undefined) {
    const today = new Date().toISOString().slice(0, 10);
    if (b.lastDate && b.lastDate < today) return res.status(400).json({ error: 'Last date must be today or in the future' });
    updates.last_date = b.lastDate;
  }

  const keys = Object.keys(updates);
  if (!keys.length) return res.json({ ok: true });
  const setClause = keys.map((k, i) => `${k} = $${i + 1}`).join(', ');
  const values = keys.map(k => updates[k]);
  await qRun(`UPDATE bills SET ${setClause} WHERE id = $${keys.length + 1}`, [...values, bill.id]);
  await audit(req, 'bill_updated', `bill_id=${bill.id}`);
  res.json({ ok: true });
});

app.post('/api/bills/:id/payments', requireRole('admin', 'superadmin'), async (req, res) => {
  const tid = effTenant(req);
  const bill = await qOne('SELECT * FROM bills WHERE id = $1 AND tenant_id = $2', [req.params.id, tid]);
  if (!bill) return res.status(404).json({ error: 'Bill not found' });

  const payments = Array.isArray((req.body as any).payments) ? (req.body as any).payments : [];
  if (!payments.length) return res.status(400).json({ error: 'No payments' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    let totalApplied = 0;
    for (const p of payments) {
      const amt = Number(p.amount) || 0;
      if (amt <= 0) continue;

      const appRowRes = await client.query('SELECT * FROM master_applications WHERE tenant_id = $1 AND name = $2', [tid, p.application]);
      const appRow = appRowRes.rows[0];
      if (!appRow) throw new Error('Unknown application: ' + p.application);
      if (appRow.frozen) throw new Error('Application is frozen: ' + p.application);

      const rate = Number(appRow.rate) || 0;
      const deduction = amt + rate;
      const openingBefore = Number(appRow.opening_balance) || 0;
      const balanceAfter = openingBefore - deduction;

      await client.query('UPDATE master_applications SET opening_balance = $1 WHERE id = $2', [balanceAfter, appRow.id]);
      await client.query(
        'INSERT INTO bill_payments (bill_id, paid, application, deduction, rate_at_time, app_opening_before, app_balance_after) VALUES ($1,$2,$3,$4,$5,$6,$7)',
        [bill.id, amt, p.application, deduction, rate, openingBefore, balanceAfter]
      );
      await client.query('UPDATE bills SET remaining_amount = GREATEST(0, remaining_amount - $1) WHERE id = $2', [amt, bill.id]);
      totalApplied += amt;
    }
    await client.query('COMMIT');

    if (totalApplied > 0) {
      await qRun(
        'INSERT INTO notifications (user_id, tenant_id, kind, title, meta) VALUES ($1,$2,$3,$4,$5)',
        [bill.owner_id, tid, 'paid', `Payment applied to Bill #${bill.id}`, `Amount: ₹${totalApplied} • Card: ${bill.card_name}`]
      );
    }

    await audit(req, 'payments_applied', `bill_id=${bill.id} count=${payments.length}`);
    res.json({ ok: true });
  } catch (e: any) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: e.message });
  } finally {
    client.release();
  }
});

app.post('/api/bills/:id/received', requireRole('admin', 'superadmin'), async (req, res) => {
  const tid = effTenant(req);
  const bill = await qOne('SELECT * FROM bills WHERE id = $1 AND tenant_id = $2', [req.params.id, tid]);
  if (!bill) return res.status(404).json({ error: 'Bill not found' });

  const entries = Array.isArray((req.body as any).entries) ? (req.body as any).entries : [];
  if (!entries.length) return res.status(400).json({ error: 'No entries' });

  const rateCfg = await qOne('SELECT value FROM master_card_rates WHERE tenant_id = $1 AND card_type = $2', [tid, bill.card_type]);
  const chargePercent = rateCfg ? Number(rateCfg.value) || 0 : 0;

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    let totalReceived = 0;
    for (const r of entries) {
      const amt = Number(r.amount) || 0;
      if (amt <= 0) continue;

      const appRowRes = await client.query('SELECT * FROM master_applications WHERE tenant_id = $1 AND name = $2', [tid, r.application]);
      const appRow = appRowRes.rows[0];
      if (!appRow) throw new Error('Unknown application: ' + r.application);
      if (appRow.frozen) throw new Error('Application is frozen: ' + r.application);

      const charge = Math.round(amt * chargePercent) / 100;
      const openingBefore = Number(appRow.opening_balance) || 0;
      const balanceAfter = openingBefore + amt - charge;
      const billNowRes = await client.query('SELECT remaining_amount FROM bills WHERE id = $1', [bill.id]);
      const billNow = billNowRes.rows[0];

      await client.query('UPDATE master_applications SET opening_balance = $1 WHERE id = $2', [balanceAfter, appRow.id]);
      await client.query(
        'INSERT INTO bill_received (bill_id, amount, application, charge, app_opening_before, app_balance_after, bill_remaining_at_time) VALUES ($1,$2,$3,$4,$5,$6,$7)',
        [bill.id, amt, r.application, charge, openingBefore, balanceAfter, billNow.remaining_amount]
      );
      totalReceived += amt;
    }
    await client.query('COMMIT');

    if (totalReceived > 0) {
      await qRun(
        'INSERT INTO notifications (user_id, tenant_id, kind, title, meta) VALUES ($1,$2,$3,$4,$5)',
        [bill.owner_id, tid, 'received', `Payment received for Bill #${bill.id}`, `Amount: ₹${totalReceived} • Card: ${bill.card_name}`]
      );
    }

    await audit(req, 'received_applied', `bill_id=${bill.id} count=${entries.length}`);
    res.json({ ok: true });
  } catch (e: any) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: e.message });
  } finally {
    client.release();
  }
});

/* =================== PROFILE =================== */
app.get('/api/profile', requireAuth, async (req, res) => {
  const row = await qOne('SELECT name, phone, aadhar, pan FROM users WHERE id = $1', [req.session.userId]);
  res.json(row || {});
});

app.put('/api/profile', requireAuth, async (req, res) => {
  const b = req.body as { name?: string; phone?: string; aadhar?: string; pan?: string };
  if (b.phone && !/^\d{10}$/.test(b.phone)) return res.status(400).json({ error: 'Phone must be 10 digits' });
  if (b.aadhar && !/^\d{12}$/.test(b.aadhar)) return res.status(400).json({ error: 'Aadhar must be 12 digits' });
  if (b.pan && !/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(b.pan.toUpperCase())) return res.status(400).json({ error: 'Invalid PAN format' });

  await qRun(
    'UPDATE users SET name = COALESCE($1, name), phone = $2, aadhar = $3, pan = $4 WHERE id = $5',
    [b.name ? b.name.trim() : null, b.phone || null, b.aadhar || null, b.pan ? b.pan.toUpperCase() : null, req.session.userId]
  );
  res.json({ ok: true });
});

/* =================== NOTIFICATIONS =================== */
app.get('/api/notifications', requireAuth, async (req, res) => {
  const rows = await qAll(
    'SELECT id, user_id, kind, title, meta, is_read AS read FROM notifications WHERE user_id = $1 ORDER BY id DESC LIMIT 50',
    [req.session.userId]
  );
  res.json(rows);
});

app.post('/api/notifications/clear', requireAuth, async (req, res) => {
  await qRun('UPDATE notifications SET is_read = 1 WHERE user_id = $1', [req.session.userId]);
  res.json({ ok: true });
});

app.get('/api/withdrawals', requireAuth, (_req, res) => res.json([]));

app.get('/api/audit', requireRole('admin', 'superadmin'), async (req, res) => {
  const rows = await qAll(
    'SELECT ts, email, action, detail FROM audit_log WHERE tenant_id = $1 ORDER BY id DESC LIMIT 200',
    [effTenant(req)]
  );
  res.json(rows);
});

/* =================== SPA FALLBACK =================== */
app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'Not found' });
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  console.error('[error]', err.message);
  if (res.headersSent) return;
  res.status(500).json({ error: 'Server error' });
});

/* =================== BOOTSTRAP =================== */
async function ensureSuperAdmin(): Promise<void> {
  const existing = await qOne("SELECT id FROM users WHERE role = 'superadmin'");
  if (existing) return;

  const email = (process.env.BOOTSTRAP_SUPERADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.BOOTSTRAP_SUPERADMIN_PASSWORD || '';
  if (!email || !password) {
    console.error('\nERROR: No super admin exists and bootstrap credentials not set.\n');
    process.exit(1);
  }
  const strength = checkPasswordStrength(password);
  if (!strength.ok) {
    console.error(`\nERROR: BOOTSTRAP_SUPERADMIN_PASSWORD too weak: ${strength.reason}\n`);
    process.exit(1);
  }

  const hash = await bcrypt.hash(password, 12);
  await qRun(
    "INSERT INTO users (email, name, password_hash, role, status) VALUES ($1, 'Super Admin', $2, 'superadmin', 'active')",
    [email, hash]
  );
  console.log('\n============================================================');
  console.log('Super Admin created: ' + email);
  console.log('============================================================\n');
}

async function start(): Promise<void> {
  try {
    await initSchema();
    await ensureSuperAdmin();
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`CCS server running → http://localhost:${PORT} (${IS_PROD ? 'PRODUCTION' : 'development'})`);
    });
  } catch (e: any) {
    console.error('Startup failed:', e);
    process.exit(1);
  }
}

start();
