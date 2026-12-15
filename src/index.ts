import express, { type Request, type Response } from 'express';
import cors from 'cors';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { pool } from './db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.use(cors());
app.use(express.json({ limit: '5mb' }));
app.use(express.static(path.join(__dirname, '..', 'public')));

const PORT = parseInt(process.env.PORT ?? '3000', 10);

function tenantIdFromReq(req: Request): number | null {
  const t = req.header('x-tenant-id');
  return t ? Number(t) : null;
}
function userIdFromReq(req: Request): number | null {
  const u = req.header('x-user-id');
  return u ? Number(u) : null;
}
function round2(v: number) { return Math.round(v * 100) / 100; }

// ---------- AUTH ----------
app.post('/api/login', async (req: Request, res: Response) => {
  const { email, password } = req.body as { email: string; password: string };
  try {
    const superadmin = await pool.query(
  `SELECT id, name, email FROM superadmins WHERE email = $1 AND password = $2`,
  [email, password]
);
if (superadmin.rows.length) {
  const sa = superadmin.rows[0];
  return res.json({ role: 'superadmin', id: 0, tenantId: 0, name: sa.name, email: sa.email });
}
    const admin = await pool.query(
      `SELECT id, tenant_name, admin_name AS name, admin_email AS email, status
       FROM tenants WHERE admin_email = $1 AND admin_password = $2`,
      [email, password]
    );
    if (admin.rows.length) {
      const a = admin.rows[0];
      if (a.status === 'disabled') return res.status(403).json({ error: 'Account disabled' });
      return res.json({ role: 'admin', id: a.id, tenantId: a.id, name: a.name, email: a.email });
    }
    const user = await pool.query(
      `SELECT id, tenant_id, name, email, access
       FROM users WHERE email = $1 AND password = $2`,
      [email, password]
    );
    if (user.rows.length) {
      const u = user.rows[0];
      return res.json({ role: 'user', id: u.id, tenantId: u.tenant_id, name: u.name, email: u.email, access: u.access });
    }
    return res.status(401).json({ error: 'Invalid credentials' });
  } catch (e: any) {
    console.error(e);
    res.status(500).json({ error: e.message });
  }
});

// ---------- TENANTS ----------
app.get('/api/tenants', async (_req, res) => {
  const r = await pool.query(`SELECT * FROM tenants ORDER BY id`);
  res.json(r.rows);
});

app.post('/api/tenants', async (req, res) => {
  const { tenantName, name, email, password, phone, address } = req.body;
  try {
    const r = await pool.query(
      `INSERT INTO tenants (tenant_name, admin_name, admin_email, admin_password, phone, address)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
      [tenantName, name, email, password, phone || '', address || '']
    );
    res.json(r.rows[0]);
  } catch (e: any) { res.status(400).json({ error: e.message }); }
});

app.patch('/api/tenants/:id/status', async (req, res) => {
  const r = await pool.query(`UPDATE tenants SET status=$1 WHERE id=$2 RETURNING *`, [req.body.status, req.params.id]);
  res.json(r.rows[0]);
});

// ---------- MASTER ----------
app.get('/api/master', async (req, res) => {
  const tid = tenantIdFromReq(req);
  if (!tid) return res.status(400).json({ error: 'x-tenant-id required' });
  const [cn, ct, apps, rates, ccharges] = await Promise.all([
    pool.query(`SELECT name FROM card_names WHERE tenant_id=$1 ORDER BY id`, [tid]),
    pool.query(`SELECT name FROM card_types WHERE tenant_id=$1 ORDER BY id`, [tid]),
    pool.query(`SELECT * FROM applications WHERE tenant_id=$1 ORDER BY id`, [tid]),
    pool.query(`SELECT card_type, value FROM card_rates WHERE tenant_id=$1`, [tid]),
    pool.query(`SELECT card_type, percent FROM customer_charges WHERE tenant_id=$1`, [tid]),
  ]);
  res.json({
    cardNames: cn.rows.map(r => r.name),
    cardTypes: ct.rows.map(r => r.name),
    applications: apps.rows.map(a => ({
      name: a.name, rate: Number(a.rate),
      bankWithdrawRate: Number(a.bank_withdraw_rate),
      openingBalance: Number(a.opening_balance),
    })),
    cardRates: rates.rows.map(r => ({ cardType: r.card_type, mode: 'percentage', value: Number(r.value) })),
    customerCharges: ccharges.rows.map(c => ({ cardType: c.card_type, percent: Number(c.percent) })),
  });
});

app.post('/api/master/card-names', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  await pool.query(`INSERT INTO card_names (tenant_id, name) VALUES ($1,$2) ON CONFLICT DO NOTHING`, [tid, req.body.name]);
  res.json({ ok: true });
});
app.delete('/api/master/card-names/:name', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  await pool.query(`DELETE FROM card_names WHERE tenant_id=$1 AND name=$2`, [tid, req.params.name]);
  res.json({ ok: true });
});
app.post('/api/master/card-types', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  await pool.query(`INSERT INTO card_types (tenant_id, name) VALUES ($1,$2) ON CONFLICT DO NOTHING`, [tid, req.body.name]);
  res.json({ ok: true });
});
app.delete('/api/master/card-types/:name', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  await pool.query(`DELETE FROM card_types WHERE tenant_id=$1 AND name=$2`, [tid, req.params.name]);
  res.json({ ok: true });
});
app.post('/api/master/applications', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const { name, rate, bankWithdrawRate } = req.body;
  try {
    const r = await pool.query(
      `INSERT INTO applications (tenant_id, name, rate, bank_withdraw_rate, opening_balance)
       VALUES ($1,$2,$3,$4,0) RETURNING *`,
      [tid, name, Number(rate) || 0, Number(bankWithdrawRate) || 0]
    );
    res.json(r.rows[0]);
  } catch (e: any) { res.status(400).json({ error: e.message }); }
});
app.patch('/api/master/applications/:name', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const { rate, bankWithdrawRate, openingBalance } = req.body;
  await pool.query(
    `UPDATE applications SET rate=COALESCE($1,rate), bank_withdraw_rate=COALESCE($2,bank_withdraw_rate),
       opening_balance=COALESCE($3,opening_balance)
     WHERE tenant_id=$4 AND name=$5`,
    [rate ?? null, bankWithdrawRate ?? null, openingBalance ?? null, tid, req.params.name]
  );
  res.json({ ok: true });
});
app.delete('/api/master/applications/:name', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  await pool.query(`DELETE FROM applications WHERE tenant_id=$1 AND name=$2`, [tid, req.params.name]);
  res.json({ ok: true });
});
app.post('/api/master/card-rates', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const { cardType, value } = req.body;
  await pool.query(
    `INSERT INTO card_rates (tenant_id, card_type, value) VALUES ($1,$2,$3)
     ON CONFLICT (tenant_id, card_type) DO UPDATE SET value=EXCLUDED.value`,
    [tid, cardType, Number(value) || 0]
  );
  res.json({ ok: true });
});
app.delete('/api/master/card-rates/:cardType', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  await pool.query(`DELETE FROM card_rates WHERE tenant_id=$1 AND card_type=$2`, [tid, req.params.cardType]);
  res.json({ ok: true });
});
app.post('/api/master/customer-charges', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const { cardType, percent } = req.body;
  await pool.query(
    `INSERT INTO customer_charges (tenant_id, card_type, percent) VALUES ($1,$2,$3)
     ON CONFLICT (tenant_id, card_type) DO UPDATE SET percent=EXCLUDED.percent`,
    [tid, cardType, Number(percent) || 0]
  );
  res.json({ ok: true });
});
app.delete('/api/master/customer-charges/:cardType', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  await pool.query(`DELETE FROM customer_charges WHERE tenant_id=$1 AND card_type=$2`, [tid, req.params.cardType]);
  res.json({ ok: true });
});

// ---------- BANKS ----------
app.get('/api/banks', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const r = await pool.query(`SELECT * FROM banks WHERE tenant_id=$1 ORDER BY id`, [tid]);
  res.json(r.rows);
});
app.post('/api/banks', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const { bankName, accountNumber, ifsc } = req.body;
  try {
    const r = await pool.query(
      `INSERT INTO banks (tenant_id, bank_name, account_number, ifsc) VALUES ($1,$2,$3,$4) RETURNING *`,
      [tid, bankName, accountNumber, ifsc]
    );
    res.json(r.rows[0]);
  } catch (e: any) { res.status(400).json({ error: e.message }); }
});
app.delete('/api/banks/:id', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  await pool.query(`DELETE FROM banks WHERE tenant_id=$1 AND id=$2`, [tid, req.params.id]);
  res.json({ ok: true });
});

// ---------- USER CARDS ----------
app.get('/api/user-cards', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const uid = userIdFromReq(req);
  const r = uid
    ? await pool.query(`SELECT * FROM user_cards WHERE tenant_id=$1 AND owner_id=$2 ORDER BY id`, [tid, uid])
    : await pool.query(`SELECT * FROM user_cards WHERE tenant_id=$1 ORDER BY id`, [tid]);
  res.json(r.rows.map(c => ({
    id: c.id, ownerId: c.owner_id, cardName: c.card_name, last4: c.last4,
    cardType: c.card_type, fullNumber: c.full_number, phone: c.phone,
  })));
});
app.post('/api/user-cards', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const uid = userIdFromReq(req)!;
  const { cardName, cardNumber, cardType, phone } = req.body;
  const r = await pool.query(
    `INSERT INTO user_cards (tenant_id, owner_id, card_name, last4, card_type, full_number, phone)
     VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
    [tid, uid, cardName, cardNumber.slice(-4), cardType, cardNumber, phone]
  );
  res.json(r.rows[0]);
});

// ---------- BILLS ----------
app.get('/api/bills', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const uid = userIdFromReq(req);
  const billsQ = uid
    ? await pool.query(`SELECT * FROM pending_bills WHERE tenant_id=$1 AND owner_id=$2 ORDER BY id`, [tid, uid])
    : await pool.query(`SELECT * FROM pending_bills WHERE tenant_id=$1 ORDER BY id`, [tid]);
  const bills = billsQ.rows;
  const ids = bills.map(b => b.id);
  let sp: any[] = [], sr: any[] = [];
  if (ids.length) {
    sp = (await pool.query(`SELECT * FROM saved_payments WHERE bill_id = ANY($1) ORDER BY id`, [ids])).rows;
    sr = (await pool.query(`SELECT * FROM saved_received WHERE bill_id = ANY($1) ORDER BY id`, [ids])).rows;
  }
  const out = bills.map(b => ({
    id: b.id, ownerId: b.owner_id, ownerName: b.owner_name,
    cardName: b.card_name, cardType: b.card_type, last4: b.last4,
    totalAmount: Number(b.total_amount), remainingAmount: Number(b.remaining_amount),
    lastDate: b.last_date,
    savedPayments: sp.filter(x => x.bill_id === b.id).map(x => ({
      id: x.id, paid: Number(x.paid), application: x.application,
      rateAtTime: Number(x.rate_at_time), deduction: Number(x.deduction),
      appOpeningBefore: x.app_opening_before !== null ? Number(x.app_opening_before) : null,
      appBalanceAfter: x.app_balance_after !== null ? Number(x.app_balance_after) : null,
      date: x.date, billTotalAtTime: x.bill_total_at_time !== null ? Number(x.bill_total_at_time) : null,
      billRemainingAtTime: x.bill_remaining_at_time !== null ? Number(x.bill_remaining_at_time) : null,
    })),
    savedReceived: sr.filter(x => x.bill_id === b.id).map(x => ({
      id: x.id, amount: Number(x.amount), application: x.application,
      charge: Number(x.charge), cardTypeAtTime: x.card_type_at_time,
      appOpeningBefore: x.app_opening_before !== null ? Number(x.app_opening_before) : null,
      appBalanceAfter: x.app_balance_after !== null ? Number(x.app_balance_after) : null,
      date: x.date, billTotalAtTime: x.bill_total_at_time !== null ? Number(x.bill_total_at_time) : null,
      billRemainingAtTime: x.bill_remaining_at_time !== null ? Number(x.bill_remaining_at_time) : null,
    })),
  }));
  res.json(out);
});

app.post('/api/bills', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const uid = userIdFromReq(req)!;
  const { userCardId, amount, lastDate } = req.body;
  const card = await pool.query(`SELECT * FROM user_cards WHERE id=$1 AND owner_id=$2`, [userCardId, uid]);
  if (!card.rows.length) return res.status(404).json({ error: 'Card not found' });
  const c = card.rows[0];
  const u = (await pool.query(`SELECT name FROM users WHERE id=$1`, [uid])).rows[0];
  const r = await pool.query(
    `INSERT INTO pending_bills (tenant_id, owner_id, owner_name, card_name, card_type, last4, total_amount, remaining_amount, last_date)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$8) RETURNING *`,
    [tid, uid, u.name, c.card_name, c.card_type, c.last4, Number(amount), lastDate]
  );
  res.json(r.rows[0]);
});

// Apply payments (Step 1) — transactional
app.post('/api/bills/:id/payments', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const billId = Number(req.params.id);
  const { payments } = req.body as { payments: { amount: number; application: string }[] };
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const bill = (await client.query(`SELECT * FROM pending_bills WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, [billId, tid])).rows[0];
    if (!bill) throw new Error('Bill not found');
    let remaining = Number(bill.remaining_amount);
    for (const p of payments) {
      const app = (await client.query(`SELECT * FROM applications WHERE tenant_id=$1 AND name=$2 FOR UPDATE`, [tid, p.application])).rows[0];
      if (!app) throw new Error(`Application ${p.application} not found`);
      const rate = Number(app.rate);
      const deduction = Number(p.amount) + rate;
      if (deduction > Number(app.opening_balance)) throw new Error(`Insufficient balance in ${p.application}`);
      const openingBefore = Number(app.opening_balance);
      const balanceAfter = openingBefore - deduction;
      await client.query(`UPDATE applications SET opening_balance=$1 WHERE id=$2`, [balanceAfter, app.id]);
      await client.query(
        `INSERT INTO saved_payments (bill_id, paid, application, rate_at_time, deduction, app_opening_before, app_balance_after, date, bill_total_at_time, bill_remaining_at_time)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [billId, p.amount, p.application, rate, deduction, openingBefore, balanceAfter,
         new Date().toISOString().slice(0, 10), Number(bill.total_amount), remaining - p.amount]
      );
      remaining -= p.amount;
    }
    await client.query(`UPDATE pending_bills SET remaining_amount=$1 WHERE id=$2`, [remaining, billId]);
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e: any) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: e.message });
  } finally { client.release(); }
});

// Apply received (Step 2) — transactional
app.post('/api/bills/:id/received', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const billId = Number(req.params.id);
  const { entries } = req.body as { entries: { amount: number; application: string }[] };
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const bill = (await client.query(`SELECT * FROM pending_bills WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, [billId, tid])).rows[0];
    if (!bill) throw new Error('Bill not found');
    for (const r of entries) {
      const app = (await client.query(`SELECT * FROM applications WHERE tenant_id=$1 AND name=$2 FOR UPDATE`, [tid, r.application])).rows[0];
      if (!app) throw new Error(`Application ${r.application} not found`);
      const rateRow = (await client.query(`SELECT value FROM card_rates WHERE tenant_id=$1 AND card_type=$2`, [tid, bill.card_type])).rows[0];
      const pct = rateRow ? Number(rateRow.value) : 0;
      const charge = round2(r.amount * pct / 100);
      const openingBefore = Number(app.opening_balance);
      const balanceAfter = round2(openingBefore + r.amount - charge);
      await client.query(`UPDATE applications SET opening_balance=$1 WHERE id=$2`, [balanceAfter, app.id]);
      await client.query(
        `INSERT INTO saved_received (bill_id, amount, application, charge, card_type_at_time, app_opening_before, app_balance_after, date, bill_total_at_time, bill_remaining_at_time)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [billId, r.amount, r.application, charge, bill.card_type, openingBefore, balanceAfter,
         new Date().toISOString().slice(0, 10), Number(bill.total_amount), Number(bill.remaining_amount)]
      );
    }
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e: any) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: e.message });
  } finally { client.release(); }
});

// ---------- WITHDRAWALS ----------
app.get('/api/withdrawals', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const r = await pool.query(`SELECT * FROM withdrawals WHERE tenant_id=$1 ORDER BY id DESC`, [tid]);
  res.json(r.rows);
});
app.post('/api/withdrawals', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const uid = userIdFromReq(req)!;
  const { bankId, application, amount } = req.body;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const bank = (await client.query(`SELECT * FROM banks WHERE id=$1 AND tenant_id=$2`, [bankId, tid])).rows[0];
    const app = (await client.query(`SELECT * FROM applications WHERE tenant_id=$1 AND name=$2 FOR UPDATE`, [tid, application])).rows[0];
    if (!bank || !app) throw new Error('Bank or application not found');
    const rate = Number(app.bank_withdraw_rate);
    const totalDebit = Number(amount) + rate;
    if (totalDebit > Number(app.opening_balance)) throw new Error('Insufficient balance');
    const openingBefore = Number(app.opening_balance);
    const balanceAfter = openingBefore - totalDebit;
    await client.query(`UPDATE applications SET opening_balance=$1 WHERE id=$2`, [balanceAfter, app.id]);
    const user = (await client.query(`SELECT name FROM users WHERE id=$1`, [uid])).rows[0];
    await client.query(
      `INSERT INTO withdrawals (tenant_id, owner_id, owner_name, bank_id, bank_name, account_number, ifsc, application, withdraw_amount, rate_at_time, rate_deduction, total_debit, app_opening_before, app_balance_after, date)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
      [tid, uid, user.name, bank.id, bank.bank_name, bank.account_number, bank.ifsc,
       application, Number(amount), rate, rate, totalDebit, openingBefore, balanceAfter,
       new Date().toISOString().slice(0, 10)]
    );
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e: any) {
    await client.query('ROLLBACK');
    res.status(400).json({ error: e.message });
  } finally { client.release(); }
});

// ---------- USERS ----------
app.get('/api/users', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const r = await pool.query(
    `SELECT u.id, u.name, u.email, u.access, p.phone, p.aadhar, p.pan
     FROM users u LEFT JOIN profiles p ON p.user_id = u.id
     WHERE u.tenant_id=$1 ORDER BY u.id`, [tid]);
  res.json(r.rows.map(u => ({
    id: u.id, name: u.name, email: u.email, access: u.access || {},
    phone: u.phone || '', aadhar: u.aadhar || '', pan: u.pan || '',
  })));
});
app.post('/api/users', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  const { name, email, password } = req.body;
  try {
    const r = await pool.query(
      `INSERT INTO users (tenant_id, name, email, password, access) VALUES ($1,$2,$3,$4,'{}'::jsonb) RETURNING id, name, email, access`,
      [tid, name, email, password]
    );
    res.json(r.rows[0]);
  } catch (e: any) { res.status(400).json({ error: e.message }); }
});
app.patch('/api/users/:id/access', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  await pool.query(`UPDATE users SET access=$1 WHERE id=$2 AND tenant_id=$3`, [JSON.stringify(req.body.access), req.params.id, tid]);
  res.json({ ok: true });
});
app.delete('/api/users/:id', async (req, res) => {
  const tid = tenantIdFromReq(req)!;
  await pool.query(`DELETE FROM users WHERE id=$1 AND tenant_id=$2`, [req.params.id, tid]);
  res.json({ ok: true });
});

// ---------- PROFILE ----------
app.get('/api/profile', async (req, res) => {
  const uid = userIdFromReq(req)!;
  const r = await pool.query(`SELECT * FROM profiles WHERE user_id=$1`, [uid]);
  res.json(r.rows[0] || {});
});
app.put('/api/profile', async (req, res) => {
  const uid = userIdFromReq(req)!;
  const { name, phone, aadhar, pan } = req.body;
  await pool.query(
    `INSERT INTO profiles (user_id, name, phone, aadhar, pan) VALUES ($1,$2,$3,$4,$5)
     ON CONFLICT (user_id) DO UPDATE SET name=EXCLUDED.name, phone=EXCLUDED.phone, aadhar=EXCLUDED.aadhar, pan=EXCLUDED.pan`,
    [uid, name, phone, aadhar, pan]
  );
  res.json({ ok: true });
});

// ---------- NOTIFICATIONS ----------
app.get('/api/notifications', async (req, res) => {
  const uid = userIdFromReq(req)!;
  const r = await pool.query(`SELECT * FROM notifications WHERE user_id=$1 ORDER BY id DESC`, [uid]);
  res.json(r.rows);
});
app.post('/api/notifications/clear', async (req, res) => {
  const uid = userIdFromReq(req)!;
  await pool.query(`UPDATE notifications SET read=true WHERE user_id=$1`, [uid]);
  res.json({ ok: true });
});

// ---------- SPA fallback ----------
app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on port ${PORT}`);
});
