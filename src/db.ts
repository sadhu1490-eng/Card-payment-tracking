import { Pool } from 'pg';
import fs from 'fs';
import path from 'path';

if (!process.env.DATABASE_URL) {
  console.error('\nERROR: DATABASE_URL must be set in .env\n');
  process.exit(1);
}

const isProd = process.env.NODE_ENV === 'production';

export const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: isProd ? { rejectUnauthorized: false } : undefined,
  connectionTimeoutMillis: 5000,
  idleTimeoutMillis: 30000,
  max: 10,
});

pool.on('error', (err) => {
  console.error('[pg] unexpected client error:', err.message);
});

/* Query helpers — make route code readable */
export async function qOne<T = any>(sql: string, params: unknown[] = []): Promise<T | undefined> {
  const r = await pool.query(sql, params);
  return r.rows[0];
}

export async function qAll<T = any>(sql: string, params: unknown[] = []): Promise<T[]> {
  const r = await pool.query(sql, params);
  return r.rows;
}

export async function qRun(sql: string, params: unknown[] = []): Promise<number> {
  const r = await pool.query(sql, params);
  return r.rowCount || 0;
}

/* For INSERT ... RETURNING id */
export async function qInsert(sql: string, params: unknown[]): Promise<number> {
  const r = await pool.query(sql + ' RETURNING id', params);
  return r.rows[0].id;
}

/* Ensure schema exists — reads schema.sql from project root */
export async function initSchema(): Promise<void> {
  const schemaPath = path.resolve(process.cwd(), 'schema.sql');
  if (!fs.existsSync(schemaPath)) {
    console.warn('[db] schema.sql not found at', schemaPath);
    return;
  }
  const sql = fs.readFileSync(schemaPath, 'utf8');
  const client = await pool.connect();
  try {
    await client.query(sql);
    console.log('[db] schema ensured');
  } finally {
    client.release();
  }
}
