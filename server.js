'use strict';

require('dotenv').config();

const crypto = require('crypto');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const { Pool } = require('pg');

const PORT = Number(process.env.PORT) || 3000;
const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PROD = NODE_ENV === 'production';
const JWT_SECRET = process.env.JWT_SECRET || 'vaultpulse-dev-secret-key-change-in-production';
const BCRYPT_ROUNDS = 10;
const JWT_EXPIRES_IN = '24h';
const SMTP_HOST = process.env.SMTP_HOST || '';
const SMTP_PORT = Number(process.env.SMTP_PORT) || 587;
const SMTP_SECURE = process.env.SMTP_SECURE === 'true' || SMTP_PORT === 465;
const SMTP_USER = process.env.SMTP_USER || '';
const SMTP_PASSWORD = process.env.SMTP_PASSWORD || '';
const MAIL_FROM = process.env.MAIL_FROM || SMTP_USER;
const APP_PUBLIC_URL = (process.env.APP_PUBLIC_URL || `http://localhost:${PORT}`).replace(/\/$/, '');
const VERIFY_TTL_MS = 24 * 60 * 60 * 1000;
const RESET_TTL_MS = 60 * 60 * 1000;

const INCOME_CATEGORIES = Object.freeze([
  'Salary',
  'Freelance',
  'Investments',
  'Gifts',
  'Other Income',
]);

const EXPENSE_CATEGORIES = Object.freeze([
  'Housing',
  'Food',
  'Transport',
  'Utilities',
  'Healthcare',
  'Entertainment',
  'Shopping',
  'Education',
  'Debt',
  'Savings',
  'Other',
]);

const ALL_CATEGORIES = Object.freeze([...INCOME_CATEGORIES, ...EXPENSE_CATEGORIES]);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

if (IS_PROD && !process.env.JWT_SECRET) {
  console.error('FATAL: JWT_SECRET must be set when NODE_ENV=production');
  process.exit(1);
}

if (!process.env.DATABASE_URL) {
  console.error('FATAL: DATABASE_URL is required');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: IS_PROD ? { rejectUnauthorized: false } : false,
  max: 20,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 10_000,
});

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');

app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: [
          "'self'",
          "'unsafe-inline'",
          "'unsafe-eval'",
          'https://cdn.tailwindcss.com',
          'https://cdn.jsdelivr.net',
        ],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com'],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
      },
    },
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'no-referrer' },
  })
);

app.use(
  cors({
    origin: false,
    credentials: false,
  })
);

app.use(express.json({ limit: '32kb' }));
app.use(express.urlencoded({ extended: false, limit: '32kb' }));

const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again later.' },
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Please try again later.' },
});

app.use('/api/', globalLimiter);
app.use('/api/auth/register', authLimiter);
app.use('/api/auth/login', authLimiter);

app.use(
  express.static(path.join(__dirname, 'public'), {
    index: false,
    maxAge: IS_PROD ? '1h' : 0,
    extensions: ['html'],
  })
);

function publicUser(row) {
  return {
    id: row.id,
    full_name: row.full_name,
    email: row.email,
    created_at: row.created_at,
  };
}

let dummyPasswordHashPromise;
function dummyPasswordHash() {
  if (!dummyPasswordHashPromise) {
    dummyPasswordHashPromise = bcrypt.hash('vaultpulse-dummy-password', BCRYPT_ROUNDS);
  }
  return dummyPasswordHashPromise;
}

function signToken(user) {
  return jwt.sign({ sub: user.id, email: user.email }, JWT_SECRET, {
    expiresIn: JWT_EXPIRES_IN,
    algorithm: 'HS256',
  });
}

function verifyToken(req, res, next) {
  const header = req.headers.authorization || '';
  const [scheme, token] = header.split(' ');

  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    const userId = Number(payload.sub);
    if (!Number.isInteger(userId) || userId <= 0) {
      return res.status(401).json({ error: 'Invalid token' });
    }
    req.userId = userId;
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function trimString(value, max) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > max) return null;
  return trimmed;
}

function parseEmail(value) {
  const email = trimString(value, 150);
  if (!email) return null;
  const normalized = email.toLowerCase();
  if (!EMAIL_RE.test(normalized)) return null;
  return normalized;
}

function parseAmount(value) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

function parseDate(value) {
  if (value == null || value === '') {
    return new Date().toISOString().slice(0, 10);
  }
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
  const d = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(d.getTime())) return null;
  return value;
}

function parsePositiveId(value) {
  const n = Number(value);
  if (!Number.isInteger(n) || n <= 0) return null;
  return n;
}

function isAllowedCategory(category, type) {
  if (type === 'income') return INCOME_CATEGORIES.includes(category);
  if (type === 'expense') return EXPENSE_CATEGORIES.includes(category);
  return ALL_CATEGORIES.includes(category);
}

async function migrate() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      full_name VARCHAR(100) NOT NULL,
      email VARCHAR(150) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS transactions (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title VARCHAR(150) NOT NULL,
      amount NUMERIC(12,2) NOT NULL CHECK (amount > 0),
      type VARCHAR(10) NOT NULL CHECK (type IN ('income', 'expense')),
      category VARCHAR(50) NOT NULL,
      transaction_date DATE NOT NULL DEFAULT CURRENT_DATE,
      created_at TIMESTAMP DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS budgets (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      category VARCHAR(50) NOT NULL,
      monthly_limit NUMERIC(12,2) NOT NULL CHECK (monthly_limit > 0),
      UNIQUE(user_id, category)
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS savings_goals (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      goal_name VARCHAR(100) NOT NULL,
      target_amount NUMERIC(12,2) NOT NULL CHECK (target_amount > 0),
      saved_amount NUMERIC(12,2) NOT NULL DEFAULT 0 CHECK (saved_amount >= 0)
    )
  `);

  await pool.query(`CREATE INDEX IF NOT EXISTS idx_transactions_user_date ON transactions (user_id, transaction_date DESC)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_budgets_user ON budgets (user_id)`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_goals_user ON savings_goals (user_id)`);
}

app.get('/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    return res.json({ status: 'ok' });
  } catch {
    return res.status(503).json({ status: 'degraded' });
  }
});

app.get('/api/meta/categories', (_req, res) => {
  res.json({ income: INCOME_CATEGORIES, expense: EXPENSE_CATEGORIES });
});

app.post('/api/auth/register', async (req, res, next) => {
  try {
    const fullName = trimString(req.body?.full_name, 100);
    const email = parseEmail(req.body?.email);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!fullName) {
      return res.status(400).json({ error: 'Full name is required (max 100 characters)' });
    }
    if (!email) {
      return res.status(400).json({ error: 'A valid email is required' });
    }
    if (password.length < 8 || password.length > 72) {
      return res.status(400).json({ error: 'Password must be between 8 and 72 characters' });
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const result = await pool.query(
      `INSERT INTO users (full_name, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, full_name, email, created_at`,
      [fullName, email, passwordHash]
    );

    const user = result.rows[0];
    const token = signToken(user);
    return res.status(201).json({ token, user: publicUser(user) });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }
    return next(err);
  }
});

app.post('/api/auth/login', async (req, res, next) => {
  try {
    const email = parseEmail(req.body?.email);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const result = await pool.query(
      'SELECT id, full_name, email, password_hash, created_at FROM users WHERE email = $1',
      [email]
    );
    const user = result.rows[0];
    const hash = user ? user.password_hash : await dummyPasswordHash();
    const match = await bcrypt.compare(password, hash);

    if (!user || !match) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = signToken(user);
    return res.json({ token, user: publicUser(user) });
  } catch (err) {
    return next(err);
  }
});

app.get('/api/auth/me', verifyToken, async (req, res, next) => {
  try {
    const result = await pool.query(
      'SELECT id, full_name, email, created_at FROM users WHERE id = $1',
      [req.userId]
    );
    if (!result.rows[0]) {
      return res.status(401).json({ error: 'Account not found' });
    }
    return res.json({ user: publicUser(result.rows[0]) });
  } catch (err) {
    return next(err);
  }
});

app.get('/api/dashboard', verifyToken, async (req, res, next) => {
  try {
    const userId = req.userId;

    const [summary, cashflow, breakdown, recent, budgets, goals] = await Promise.all([
      pool.query(
        `SELECT
           COALESCE(SUM(CASE WHEN type = 'income' AND date_trunc('month', transaction_date) = date_trunc('month', CURRENT_DATE) THEN amount END), 0) AS month_income,
           COALESCE(SUM(CASE WHEN type = 'expense' AND date_trunc('month', transaction_date) = date_trunc('month', CURRENT_DATE) THEN amount END), 0) AS month_expense,
           COALESCE(SUM(CASE WHEN type = 'income' THEN amount END), 0) AS total_income,
           COALESCE(SUM(CASE WHEN type = 'expense' THEN amount END), 0) AS total_expense
         FROM transactions
         WHERE user_id = $1`,
        [userId]
      ),
      pool.query(
        `SELECT
           to_char(date_trunc('month', transaction_date), 'YYYY-MM') AS month,
           COALESCE(SUM(CASE WHEN type = 'income' THEN amount END), 0) AS income,
           COALESCE(SUM(CASE WHEN type = 'expense' THEN amount END), 0) AS expense
         FROM transactions
         WHERE user_id = $1
           AND transaction_date >= (date_trunc('month', CURRENT_DATE) - INTERVAL '5 months')
         GROUP BY 1
         ORDER BY 1`,
        [userId]
      ),
      pool.query(
        `SELECT category, COALESCE(SUM(amount), 0) AS total
         FROM transactions
         WHERE user_id = $1
           AND type = 'expense'
           AND date_trunc('month', transaction_date) = date_trunc('month', CURRENT_DATE)
         GROUP BY category
         ORDER BY total DESC`,
        [userId]
      ),
      pool.query(
        `SELECT id, title, amount, type, category, transaction_date, created_at
         FROM transactions
         WHERE user_id = $1
         ORDER BY transaction_date DESC, id DESC
         LIMIT 8`,
        [userId]
      ),
      pool.query(
        `SELECT
           b.id,
           b.category,
           b.monthly_limit,
           COALESCE((
             SELECT SUM(t.amount)
             FROM transactions t
             WHERE t.user_id = b.user_id
               AND t.category = b.category
               AND t.type = 'expense'
               AND date_trunc('month', t.transaction_date) = date_trunc('month', CURRENT_DATE)
           ), 0) AS spent
         FROM budgets b
         WHERE b.user_id = $1
         ORDER BY b.category`,
        [userId]
      ),
      pool.query(
        `SELECT id, goal_name, target_amount, saved_amount
         FROM savings_goals
         WHERE user_id = $1
         ORDER BY id DESC`,
        [userId]
      ),
    ]);

    const s = summary.rows[0];
    const monthIncome = Number(s.month_income);
    const monthExpense = Number(s.month_expense);

    return res.json({
      summary: {
        month_income: monthIncome,
        month_expense: monthExpense,
        month_net: monthIncome - monthExpense,
        total_income: Number(s.total_income),
        total_expense: Number(s.total_expense),
        net_worth_proxy: Number(s.total_income) - Number(s.total_expense),
      },
      cashflow: cashflow.rows.map((row) => ({
        month: row.month,
        income: Number(row.income),
        expense: Number(row.expense),
        net: Number(row.income) - Number(row.expense),
      })),
      expense_breakdown: breakdown.rows.map((row) => ({
        category: row.category,
        total: Number(row.total),
      })),
      recent_transactions: recent.rows.map((row) => ({
        ...row,
        amount: Number(row.amount),
      })),
      budgets: budgets.rows.map((row) => ({
        id: row.id,
        category: row.category,
        monthly_limit: Number(row.monthly_limit),
        spent: Number(row.spent),
        remaining: Number(row.monthly_limit) - Number(row.spent),
      })),
      goals: goals.rows.map((row) => ({
        id: row.id,
        goal_name: row.goal_name,
        target_amount: Number(row.target_amount),
        saved_amount: Number(row.saved_amount),
      })),
    });
  } catch (err) {
    return next(err);
  }
});

app.get('/api/transactions', verifyToken, async (req, res, next) => {
  try {
    const clauses = ['user_id = $1'];
    const params = [req.userId];

    const type = trimString(req.query.type, 10);
    if (type) {
      if (type !== 'income' && type !== 'expense') {
        return res.status(400).json({ error: 'Type must be income or expense' });
      }
      params.push(type);
      clauses.push(`type = $${params.length}`);
    }

    const category = trimString(req.query.category, 50);
    if (category) {
      params.push(category);
      clauses.push(`category = $${params.length}`);
    }

    const from = req.query.from ? parseDate(req.query.from) : null;
    if (req.query.from && !from) {
      return res.status(400).json({ error: 'Invalid from date' });
    }
    if (from) {
      params.push(from);
      clauses.push(`transaction_date >= $${params.length}`);
    }

    const to = req.query.to ? parseDate(req.query.to) : null;
    if (req.query.to && !to) {
      return res.status(400).json({ error: 'Invalid to date' });
    }
    if (to) {
      params.push(to);
      clauses.push(`transaction_date <= $${params.length}`);
    }

    const result = await pool.query(
      `SELECT id, title, amount, type, category, transaction_date, created_at
       FROM transactions
       WHERE ${clauses.join(' AND ')}
       ORDER BY transaction_date DESC, id DESC
       LIMIT 500`,
      params
    );

    return res.json({
      transactions: result.rows.map((row) => ({ ...row, amount: Number(row.amount) })),
    });
  } catch (err) {
    return next(err);
  }
});

app.post('/api/transactions', verifyToken, async (req, res, next) => {
  try {
    const title = trimString(req.body?.title, 150);
    const amount = parseAmount(req.body?.amount);
    const type = trimString(req.body?.type, 10);
    const category = trimString(req.body?.category, 50);
    const transactionDate = parseDate(req.body?.transaction_date);

    if (!title) return res.status(400).json({ error: 'Title is required' });
    if (amount == null || amount <= 0 || amount > 9999999999.99) {
      return res.status(400).json({ error: 'Amount must be greater than 0' });
    }
    if (type !== 'income' && type !== 'expense') {
      return res.status(400).json({ error: 'Type must be income or expense' });
    }
    if (!category || !isAllowedCategory(category, type)) {
      return res.status(400).json({ error: 'Invalid category for this transaction type' });
    }
    if (!transactionDate) {
      return res.status(400).json({ error: 'Invalid transaction date' });
    }

    const result = await pool.query(
      `INSERT INTO transactions (user_id, title, amount, type, category, transaction_date)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, title, amount, type, category, transaction_date, created_at`,
      [req.userId, title, amount.toFixed(2), type, category, transactionDate]
    );

    const row = result.rows[0];
    return res.status(201).json({ transaction: { ...row, amount: Number(row.amount) } });
  } catch (err) {
    return next(err);
  }
});

app.put('/api/transactions/:id', verifyToken, async (req, res, next) => {
  try {
    const id = parsePositiveId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid transaction id' });

    const title = trimString(req.body?.title, 150);
    const amount = parseAmount(req.body?.amount);
    const type = trimString(req.body?.type, 10);
    const category = trimString(req.body?.category, 50);
    const transactionDate = parseDate(req.body?.transaction_date);

    if (!title) return res.status(400).json({ error: 'Title is required' });
    if (amount == null || amount <= 0 || amount > 9999999999.99) {
      return res.status(400).json({ error: 'Amount must be greater than 0' });
    }
    if (type !== 'income' && type !== 'expense') {
      return res.status(400).json({ error: 'Type must be income or expense' });
    }
    if (!category || !isAllowedCategory(category, type)) {
      return res.status(400).json({ error: 'Invalid category for this transaction type' });
    }
    if (!transactionDate) {
      return res.status(400).json({ error: 'Invalid transaction date' });
    }

    const result = await pool.query(
      `UPDATE transactions
       SET title = $1, amount = $2, type = $3, category = $4, transaction_date = $5
       WHERE id = $6 AND user_id = $7
       RETURNING id, title, amount, type, category, transaction_date, created_at`,
      [title, amount.toFixed(2), type, category, transactionDate, id, req.userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Transaction not found' });
    }

    const row = result.rows[0];
    return res.json({ transaction: { ...row, amount: Number(row.amount) } });
  } catch (err) {
    return next(err);
  }
});

app.delete('/api/transactions/:id', verifyToken, async (req, res, next) => {
  try {
    const id = parsePositiveId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid transaction id' });

    const result = await pool.query(
      'DELETE FROM transactions WHERE id = $1 AND user_id = $2 RETURNING id',
      [id, req.userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Transaction not found' });
    }
    return res.status(204).send();
  } catch (err) {
    return next(err);
  }
});

app.get('/api/budgets', verifyToken, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT
         b.id,
         b.category,
         b.monthly_limit,
         COALESCE((
           SELECT SUM(t.amount)
           FROM transactions t
           WHERE t.user_id = b.user_id
             AND t.category = b.category
             AND t.type = 'expense'
             AND date_trunc('month', t.transaction_date) = date_trunc('month', CURRENT_DATE)
         ), 0) AS spent
       FROM budgets b
       WHERE b.user_id = $1
       ORDER BY b.category`,
      [req.userId]
    );

    return res.json({
      budgets: result.rows.map((row) => ({
        id: row.id,
        category: row.category,
        monthly_limit: Number(row.monthly_limit),
        spent: Number(row.spent),
        remaining: Number(row.monthly_limit) - Number(row.spent),
      })),
    });
  } catch (err) {
    return next(err);
  }
});

app.post('/api/budgets', verifyToken, async (req, res, next) => {
  try {
    const category = trimString(req.body?.category, 50);
    const monthlyLimit = parseAmount(req.body?.monthly_limit);

    if (!category || !EXPENSE_CATEGORIES.includes(category)) {
      return res.status(400).json({ error: 'Budget category must be a valid expense category' });
    }
    if (monthlyLimit == null || monthlyLimit <= 0 || monthlyLimit > 9999999999.99) {
      return res.status(400).json({ error: 'Monthly limit must be greater than 0' });
    }

    const result = await pool.query(
      `INSERT INTO budgets (user_id, category, monthly_limit)
       VALUES ($1, $2, $3)
       RETURNING id, category, monthly_limit`,
      [req.userId, category, monthlyLimit.toFixed(2)]
    );

    const row = result.rows[0];
    return res.status(201).json({
      budget: {
        id: row.id,
        category: row.category,
        monthly_limit: Number(row.monthly_limit),
        spent: 0,
        remaining: Number(row.monthly_limit),
      },
    });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ error: 'A budget for this category already exists' });
    }
    return next(err);
  }
});

app.put('/api/budgets/:id', verifyToken, async (req, res, next) => {
  try {
    const id = parsePositiveId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid budget id' });

    const monthlyLimit = parseAmount(req.body?.monthly_limit);
    if (monthlyLimit == null || monthlyLimit <= 0 || monthlyLimit > 9999999999.99) {
      return res.status(400).json({ error: 'Monthly limit must be greater than 0' });
    }

    const result = await pool.query(
      `UPDATE budgets
       SET monthly_limit = $1
       WHERE id = $2 AND user_id = $3
       RETURNING id, category, monthly_limit`,
      [monthlyLimit.toFixed(2), id, req.userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Budget not found' });
    }

    const row = result.rows[0];
    return res.json({
      budget: {
        id: row.id,
        category: row.category,
        monthly_limit: Number(row.monthly_limit),
      },
    });
  } catch (err) {
    return next(err);
  }
});

app.delete('/api/budgets/:id', verifyToken, async (req, res, next) => {
  try {
    const id = parsePositiveId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid budget id' });

    const result = await pool.query(
      'DELETE FROM budgets WHERE id = $1 AND user_id = $2 RETURNING id',
      [id, req.userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Budget not found' });
    }
    return res.status(204).send();
  } catch (err) {
    return next(err);
  }
});

app.get('/api/goals', verifyToken, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, goal_name, target_amount, saved_amount
       FROM savings_goals
       WHERE user_id = $1
       ORDER BY id DESC`,
      [req.userId]
    );

    return res.json({
      goals: result.rows.map((row) => ({
        id: row.id,
        goal_name: row.goal_name,
        target_amount: Number(row.target_amount),
        saved_amount: Number(row.saved_amount),
      })),
    });
  } catch (err) {
    return next(err);
  }
});

app.post('/api/goals', verifyToken, async (req, res, next) => {
  try {
    const goalName = trimString(req.body?.goal_name, 100);
    const targetAmount = parseAmount(req.body?.target_amount);
    const savedAmount = req.body?.saved_amount == null ? 0 : parseAmount(req.body.saved_amount);

    if (!goalName) return res.status(400).json({ error: 'Goal name is required' });
    if (targetAmount == null || targetAmount <= 0 || targetAmount > 9999999999.99) {
      return res.status(400).json({ error: 'Target amount must be greater than 0' });
    }
    if (savedAmount == null || savedAmount < 0) {
      return res.status(400).json({ error: 'Saved amount cannot be negative' });
    }

    const result = await pool.query(
      `INSERT INTO savings_goals (user_id, goal_name, target_amount, saved_amount)
       VALUES ($1, $2, $3, $4)
       RETURNING id, goal_name, target_amount, saved_amount`,
      [req.userId, goalName, targetAmount.toFixed(2), savedAmount.toFixed(2)]
    );

    const row = result.rows[0];
    return res.status(201).json({
      goal: {
        id: row.id,
        goal_name: row.goal_name,
        target_amount: Number(row.target_amount),
        saved_amount: Number(row.saved_amount),
      },
    });
  } catch (err) {
    return next(err);
  }
});

app.put('/api/goals/:id', verifyToken, async (req, res, next) => {
  try {
    const id = parsePositiveId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid goal id' });

    const goalName = trimString(req.body?.goal_name, 100);
    const targetAmount = parseAmount(req.body?.target_amount);
    const savedAmount = parseAmount(req.body?.saved_amount);

    if (!goalName) return res.status(400).json({ error: 'Goal name is required' });
    if (targetAmount == null || targetAmount <= 0) {
      return res.status(400).json({ error: 'Target amount must be greater than 0' });
    }
    if (savedAmount == null || savedAmount < 0) {
      return res.status(400).json({ error: 'Saved amount cannot be negative' });
    }

    const result = await pool.query(
      `UPDATE savings_goals
       SET goal_name = $1, target_amount = $2, saved_amount = $3
       WHERE id = $4 AND user_id = $5
       RETURNING id, goal_name, target_amount, saved_amount`,
      [goalName, targetAmount.toFixed(2), savedAmount.toFixed(2), id, req.userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Goal not found' });
    }

    const row = result.rows[0];
    return res.json({
      goal: {
        id: row.id,
        goal_name: row.goal_name,
        target_amount: Number(row.target_amount),
        saved_amount: Number(row.saved_amount),
      },
    });
  } catch (err) {
    return next(err);
  }
});

app.post('/api/goals/:id/contribute', verifyToken, async (req, res, next) => {
  try {
    const id = parsePositiveId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid goal id' });

    const amount = parseAmount(req.body?.amount);
    if (amount == null || amount <= 0) {
      return res.status(400).json({ error: 'Contribution amount must be greater than 0' });
    }

    const result = await pool.query(
      `UPDATE savings_goals
       SET saved_amount = saved_amount + $1
       WHERE id = $2 AND user_id = $3
       RETURNING id, goal_name, target_amount, saved_amount`,
      [amount.toFixed(2), id, req.userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Goal not found' });
    }

    const row = result.rows[0];
    return res.json({
      goal: {
        id: row.id,
        goal_name: row.goal_name,
        target_amount: Number(row.target_amount),
        saved_amount: Number(row.saved_amount),
      },
    });
  } catch (err) {
    return next(err);
  }
});

app.delete('/api/goals/:id', verifyToken, async (req, res, next) => {
  try {
    const id = parsePositiveId(req.params.id);
    if (!id) return res.status(400).json({ error: 'Invalid goal id' });

    const result = await pool.query(
      'DELETE FROM savings_goals WHERE id = $1 AND user_id = $2 RETURNING id',
      [id, req.userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ error: 'Goal not found' });
    }
    return res.status(204).send();
  } catch (err) {
    return next(err);
  }
});

app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'Not found' });
  }
  return res.sendFile(path.join(__dirname, 'public', 'index.html'), (err) => {
    if (err) next(err);
  });
});

app.use((err, _req, res, _next) => {
  console.error(err);
  const status = Number(err.status) || 500;
  return res.status(status).json({
    error: IS_PROD ? 'Internal server error' : err.message || 'Internal server error',
  });
});

async function start() {
  await migrate();
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`VaultPulse listening on 0.0.0.0:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start VaultPulse', err);
  process.exit(1);
});
