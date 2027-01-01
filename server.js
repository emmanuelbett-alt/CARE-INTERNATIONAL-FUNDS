require('dotenv').config();
const crypto = require('crypto');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === 'production';
const MIN_YEAR_OF_BIRTH = 1920;
const MAX_YEAR_OF_BIRTH = new Date().getFullYear() - 15;

// Trust proxy when deployed behind Render's reverse proxy
app.set('trust proxy', 1);

// Secure HTTP headers (allows Google Fonts & hero Unsplash imagery)
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        imgSrc: ["'self'", 'data:', 'https://images.unsplash.com'],
        connectSrc: ["'self'"]
      }
    }
  })
);

app.use(express.json({ limit: '50kb' }));

// Global & submission rate limiting
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false
});

const submitLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 10,
  message: { success: false, error: 'Too many submissions from this IP. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false
});

app.use('/api/', apiLimiter);

// Serve static frontend
app.use(express.static(path.join(__dirname, 'public')));

// PostgreSQL Pool configuration
const hasDatabaseUrl = Boolean(process.env.DATABASE_URL);
const pool = hasDatabaseUrl
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: isProduction ? { rejectUnauthorized: false } : false
    })
  : null;

const ALLOWED_LANGUAGES = new Set(['en', 'am', 'om']);
const ALLOWED_REGIONS = new Set([
  'Addis Ababa',
  'Afar',
  'Amhara',
  'Benishangul-Gumuz',
  'Central Ethiopia',
  'Gambela',
  'Harari',
  'Oromia',
  'Sidama',
  'Somali',
  'South Ethiopia',
  "South West Ethiopia Peoples' Region",
  'Tigray',
  'Dire Dawa'
]);

async function initDatabase() {
  if (!pool) {
    console.warn('WARNING: DATABASE_URL is not set. Database submissions will fail until configured.');
    return;
  }

  const createTableQuery = `
    CREATE TABLE IF NOT EXISTS applications (
      id SERIAL PRIMARY KEY,
      reference_number VARCHAR(32) UNIQUE NOT NULL,
      language VARCHAR(5) NOT NULL,
      q1_support_intent TEXT NOT NULL,
      q2_previous_assistance VARCHAR(10) NOT NULL,
      q3_impact TEXT NOT NULL,
      q4_financial_situation VARCHAR(120) NOT NULL,
      q5_additional_info TEXT,
      full_name VARCHAR(150) NOT NULL,
      telegram_number VARCHAR(30) NOT NULL,
      year_of_birth INTEGER NOT NULL,
      country VARCHAR(40) NOT NULL DEFAULT 'ETHIOPIA',
      region VARCHAR(80) NOT NULL,
      monthly_income_etb NUMERIC(14, 2) NOT NULL,
      occupation VARCHAR(120) NOT NULL,
      consent_given BOOLEAN NOT NULL DEFAULT FALSE,
      status VARCHAR(30) NOT NULL DEFAULT 'SUBMITTED',
      submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `;

  try {
    await pool.query(createTableQuery);
    console.log('PostgreSQL connected and applications table verified.');
  } catch (err) {
    console.error('Database initialization error:', err.message);
  }
}

function sanitizeText(value, maxLen = 1500) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').trim().slice(0, maxLen);
}

function generateReferenceNumber() {
  const year = new Date().getFullYear();
  const rand = crypto.randomBytes(4).toString('hex').toUpperCase();
  return `CIF-ET-${year}-${rand}`;
}

// Health check endpoint (no applicant PII exposed)
app.get('/api/health', async (_req, res) => {
  if (!pool) {
    return res.status(503).json({ status: 'degraded', database: 'unconfigured' });
  }
  try {
    await pool.query('SELECT 1');
    return res.json({ status: 'ok', database: 'connected' });
  } catch (_err) {
    return res.status(503).json({ status: 'degraded', database: 'disconnected' });
  }
});

// Secure application submission endpoint
app.post('/api/applications', submitLimiter, async (req, res) => {
  try {
    const body = req.body || {};

    // Spam honeypot check
    if (body.website && String(body.website).trim() !== '') {
      return res.status(400).json({ success: false, error: 'Invalid submission detected.' });
    }

    if (!pool) {
      return res.status(503).json({
        success: false,
        error: 'Database service is currently unavailable. Your application was not submitted.'
      });
    }

    const language = ALLOWED_LANGUAGES.has(body.language) ? body.language : 'en';
    const consent = body.consent === true;
    const answers = body.answers || {};
    const personal = body.personal || {};

    const q1 = sanitizeText(answers.q1, 1500);
    const q2 = sanitizeText(answers.q2, 10);
    const q3 = sanitizeText(answers.q3, 1500);
    const q4 = sanitizeText(answers.q4, 120);
    const q5 = sanitizeText(answers.q5, 1500);

    const fullName = sanitizeText(personal.fullName, 150);
    const telegramNumber = sanitizeText(personal.telegramNumber, 30);
    const yearOfBirth = Number(personal.yearOfBirth);
    const region = sanitizeText(personal.region, 80);
    const monthlyIncome = Number(personal.monthlyIncome);
    const baseOcc = sanitizeText(personal.occupation, 100);
    const occOther = sanitizeText(personal.occupationOther, 100);
    const finalOccupation = baseOcc === 'Other' ? occOther : baseOcc;

    // Strict server-side validation
    if (!q1 || (q2 !== 'Yes' && q2 !== 'No') || !q3 || !q4) {
      return res.status(400).json({
        success: false,
        error: 'Please complete all required questionnaire questions.'
      });
    }

    if (
      !fullName ||
      telegramNumber.length < 7 ||
      !Number.isInteger(yearOfBirth) || yearOfBirth < MIN_YEAR_OF_BIRTH || yearOfBirth > MAX_YEAR_OF_BIRTH ||
      !ALLOWED_REGIONS.has(region) ||
      !Number.isFinite(monthlyIncome) || monthlyIncome < 0 ||
      !finalOccupation
    ) {
      return res.status(400).json({
        success: false,
        error: 'Please provide valid personal information for Ethiopia.'
      });
    }

    if (!consent) {
      return res.status(400).json({
        success: false,
        error: 'Explicit consent is required before submitting.'
      });
    }

    const insertQuery = `
      INSERT INTO applications (
        reference_number,
        language,
        q1_support_intent,
        q2_previous_assistance,
        q3_impact,
        q4_financial_situation,
        q5_additional_info,
        full_name,
        telegram_number,
        year_of_birth,
        country,
        region,
        monthly_income_etb,
        occupation,
        consent_given,
        status
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'ETHIOPIA', $11, $12, $13, $14, 'SUBMITTED'
      )
      RETURNING reference_number;
    `;

    let insertedRef = null;
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const referenceNumber = generateReferenceNumber();
      const values = [
        referenceNumber,
        language,
        q1,
        q2,
        q3,
        q4,
        q5 || null,
        fullName,
        telegramNumber,
        yearOfBirth,
        region,
        monthlyIncome,
        finalOccupation,
        consent
      ];

      try {
        const result = await pool.query(insertQuery, values);
        insertedRef = result.rows[0].reference_number;
        break;
      } catch (dbErr) {
        if (dbErr && dbErr.code === '23505' && attempt < 2) {
          continue;
        }
        throw dbErr;
      }
    }

    return res.status(201).json({
      success: true,
      referenceNumber: insertedRef
    });
  } catch (err) {
    console.error('Application submission error:', err.message);
    return res.status(500).json({
      success: false,
      error: 'A database error occurred while saving your application. Please try again later.'
    });
  }
});

// Fallback to frontend SPA entry
app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

let server;
initDatabase().finally(() => {
  server = app.listen(PORT, () => {
    console.log(`CARE INTERNATIONAL FUNDS server running on port ${PORT}`);
  });
});

function gracefulShutdown(signal) {
  console.log(`Received ${signal}. Shutting down cleanly...`);
  const closePool = pool ? pool.end().catch(() => {}) : Promise.resolve();
  if (server) {
    server.close(() => {
      closePool.finally(() => process.exit(0));
    });
  } else {
    closePool.finally(() => process.exit(0));
  }
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
