require('dotenv').config();
const crypto = require('crypto');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const BOT_TOKEN = process.env.BOT_TOKEN;
const CHAT_ID = process.env.CHAT_ID;

const MIN_YEAR_OF_BIRTH = 1920;
const MAX_YEAR_OF_BIRTH = new Date().getFullYear() - 15;

// Validate required Telegram environment variables on startup
if (!BOT_TOKEN || !CHAT_ID) {
  console.warn(
    'WARNING: BOT_TOKEN and/or CHAT_ID are not set. Application submissions will fail until both environment variables are configured.'
  );
} else {
  console.log('Telegram notification configuration loaded (BOT_TOKEN and CHAT_ID present).');
}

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

function sanitizeText(value, maxLen = 1500) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').trim().slice(0, maxLen);
}

function generateReferenceNumber() {
  const year = new Date().getFullYear();
  const rand = crypto.randomBytes(4).toString('hex').toUpperCase();
  return `CIF-ET-${year}-${rand}`;
}

function formatTelegramMessage(data) {
  const submittedAt = new Date().toISOString();
  const lines = [
    'NEW APPLICATION - CARE INTERNATIONAL FUNDS (ETHIOPIA)',
    '================================================',
    `Reference: ${data.referenceNumber}`,
    `Language: ${data.language.toUpperCase()}`,
    `Submitted At: ${submittedAt}`,
    `Consent Given: ${data.consent ? 'Yes' : 'No'}`,
    '',
    '--- PERSONAL INFORMATION ---',
    `Full Name: ${data.fullName}`,
    `Telegram Number: ${data.telegramNumber}`,
    `Year of Birth: ${data.yearOfBirth}`,
    `Country: ETHIOPIA`,
    `Region: ${data.region}`,
    `Monthly Income: ${data.monthlyIncome} ETB`,
    `Occupation: ${data.finalOccupation}`,
    '',
    '--- QUESTIONNAIRE RESPONSES ---',
    `Q1 (Intended use of support): ${data.q1}`,
    `Q2 (Previously received assistance): ${data.q2}`,
    `Q3 (Impact on situation/goals): ${data.q3}`,
    `Q4 (Current financial situation): ${data.q4}`,
    `Q5 (Additional info): ${data.q5 || 'N/A'}`
  ];

  // Telegram Bot API hard limit is 4096 characters per message
  return lines.join('\n').slice(0, 4000);
}

async function sendTelegramNotification(text) {
  const url = `https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`;
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: CHAT_ID,
      text
    })
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.ok) {
    const reason = payload && payload.description ? payload.description : `HTTP ${response.status}`;
    throw new Error(`Telegram API error: ${reason}`);
  }
  return payload;
}

// Health check endpoint (never exposes BOT_TOKEN or CHAT_ID)
app.get('/api/health', (_req, res) => {
  const telegramConfigured = Boolean(BOT_TOKEN && CHAT_ID);
  if (!telegramConfigured) {
    return res.status(503).json({ status: 'degraded', telegram: 'unconfigured' });
  }
  return res.json({ status: 'ok', telegram: 'configured' });
});

// Application submission endpoint
app.post('/api/applications', submitLimiter, async (req, res) => {
  try {
    const body = req.body || {};

    // Spam honeypot check
    if (body.website && String(body.website).trim() !== '') {
      return res.status(400).json({ success: false, error: 'Invalid submission detected.' });
    }

    // Ensure Telegram credentials exist before claiming success
    if (!BOT_TOKEN || !CHAT_ID) {
      console.error('Submission rejected: BOT_TOKEN or CHAT_ID environment variable is missing.');
      return res.status(503).json({
        success: false,
        error: 'Notification service is currently unconfigured. Your application was not submitted.'
      });
    }

    const language = ALLOWED_LANGUAGES.has(body.language) ? body.language : 'en';
    const consent = body.consent === true;
    const answers = body.answers || {};
    const personal = body.personal || {};

    const q1 = sanitizeText(answers.q1, 1000);
    const q2 = sanitizeText(answers.q2, 10);
    const q3 = sanitizeText(answers.q3, 1000);
    const q4 = sanitizeText(answers.q4, 120);
    const q5 = sanitizeText(answers.q5, 800);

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

    const referenceNumber = generateReferenceNumber();
    const messageText = formatTelegramMessage({
      referenceNumber,
      language,
      consent,
      fullName,
      telegramNumber,
      yearOfBirth,
      region,
      monthlyIncome,
      finalOccupation,
      q1,
      q2,
      q3,
      q4,
      q5
    });

    // Only report success after Telegram confirms delivery
    await sendTelegramNotification(messageText);

    return res.status(201).json({
      success: true,
      referenceNumber
    });
  } catch (err) {
    console.error('Application submission error:', err.message);
    return res.status(502).json({
      success: false,
      error: 'Unable to deliver your application notification right now. Please try again later.'
    });
  }
});

// Fallback to frontend SPA entry
app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const server = app.listen(PORT, () => {
  console.log(`CARE INTERNATIONAL FUNDS server running on port ${PORT}`);
});

function gracefulShutdown(signal) {
  console.log(`Received ${signal}. Shutting down cleanly...`);
  server.close(() => process.exit(0));
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
