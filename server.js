require('dotenv').config();
const crypto = require('crypto');
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const BOT_TOKEN = process.env.BOT_TOKEN;
const CHAT_ID = process.env.CHAT_ID;

const DATA_DIR = path.join(__dirname, 'data');
const UPLOADS_DIR = path.join(DATA_DIR, 'uploads');
const STORE_FILE = path.join(DATA_DIR, 'applications.json');

const MIN_YEAR_OF_BIRTH = 1920;
const MAX_YEAR_OF_BIRTH = new Date().getFullYear() - 15;

const ALLOWED_LANGUAGES = new Set(['en', 'am', 'om']);
const ALLOWED_REGIONS = new Set([
  'Addis Ababa', 'Afar', 'Amhara', 'Benishangul-Gumuz', 'Central Ethiopia',
  'Gambela', 'Harari', 'Oromia', 'Sidama', 'Somali', 'South Ethiopia',
  "South West Ethiopia Peoples' Region", 'Tigray', 'Dire Dawa'
]);

const STATUSES = {
  APPLICATION_RECEIVED: 'APPLICATION_RECEIVED',
  CONTACT_VERIFICATION_PENDING: 'CONTACT_VERIFICATION_PENDING',
  CONTACT_VERIFICATION_APPROVED: 'CONTACT_VERIFICATION_APPROVED',
  CONTACT_VERIFICATION_REJECTED: 'CONTACT_VERIFICATION_REJECTED',
  EMAIL_VERIFICATION_PENDING: 'EMAIL_VERIFICATION_PENDING',
  EMAIL_VERIFICATION_SENT: 'EMAIL_VERIFICATION_SENT',
  EMAIL_VERIFIED: 'EMAIL_VERIFIED'
};

if (!BOT_TOKEN || !CHAT_ID) {
  console.warn('WARNING: BOT_TOKEN and/or CHAT_ID are not set. Telegram notifications and callbacks will fail until configured.');
}

app.set('trust proxy', 1);

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"]
      }
    }
  })
);

app.use(express.json({ limit: '100kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const apiLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 120, standardHeaders: true, legacyHeaders: false });
const submitLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 15, standardHeaders: true, legacyHeaders: false });
app.use('/api/', apiLimiter);

// Multer for screenshot uploads (memory-checked & saved safely)
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (['image/png', 'image/jpeg', 'image/webp'].includes(file.mimetype)) cb(null, true);
    else cb(new Error('Unsupported screenshot format.'));
  }
});

// Persistent JSON Store with serialized write queue
let storeCache = { applications: {} };
let writeQueue = Promise.resolve();

function ensureStorageSync() {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
  if (fs.existsSync(STORE_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(STORE_FILE, 'utf8'));
      if (parsed && typeof parsed.applications === 'object') {
        storeCache = parsed;
      }
    } catch (err) {
      console.error('Failed to read applications store:', err.message);
    }
  } else {
    fs.writeFileSync(STORE_FILE, JSON.stringify(storeCache, null, 2), 'utf8');
  }
}

function persistStore() {
  const snapshot = JSON.stringify(storeCache, null, 2);
  writeQueue = writeQueue.then(async () => {
    const tmp = `${STORE_FILE}.tmp`;
    await fsp.writeFile(tmp, snapshot, 'utf8');
    await fsp.rename(tmp, STORE_FILE);
  });
  return writeQueue;
}

ensureStorageSync();

function sanitizeText(value, maxLen = 1500) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').trim().slice(0, maxLen);
}

function isValidEmail(val) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(val || '').trim());
}

function isValidPhone(val) {
  const cleaned = String(val || '').trim();
  return /^\+?[0-9\s\-()]{7,20}$/.test(cleaned) && cleaned.replace(/\D/g, '').length >= 7;
}

function generateReferenceNumber() {
  const rand = crypto.randomBytes(4).toString('hex').toUpperCase();
  return `CIF-ET-${new Date().getFullYear()}-${rand}`;
}

function generateAccessToken() {
  return crypto.randomBytes(24).toString('hex');
}

function addAudit(appRecord, action, actor, note) {
  appRecord.auditTrail = appRecord.auditTrail || [];
  appRecord.auditTrail.push({
    action,
    actor: String(actor || 'system'),
    note: note ? String(note).slice(0, 500) : '',
    timestamp: new Date().toISOString()
  });
}

function isAuthorizedAdminChat(chatIdOrUserId) {
  if (!CHAT_ID) return false;
  return String(chatIdOrUserId) === String(CHAT_ID);
}

function buildAdminMessage(appRecord) {
  const p = appRecord.personal;
  const a = appRecord.answers;
  const lines = [
    'CARE INTERNATIONAL FUNDS – ETHIOPIA',
    'APPLICATION REVIEW REQUEST',
    '====================================',
    `Reference: ${appRecord.referenceNumber}`,
    `Status: ${appRecord.status}`,
    `Language: ${appRecord.language.toUpperCase()}`,
    `Submitted: ${appRecord.submittedAt}`,
    `Revision: ${appRecord.revision || 1}`,
    '',
    '--- APPLICANT DETAILS ---',
    `Full Name: ${p.fullName}`,
    `Email: ${p.email}`,
    `Telegram Phone: ${p.telegramNumber}`,
    `Year of Birth: ${p.yearOfBirth}`,
    `Country: ETHIOPIA`,
    `Region: ${p.region}`,
    `Monthly Income: ${p.monthlyIncome} ETB`,
    `Occupation: ${p.occupation === 'Other' ? p.occupationOther : p.occupation}`,
    '',
    '--- QUESTIONNAIRE ---',
    `Q1: ${a.q1}`,
    `Q2: ${a.q2}`,
    `Q3: ${a.q3}`,
    `Q4: ${a.q4}`,
    `Q5: ${a.q5 || 'N/A'}`
  ];
  return lines.join('\n').slice(0, 3900);
}

function buildAdminKeyboard(referenceNumber) {
  return {
    inline_keyboard: [
      [
        { text: 'Approve Contact Verification', callback_data: `approve:${referenceNumber}` },
        { text: 'Reject / Request Correction', callback_data: `reject:${referenceNumber}` }
      ],
      [
        { text: 'Mark Email Verification Sent', callback_data: `emailsent:${referenceNumber}` }
      ]
    ]
  };
}

async function telegramRequest(method, payload) {
  if (!BOT_TOKEN) throw new Error('BOT_TOKEN is not configured.');
  const res = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) {
    throw new Error(`Telegram ${method} failed: ${data.description || res.status}`);
  }
  return data.result;
}

async function sendTelegramPhoto(caption, buffer, filename, mimeType) {
  if (!BOT_TOKEN || !CHAT_ID) throw new Error('BOT_TOKEN or CHAT_ID is not configured.');
  const form = new FormData();
  form.append('chat_id', String(CHAT_ID));
  form.append('caption', caption.slice(0, 1000));
  form.append('photo', new Blob([buffer], { type: mimeType }), filename);

  const res = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendPhoto`, {
    method: 'POST',
    body: form
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) {
    throw new Error(`Telegram sendPhoto failed: ${data.description || res.status}`);
  }
  return data.result;
}

function sanitizeApplicantView(appRecord) {
  return {
    referenceNumber: appRecord.referenceNumber,
    language: appRecord.language,
    status: appRecord.status,
    rejectionReason: appRecord.rejectionReason || '',
    submittedAt: appRecord.submittedAt,
    updatedAt: appRecord.updatedAt,
    screenshotUploaded: Boolean(appRecord.screenshot),
    answers: appRecord.answers,
    personal: appRecord.personal
  };
}

function validateSubmissionBody(body) {
  const language = ALLOWED_LANGUAGES.has(body.language) ? body.language : 'en';
  const consent = body.consent === true;
  const answers = body.answers || {};
  const personal = body.personal || {};

  const q1 = sanitizeText(answers.q1, 1200);
  const q2 = sanitizeText(answers.q2, 10);
  const q3 = sanitizeText(answers.q3, 1200);
  const q4 = sanitizeText(answers.q4, 120);
  const q5 = sanitizeText(answers.q5, 800);

  const fullName = sanitizeText(personal.fullName, 150);
  const email = sanitizeText(personal.email, 160).toLowerCase();
  const telegramNumber = sanitizeText(personal.telegramNumber, 30);
  const yearOfBirth = Number(personal.yearOfBirth);
  const region = sanitizeText(personal.region, 80);
  const monthlyIncome = Number(personal.monthlyIncome);
  const occupation = sanitizeText(personal.occupation, 100);
  const occupationOther = sanitizeText(personal.occupationOther, 100);
  const finalOccupation = occupation === 'Other' ? occupationOther : occupation;

  if (!q1 || (q2 !== 'Yes' && q2 !== 'No') || !q3 || !q4) {
    return { error: 'Please complete all required questionnaire questions.' };
  }
  if (
    !fullName || !isValidEmail(email) || !isValidPhone(telegramNumber) ||
    !Number.isInteger(yearOfBirth) || yearOfBirth < MIN_YEAR_OF_BIRTH || yearOfBirth > MAX_YEAR_OF_BIRTH ||
    !ALLOWED_REGIONS.has(region) || !Number.isFinite(monthlyIncome) || monthlyIncome < 0 || !finalOccupation
  ) {
    return { error: 'Please provide valid personal information including email and Telegram phone number.' };
  }
  if (!consent) {
    return { error: 'Explicit consent is required before submitting.' };
  }

  return {
    value: {
      language,
      consent,
      answers: { q1, q2, q3, q4, q5 },
      personal: {
        fullName, email, telegramNumber, yearOfBirth,
        country: 'ETHIOPIA', region, monthlyIncome, occupation, occupationOther
      }
    }
  };
}

// Health check (never exposes credentials)
app.get('/api/health', (_req, res) => {
  const configured = Boolean(BOT_TOKEN && CHAT_ID);
  res.status(configured ? 200 : 503).json({ status: configured ? 'ok' : 'degraded', telegram: configured ? 'configured' : 'unconfigured' });
});

// Create application
app.post('/api/applications', submitLimiter, async (req, res) => {
  try {
    const body = req.body || {};
    if (body.website && String(body.website).trim() !== '') {
      return res.status(400).json({ success: false, error: 'Invalid submission detected.' });
    }
    if (!BOT_TOKEN || !CHAT_ID) {
      return res.status(503).json({ success: false, error: 'Telegram verification service is not configured.' });
    }

    const parsed = validateSubmissionBody(body);
    if (parsed.error) {
      return res.status(400).json({ success: false, error: parsed.error });
    }

    let referenceNumber = generateReferenceNumber();
    while (storeCache.applications[referenceNumber]) {
      referenceNumber = generateReferenceNumber();
    }

    const now = new Date().toISOString();
    const record = {
      referenceNumber,
      accessToken: generateAccessToken(),
      language: parsed.value.language,
      consent: parsed.value.consent,
      answers: parsed.value.answers,
      personal: parsed.value.personal,
      status: STATUSES.APPLICATION_RECEIVED,
      rejectionReason: '',
      revision: 1,
      submittedAt: now,
      updatedAt: now,
      screenshot: null,
      auditTrail: []
    };
    addAudit(record, STATUSES.APPLICATION_RECEIVED, 'applicant', 'Initial application submitted.');

    // Notify Telegram administrator before claiming success
    await telegramRequest('sendMessage', {
      chat_id: CHAT_ID,
      text: buildAdminMessage(record),
      reply_markup: buildAdminKeyboard(referenceNumber)
    });

    record.status = STATUSES.CONTACT_VERIFICATION_PENDING;
    record.updatedAt = new Date().toISOString();
    addAudit(record, STATUSES.CONTACT_VERIFICATION_PENDING, 'telegram_bot', 'Sent to administrator for preliminary contact review.');

    storeCache.applications[referenceNumber] = record;
    await persistStore();

    return res.status(201).json({
      success: true,
      referenceNumber,
      accessToken: record.accessToken,
      application: sanitizeApplicantView(record)
    });
  } catch (err) {
    console.error('Application submission error:', err.message);
    return res.status(502).json({ success: false, error: 'Unable to deliver application notification right now.' });
  }
});

// Applicant-scoped status lookup (requires matching per-application accessToken)
app.get('/api/applications/:reference', (req, res) => {
  const ref = String(req.params.reference || '').trim();
  const token = String(req.query.token || '').trim();
  const record = storeCache.applications[ref];

  if (!record || !token || record.accessToken !== token) {
    return res.status(404).json({ success: false, error: 'Application not found or unauthorized.' });
  }
  return res.json({ success: true, application: sanitizeApplicantView(record) });
});

// Resubmit after CONTACT_VERIFICATION_REJECTED
app.post('/api/applications/:reference/resubmit', submitLimiter, async (req, res) => {
  try {
    const ref = String(req.params.reference || '').trim();
    const body = req.body || {};
    const record = storeCache.applications[ref];

    if (!record || !body.token || record.accessToken !== String(body.token)) {
      return res.status(403).json({ success: false, error: 'Unauthorized resubmission.' });
    }
    if (record.status !== STATUSES.CONTACT_VERIFICATION_REJECTED) {
      return res.status(409).json({ success: false, error: 'Application is not currently awaiting correction.' });
    }

    const parsed = validateSubmissionBody(body);
    if (parsed.error) {
      return res.status(400).json({ success: false, error: parsed.error });
    }

    record.language = parsed.value.language;
    record.consent = parsed.value.consent;
    record.answers = parsed.value.answers;
    record.personal = parsed.value.personal;
    record.rejectionReason = '';
    record.revision = (record.revision || 1) + 1;
    record.status = STATUSES.CONTACT_VERIFICATION_PENDING;
    record.updatedAt = new Date().toISOString();
    addAudit(record, 'RESUBMITTED', 'applicant', `Revision ${record.revision} submitted after correction.`);

    await telegramRequest('sendMessage', {
      chat_id: CHAT_ID,
      text: `RESUBMISSION (REV ${record.revision})\n` + buildAdminMessage(record),
      reply_markup: buildAdminKeyboard(ref)
    });

    await persistStore();
    return res.json({ success: true, application: sanitizeApplicantView(record) });
  } catch (err) {
    console.error('Resubmit error:', err.message);
    return res.status(502).json({ success: false, error: 'Failed to resubmit application for review.' });
  }
});

// Screenshot upload (only allowed after contact verification is approved)
app.post('/api/applications/:reference/screenshot', submitLimiter, upload.single('screenshot'), async (req, res) => {
  try {
    const ref = String(req.params.reference || '').trim();
    const token = String((req.body && req.body.token) || '').trim();
    const record = storeCache.applications[ref];

    if (!record || !token || record.accessToken !== token) {
      return res.status(403).json({ success: false, error: 'Unauthorized upload.' });
    }

    const allowedForUpload = new Set([
      STATUSES.CONTACT_VERIFICATION_APPROVED,
      STATUSES.EMAIL_VERIFICATION_PENDING,
      STATUSES.EMAIL_VERIFICATION_SENT
    ]);
    if (!allowedForUpload.has(record.status)) {
      return res.status(409).json({ success: false, error: 'Contact verification must be approved before uploading a screenshot.' });
    }
    if (!req.file) {
      return res.status(400).json({ success: false, error: 'Screenshot file is required.' });
    }

    const ext = req.file.mimetype === 'image/png' ? 'png' : req.file.mimetype === 'image/webp' ? 'webp' : 'jpg';
    const filename = `${ref}-${Date.now()}.${ext}`;
    await fsp.writeFile(path.join(UPLOADS_DIR, filename), req.file.buffer);

    await sendTelegramPhoto(
      `Email Verification Screenshot\nReference: ${ref}\nApplicant: ${record.personal.fullName}\nEmail: ${record.personal.email}`,
      req.file.buffer,
      filename,
      req.file.mimetype
    );

    record.screenshot = { filename, uploadedAt: new Date().toISOString() };
    record.status = STATUSES.EMAIL_VERIFIED;
    record.updatedAt = new Date().toISOString();
    addAudit(record, STATUSES.EMAIL_VERIFIED, 'applicant', `Uploaded Gmail screenshot ${filename}.`);

    await persistStore();
    return res.json({ success: true, application: sanitizeApplicantView(record) });
  } catch (err) {
    console.error('Screenshot upload error:', err.message);
    return res.status(502).json({ success: false, error: 'Unable to upload and forward screenshot right now.' });
  }
});

// Telegram webhook for authenticated administrator actions
app.post('/api/telegram/webhook', async (req, res) => {
  const cb = req.body && req.body.callback_query;
  if (!cb) return res.json({ ok: true });

  const cbId = cb.id;
  const data = String(cb.data || '');
  const actorChatId = cb.message && cb.message.chat && cb.message.chat.id;
  const actorUser = cb.from ? `${cb.from.username || cb.from.id}` : 'unknown';

  try {
    if (!isAuthorizedAdminChat(actorChatId)) {
      await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: 'Unauthorized administrator.', show_alert: true });
      return res.json({ ok: true });
    }

    const [action, ref] = data.split(':');
    const record = storeCache.applications[ref];
    if (!record) {
      await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: 'Application reference not found.', show_alert: true });
      return res.json({ ok: true });
    }

    if (action === 'approve') {
      if (record.status === STATUSES.CONTACT_VERIFICATION_APPROVED || record.status === STATUSES.EMAIL_VERIFIED) {
        await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: 'Already approved.', show_alert: false });
        return res.json({ ok: true });
      }
      record.status = STATUSES.CONTACT_VERIFICATION_APPROVED;
      record.rejectionReason = '';
      record.updatedAt = new Date().toISOString();
      addAudit(record, STATUSES.CONTACT_VERIFICATION_APPROVED, `tg:${actorUser}`, 'Contact verification approved.');
      await persistStore();

      await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: `Approved ${ref}` });
      await telegramRequest('sendMessage', { chat_id: CHAT_ID, text: `APPROVED: ${ref} (${record.personal.fullName}) unlocked Email Verification.` });
    } else if (action === 'reject') {
      record.status = STATUSES.CONTACT_VERIFICATION_REJECTED;
      record.rejectionReason = 'Please verify and correct your Telegram-registered phone number and contact details, then resubmit.';
      record.updatedAt = new Date().toISOString();
      addAudit(record, STATUSES.CONTACT_VERIFICATION_REJECTED, `tg:${actorUser}`, record.rejectionReason);
      await persistStore();

      await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: `Correction requested for ${ref}` });
      await telegramRequest('sendMessage', { chat_id: CHAT_ID, text: `CORRECTION REQUESTED: ${ref} (${record.personal.fullName}) — Telegram phone review.` });
    } else if (action === 'emailsent') {
      record.status = STATUSES.EMAIL_VERIFICATION_SENT;
      record.updatedAt = new Date().toISOString();
      addAudit(record, STATUSES.EMAIL_VERIFICATION_SENT, `tg:${actorUser}`, 'Email verification message marked as sent.');
      await persistStore();

      await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: `Email marked sent for ${ref}` });
    }
  } catch (err) {
    console.error('Telegram callback error:', err.message);
  }

  return res.json({ ok: true });
});

// SPA fallback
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
