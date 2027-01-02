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
const WEBHOOK_PATH = '/api/telegram/webhook';
const DEFAULT_RENDER_URL = 'https://care-international-funds.onrender.com';

const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(__dirname, 'data');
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
  SCREENSHOT_PENDING_REVIEW: 'SCREENSHOT_PENDING_REVIEW',
  SCREENSHOT_APPROVED: 'SCREENSHOT_APPROVED',
  SCREENSHOT_REJECTED: 'SCREENSHOT_REJECTED',
  EMAIL_VERIFIED: 'EMAIL_VERIFIED'
};

const AUTHORIZED_ADMIN_IDS = new Set(
  [
    CHAT_ID,
    ...(process.env.ADMIN_TELEGRAM_IDS || '').split(',')
  ]
    .map((v) => String(v || '').trim())
    .filter((v) => /^-?\d+$/.test(v))
);

const webhookState = {
  configured: false,
  targetUrl: null,
  lastCheckedAt: null,
  lastError: null
};

if (!BOT_TOKEN || !CHAT_ID) {
  console.warn('WARNING: BOT_TOKEN and/or CHAT_ID are not set. Telegram notifications and webhook sync are disabled.');
}

app.set('trust proxy', 1);

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'blob:'],
        connectSrc: ["'self'"]
      }
    }
  })
);

app.use(express.json({ limit: '256kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const apiLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 180, standardHeaders: true, legacyHeaders: false });
const submitLimiter = rateLimit({ windowMs: 60 * 60 * 1000, max: 30, standardHeaders: true, legacyHeaders: false });
app.use('/api/', apiLimiter);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (['image/jpeg', 'image/png'].includes(file.mimetype)) cb(null, true);
    else cb(new Error('Unsupported screenshot format. Only JPG, JPEG, and PNG are allowed.'));
  }
});

let storeCache = {
  applications: {},
  processedCallbacks: {},
  pendingRejections: {},
  messageToRef: {}
};
let writeQueue = Promise.resolve();

function ensureStorageSync() {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
  if (fs.existsSync(STORE_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(STORE_FILE, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        storeCache = {
          applications: parsed.applications || {},
          processedCallbacks: parsed.processedCallbacks || {},
          pendingRejections: parsed.pendingRejections || {},
          messageToRef: parsed.messageToRef || {}
        };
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

function deriveWebhookSecret() {
  if (process.env.TELEGRAM_WEBHOOK_SECRET) {
    return String(process.env.TELEGRAM_WEBHOOK_SECRET);
  }
  if (!BOT_TOKEN) return '';
  return crypto.createHmac('sha256', BOT_TOKEN).update('cif-telegram-webhook').digest('hex');
}

function resolvePublicWebhookUrl() {
  const envUrl = String(process.env.RENDER_EXTERNAL_URL || process.env.PUBLIC_URL || '').trim();
  if (envUrl) {
    return `${envUrl.replace(/\/+$/, '')}${WEBHOOK_PATH}`;
  }
  if (process.env.RENDER === 'true' || process.env.NODE_ENV === 'production') {
    return `${DEFAULT_RENDER_URL}${WEBHOOK_PATH}`;
  }
  return null;
}

function addAudit(appRecord, action, actor, note) {
  appRecord.auditTrail = appRecord.auditTrail || [];
  appRecord.auditTrail.push({
    action,
    actor: String(actor || 'system'),
    note: note ? String(note).slice(0, 800) : '',
    timestamp: new Date().toISOString()
  });
}

function isAuthorizedAdmin(fromObj, chatObj) {
  const fromId = fromObj && fromObj.id != null ? String(fromObj.id) : '';
  const chatId = chatObj && chatObj.id != null ? String(chatObj.id) : '';
  if (!AUTHORIZED_ADMIN_IDS.size) return false;
  if (fromId && AUTHORIZED_ADMIN_IDS.has(fromId)) return true;
  if (CHAT_ID && chatId && chatId === String(CHAT_ID) && fromId && AUTHORIZED_ADMIN_IDS.has(fromId)) return true;
  return false;
}

function verifyWebhookSecret(req) {
  const expected = deriveWebhookSecret();
  if (!expected) return true;
  const header = String(req.get('X-Telegram-Bot-Api-Secret-Token') || '');
  const a = Buffer.from(header);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function telegramRequest(method, payload) {
  if (!BOT_TOKEN) throw new Error('BOT_TOKEN is not configured.');
  const res = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload || {})
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) {
    throw new Error(`Telegram ${method} failed: ${data.description || res.status}`);
  }
  return data.result;
}

async function ensureTelegramWebhook() {
  webhookState.lastCheckedAt = new Date().toISOString();
  if (!BOT_TOKEN) {
    webhookState.configured = false;
    webhookState.lastError = 'BOT_TOKEN missing';
    return;
  }

  const targetUrl = resolvePublicWebhookUrl();
  webhookState.targetUrl = targetUrl;
  if (!targetUrl) {
    console.log('Skipping automatic Telegram webhook registration in local non-production mode.');
    return;
  }

  const secretToken = deriveWebhookSecret();
  const requiredUpdates = ['message', 'callback_query'];

  try {
    const info = await telegramRequest('getWebhookInfo', {});
    const currentUrl = info && info.url ? String(info.url) : '';
    const currentAllowed = Array.isArray(info && info.allowed_updates) ? info.allowed_updates : [];
    const hasSecret = Boolean(info && info.has_custom_certificate === false && info.url === targetUrl && secretToken);
    const updatesMatch =
      requiredUpdates.every((u) => currentAllowed.includes(u)) &&
      currentAllowed.length === requiredUpdates.length;

    if (currentUrl === targetUrl && updatesMatch && (!secretToken || hasSecret)) {
      webhookState.configured = true;
      webhookState.lastError = null;
      console.log(`Telegram webhook already active at ${targetUrl}`);
      return;
    }

    await telegramRequest('setWebhook', {
      url: targetUrl,
      allowed_updates: requiredUpdates,
      secret_token: secretToken || undefined,
      drop_pending_updates: false
    });

    webhookState.configured = true;
    webhookState.lastError = null;
    console.log(`Telegram webhook registered automatically at ${targetUrl}`);
  } catch (err) {
    webhookState.configured = false;
    webhookState.lastError = err.message;
    console.error('Automatic Telegram webhook registration failed:', err.message);
  }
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
    `Revision: ${appRecord.revision || 1}`,
    `Submitted: ${appRecord.submittedAt}`,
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
  if (appRecord.rejectionReason) {
    lines.push('', `Last Rejection Reason: ${appRecord.rejectionReason}`);
  }
  return lines.join('\n').slice(0, 3900);
}

function buildAdminKeyboard(referenceNumber, status) {
  if (status === STATUSES.EMAIL_VERIFIED || status === STATUSES.SCREENSHOT_APPROVED) {
    return { inline_keyboard: [] };
  }
  const rows = [];
  if (
    status !== STATUSES.CONTACT_VERIFICATION_APPROVED &&
    status !== STATUSES.EMAIL_VERIFICATION_SENT &&
    status !== STATUSES.EMAIL_VERIFICATION_PENDING &&
    status !== STATUSES.SCREENSHOT_PENDING_REVIEW
  ) {
    rows.push([
      { text: 'Approve Contact', callback_data: `approve:${referenceNumber}` },
      { text: 'Reject / Request Correction', callback_data: `reject:${referenceNumber}` }
    ]);
  }
  rows.push([
    { text: 'Mark Email Verification Sent', callback_data: `emailsent:${referenceNumber}` }
  ]);
  return { inline_keyboard: rows };
}

function buildScreenshotKeyboard(referenceNumber) {
  return {
    inline_keyboard: [
      [
        { text: 'APPROVE SCREENSHOT', callback_data: `ss_approve:${referenceNumber}` },
        { text: 'REJECT SCREENSHOT', callback_data: `ss_reject:${referenceNumber}` }
      ]
    ]
  };
}

async function sendTelegramPhotoWithMarkup(caption, buffer, filename, mimeType, replyMarkup) {
  if (!BOT_TOKEN || !CHAT_ID) throw new Error('BOT_TOKEN or CHAT_ID is not configured.');
  const form = new FormData();
  form.append('chat_id', String(CHAT_ID));
  form.append('caption', caption.slice(0, 1000));
  form.append('photo', new Blob([buffer], { type: mimeType }), filename);
  if (replyMarkup) {
    form.append('reply_markup', JSON.stringify(replyMarkup));
  }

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
    revision: appRecord.revision || 1,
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

app.get('/api/health', (_req, res) => {
  const configured = Boolean(BOT_TOKEN && CHAT_ID);
  res.status(configured ? 200 : 503).json({
    status: configured ? 'ok' : 'degraded',
    telegram: configured ? 'configured' : 'unconfigured',
    webhook: {
      configured: webhookState.configured,
      path: WEBHOOK_PATH,
      lastCheckedAt: webhookState.lastCheckedAt,
      lastError: webhookState.lastError ? 'check_server_logs' : null
    }
  });
});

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

    const sentMsg = await telegramRequest('sendMessage', {
      chat_id: CHAT_ID,
      text: buildAdminMessage(record),
      reply_markup: buildAdminKeyboard(referenceNumber, STATUSES.CONTACT_VERIFICATION_PENDING)
    });

    record.status = STATUSES.CONTACT_VERIFICATION_PENDING;
    record.updatedAt = new Date().toISOString();
    addAudit(record, STATUSES.CONTACT_VERIFICATION_PENDING, 'telegram_bot', 'Sent to administrator for preliminary contact review.');

    storeCache.applications[referenceNumber] = record;
    if (sentMsg && sentMsg.message_id) {
      storeCache.messageToRef[String(sentMsg.message_id)] = referenceNumber;
    }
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

app.get('/api/applications/:reference', (req, res) => {
  const ref = String(req.params.reference || '').trim();
  const token = String(req.query.token || '').trim();
  const record = storeCache.applications[ref];

  if (!record || !token || record.accessToken !== token) {
    return res.status(404).json({ success: false, error: 'Application not found or unauthorized.' });
  }
  return res.json({ success: true, application: sanitizeApplicantView(record) });
});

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

    const sentMsg = await telegramRequest('sendMessage', {
      chat_id: CHAT_ID,
      text: `RESUBMISSION (REV ${record.revision})\n` + buildAdminMessage(record),
      reply_markup: buildAdminKeyboard(ref, record.status)
    });
    if (sentMsg && sentMsg.message_id) {
      storeCache.messageToRef[String(sentMsg.message_id)] = ref;
    }

    await persistStore();
    return res.json({ success: true, application: sanitizeApplicantView(record) });
  } catch (err) {
    console.error('Resubmit error:', err.message);
    return res.status(502).json({ success: false, error: 'Failed to resubmit application for review.' });
  }
});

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
      STATUSES.EMAIL_VERIFICATION_SENT,
      STATUSES.SCREENSHOT_REJECTED
    ]);
    if (!allowedForUpload.has(record.status)) {
      return res.status(409).json({ success: false, error: 'Contact verification must be approved before uploading a screenshot.' });
    }
    if (!req.file || !['image/jpeg', 'image/png'].includes(req.file.mimetype)) {
      return res.status(400).json({ success: false, error: 'Please upload a valid JPG, JPEG, or PNG screenshot (max 5 MB).' });
    }

    const ext = req.file.mimetype === 'image/png' ? 'png' : 'jpg';
    const filename = `${ref}-${Date.now()}.${ext}`;
    await fsp.writeFile(path.join(UPLOADS_DIR, filename), req.file.buffer);

    const caption = [
      'EMAIL SCREENSHOT REVIEW REQUEST',
      `Reference: ${ref}`,
      `Applicant: ${record.personal.fullName}`,
      `Email: ${record.personal.email}`,
      `Telegram: ${record.personal.telegramNumber}`,
      `Region: ${record.personal.region}`
    ].join('\n');

    const sentPhoto = await sendTelegramPhotoWithMarkup(
      caption,
      req.file.buffer,
      filename,
      req.file.mimetype,
      buildScreenshotKeyboard(ref)
    );

    record.screenshot = { filename, uploadedAt: new Date().toISOString() };
    record.rejectionReason = '';
    record.status = STATUSES.SCREENSHOT_PENDING_REVIEW;
    record.updatedAt = new Date().toISOString();
    addAudit(record, STATUSES.SCREENSHOT_PENDING_REVIEW, 'applicant', `Uploaded Gmail screenshot ${filename} for review.`);

    if (sentPhoto && sentPhoto.message_id) {
      storeCache.messageToRef[String(sentPhoto.message_id)] = ref;
    }

    await persistStore();
    return res.json({ success: true, application: sanitizeApplicantView(record) });
  } catch (err) {
    console.error('Screenshot upload error:', err.message);
    return res.status(502).json({ success: false, error: 'Unable to upload and forward screenshot right now.' });
  }
});

async function handleCallbackQuery(cb) {
  const cbId = String(cb.id || '');
  const data = String(cb.data || '');
  const fromObj = cb.from || {};
  const msgObj = cb.message || {};
  const chatObj = msgObj.chat || {};
  const actorId = String(fromObj.id || '');
  const actorLabel = fromObj.username ? `@${fromObj.username}` : actorId || 'unknown';

  if (!isAuthorizedAdmin(fromObj, chatObj)) {
    if (cbId) {
      await telegramRequest('answerCallbackQuery', {
        callback_query_id: cbId,
        text: 'Unauthorized administrator.',
        show_alert: true
      }).catch(() => {});
    }
    return;
  }

  if (cbId && storeCache.processedCallbacks[cbId]) {
    await telegramRequest('answerCallbackQuery', {
      callback_query_id: cbId,
      text: 'Action already processed.',
      show_alert: false
    }).catch(() => {});
    return;
  }

  const match = data.match(/^(approve|reject|emailsent|ss_approve|ss_reject):([A-Z0-9-]+)$/);
  if (!match) {
    if (cbId) {
      await telegramRequest('answerCallbackQuery', {
        callback_query_id: cbId,
        text: 'Invalid callback action.',
        show_alert: true
      }).catch(() => {});
    }
    return;
  }

  const [, action, ref] = match;
  const record = storeCache.applications[ref];
  if (!record) {
    if (cbId) {
      await telegramRequest('answerCallbackQuery', {
        callback_query_id: cbId,
        text: 'Application reference not found.',
        show_alert: true
      }).catch(() => {});
    }
    return;
  }

  if (cbId) {
    storeCache.processedCallbacks[cbId] = { ref, action, at: new Date().toISOString() };
  }

  if (action === 'approve') {
    if (record.status === STATUSES.EMAIL_VERIFIED || record.status === STATUSES.SCREENSHOT_APPROVED) {
      await persistStore();
      await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: 'Already verified.' });
      return;
    }
    delete storeCache.pendingRejections[actorId];
    record.status = STATUSES.CONTACT_VERIFICATION_APPROVED;
    record.rejectionReason = '';
    record.updatedAt = new Date().toISOString();
    addAudit(record, STATUSES.CONTACT_VERIFICATION_APPROVED, `tg:${actorLabel}`, 'Contact verification approved.');

    if (msgObj.message_id) {
      await telegramRequest('editMessageReplyMarkup', {
        chat_id: chatObj.id,
        message_id: msgObj.message_id,
        reply_markup: buildAdminKeyboard(ref, record.status)
      }).catch(() => {});
    }

    await persistStore();
    await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: `Approved ${ref}` });
    await telegramRequest('sendMessage', {
      chat_id: chatObj.id || CHAT_ID,
      text: `APPROVED (${new Date().toISOString()})\nReference: ${ref}\nApplicant: ${record.personal.fullName}\nBy: ${actorLabel}\nNext Stage: Email Verification Guidance unlocked.`
    });
  } else if (action === 'reject') {
    if (record.status === STATUSES.EMAIL_VERIFIED || record.status === STATUSES.SCREENSHOT_APPROVED) {
      await persistStore();
      await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: 'Already verified.' });
      return;
    }
    storeCache.pendingRejections[actorId] = {
      type: 'contact',
      referenceNumber: ref,
      chatId: chatObj.id || CHAT_ID,
      sourceMessageId: msgObj.message_id || null,
      requestedAt: new Date().toISOString()
    };
    await persistStore();

    await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: `Enter correction reason for ${ref}` });
    await telegramRequest('sendMessage', {
      chat_id: chatObj.id || CHAT_ID,
      reply_to_message_id: msgObj.message_id || undefined,
      text: `CORRECTION REASON REQUIRED\nReference: ${ref}\nApplicant: ${record.personal.fullName}\nTelegram Phone: ${record.personal.telegramNumber}\n\nReply to this message with the specific reason/correction needed (or send /cancel).`
    });
  } else if (action === 'emailsent') {
    record.status = STATUSES.EMAIL_VERIFICATION_SENT;
    record.updatedAt = new Date().toISOString();
    addAudit(record, STATUSES.EMAIL_VERIFICATION_SENT, `tg:${actorLabel}`, 'Email verification message marked as sent.');
    await persistStore();

    await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: `Email marked sent for ${ref}` });
    await telegramRequest('sendMessage', {
      chat_id: chatObj.id || CHAT_ID,
      text: `EMAIL_VERIFICATION_SENT\nReference: ${ref}\nEmail: ${record.personal.email}\nBy: ${actorLabel}`
    });
  } else if (action === 'ss_approve') {
    delete storeCache.pendingRejections[actorId];
    record.status = STATUSES.EMAIL_VERIFIED;
    record.rejectionReason = '';
    record.updatedAt = new Date().toISOString();
    addAudit(record, STATUSES.SCREENSHOT_APPROVED, `tg:${actorLabel}`, 'Email screenshot approved.');

    if (msgObj.message_id) {
      await telegramRequest('editMessageReplyMarkup', {
        chat_id: chatObj.id,
        message_id: msgObj.message_id,
        reply_markup: { inline_keyboard: [] }
      }).catch(() => {});
    }

    await persistStore();
    await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: `Screenshot approved for ${ref}` });
    await telegramRequest('sendMessage', {
      chat_id: chatObj.id || CHAT_ID,
      text: `SCREENSHOT APPROVED (${record.updatedAt})\nReference: ${ref}\nApplicant: ${record.personal.fullName}\nBy: ${actorLabel}`
    });
  } else if (action === 'ss_reject') {
    record.status = STATUSES.SCREENSHOT_REJECTED;
    record.rejectionReason = 'The uploaded email screenshot could not be verified. Please upload a clear screenshot of the Gmail page containing the message.';
    record.updatedAt = new Date().toISOString();
    addAudit(record, STATUSES.SCREENSHOT_REJECTED, `tg:${actorLabel}`, 'Email screenshot rejected.');

    storeCache.pendingRejections[actorId] = {
      type: 'screenshot',
      referenceNumber: ref,
      chatId: chatObj.id || CHAT_ID,
      sourceMessageId: msgObj.message_id || null,
      requestedAt: new Date().toISOString()
    };

    if (msgObj.message_id) {
      await telegramRequest('editMessageReplyMarkup', {
        chat_id: chatObj.id,
        message_id: msgObj.message_id,
        reply_markup: { inline_keyboard: [] }
      }).catch(() => {});
    }

    await persistStore();
    await telegramRequest('answerCallbackQuery', { callback_query_id: cbId, text: `Screenshot rejected for ${ref}` });
    await telegramRequest('sendMessage', {
      chat_id: chatObj.id || CHAT_ID,
      reply_to_message_id: msgObj.message_id || undefined,
      text: `SCREENSHOT REJECTED\nReference: ${ref}\nApplicant: ${record.personal.fullName}\n\nOptional: Reply with a specific reason for the applicant (or send /cancel).`
    });
  }
}

async function handleAdminMessage(msg) {
  const fromObj = msg.from || {};
  const chatObj = msg.chat || {};
  const actorId = String(fromObj.id || '');
  const text = sanitizeText(msg.text || '', 800);
  if (!text || !isAuthorizedAdmin(fromObj, chatObj)) return;

  const pending = storeCache.pendingRejections[actorId];
  let ref = pending ? pending.referenceNumber : null;

  if (!ref && msg.reply_to_message && msg.reply_to_message.message_id) {
    ref = storeCache.messageToRef[String(msg.reply_to_message.message_id)] || null;
  }

  if (!ref) return;
  const record = storeCache.applications[ref];
  if (!record) {
    delete storeCache.pendingRejections[actorId];
    await persistStore();
    return;
  }

  if (text.toLowerCase() === '/cancel') {
    delete storeCache.pendingRejections[actorId];
    await persistStore();
    await telegramRequest('sendMessage', { chat_id: chatObj.id, text: `Cancelled rejection prompt for ${ref}.` });
    return;
  }

  const actorLabel = fromObj.username ? `@${fromObj.username}` : actorId;

  if (pending && pending.type === 'screenshot') {
    const reason = text.replace(/^\/reject\s*/i, '').trim() || record.rejectionReason;
    record.status = STATUSES.SCREENSHOT_REJECTED;
    record.rejectionReason = reason;
    record.updatedAt = new Date().toISOString();
    addAudit(record, STATUSES.SCREENSHOT_REJECTED, `tg:${actorLabel}`, reason);
    delete storeCache.pendingRejections[actorId];
    await persistStore();
    await telegramRequest('sendMessage', {
      chat_id: chatObj.id,
      text: `SCREENSHOT REJECTION REASON SAVED (${record.updatedAt})\nReference: ${ref}\nReason: ${reason}\nBy: ${actorLabel}`
    });
    return;
  }

  const reason = text.replace(/^\/reject\s*/i, '').trim() || 'Please verify and correct your Telegram-registered phone number and contact details.';
  record.status = STATUSES.CONTACT_VERIFICATION_REJECTED;
  record.rejectionReason = reason;
  record.updatedAt = new Date().toISOString();
  addAudit(record, STATUSES.CONTACT_VERIFICATION_REJECTED, `tg:${actorLabel}`, reason);

  delete storeCache.pendingRejections[actorId];
  await persistStore();

  await telegramRequest('sendMessage', {
    chat_id: chatObj.id,
    text: `REJECTED / CORRECTION REQUESTED (${record.updatedAt})\nReference: ${ref}\nApplicant: ${record.personal.fullName}\nReason: ${reason}\nBy: ${actorLabel}`
  });
}

app.post(WEBHOOK_PATH, async (req, res) => {
  if (!verifyWebhookSecret(req)) {
    return res.status(401).json({ ok: false });
  }
  const update = req.body || {};
  try {
    if (update.callback_query) {
      await handleCallbackQuery(update.callback_query);
    } else if (update.message && update.message.text) {
      await handleAdminMessage(update.message);
    }
  } catch (err) {
    console.error('Telegram webhook processing error:', err.message);
  }
  return res.json({ ok: true });
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const server = app.listen(PORT, () => {
  console.log(`CARE INTERNATIONAL FUNDS server running on port ${PORT}`);
  ensureTelegramWebhook().catch((err) => {
    console.error('Startup webhook sync error:', err.message);
  });
});

function gracefulShutdown(signal) {
  console.log(`Received ${signal}. Shutting down cleanly...`);
  server.close(() => process.exit(0));
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
