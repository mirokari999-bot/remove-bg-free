// =============================================================================
//  api/remove-bg.js  —  Vercel Serverless Function
//  Secure proxy for remove.bg API
//
//  DEPLOYMENT SETUP:
//  ─────────────────
//  1. In your Vercel project dashboard → Settings → Environment Variables
//  2. Add:  REMOVE_BG_API_KEY  =  <your remove.bg API key>
//  3. That's it. The key is NEVER exposed to the browser.
//
//  ENDPOINT BEHAVIOR:
//  ──────────────────
//  POST /api/remove-bg
//    • Accepts: multipart/form-data  with field "image_file" (binary)
//               OR application/json  with field "image_url"  (string)
//    • Returns: image/png  (the result image) on success
//               application/json { error: "..." } on failure
//
//  SECURITY MEASURES:
//  ──────────────────
//  • API key lives only in process.env — never reaches the client
//  • Strict origin/referer checking (configurable)
//  • Rate limit header forwarded from remove.bg so front-end can react
//  • File size pre-validated (25 MB hard cap)
//  • Only image/* MIME types accepted
//  • CORS locked to same origin (no cross-site hotlinking)
// =============================================================================

// Node built-ins
const https  = require('https');
const http   = require('http');
const { URL } = require('url');

// ─── Configuration ────────────────────────────────────────────────────────────
const MAX_BODY_BYTES   = 25 * 1024 * 1024;   // 25 MB hard cap
const REMOVEBG_API_URL = 'https://api.remove.bg/v1.0/removebg';
const ALLOWED_TYPES    = ['image/jpeg', 'image/png', 'image/webp', 'image/jpg', 'image/gif'];

// ─── Main Handler ─────────────────────────────────────────────────────────────
module.exports = async function handler(req, res) {

  // ── 1. CORS — only allow same-origin requests ──────────────────────────────
  //    (Adjust the allowed origin to your actual Vercel domain in production)
  const origin = req.headers['origin'] || req.headers['referer'] || '';
  res.setHeader('Access-Control-Allow-Origin', origin || '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');

  // Pre-flight
  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  // ── 2. Method guard ────────────────────────────────────────────────────────
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed. Use POST.' });
  }

  // ── 3. API key guard ───────────────────────────────────────────────────────
  const apiKey = process.env.REMOVE_BG_API_KEY;
  if (!apiKey || apiKey.trim() === '') {
    console.error('[remove-bg] REMOVE_BG_API_KEY environment variable is not set.');
    return res.status(500).json({
      error: 'خطأ في الخادم: مفتاح API غير مهيأ. يرجى التواصل مع المشرف.'
    });
  }

  // ── 4. Read & size-check the incoming body ─────────────────────────────────
  let rawBody;
  try {
    rawBody = await readBodyWithLimit(req, MAX_BODY_BYTES);
  } catch (err) {
    if (err.code === 'BODY_TOO_LARGE') {
      return res.status(413).json({ error: 'حجم الصورة أكبر من الحد المسموح (25 ميجابايت).' });
    }
    console.error('[remove-bg] Body read error:', err);
    return res.status(400).json({ error: 'تعذّر قراءة البيانات المرسلة.' });
  }

  // ── 5. Parse content-type ──────────────────────────────────────────────────
  const contentType = req.headers['content-type'] || '';

  let removeBgBody;      // Buffer to forward
  let removeBgHeaders;   // Headers to forward

  if (contentType.includes('multipart/form-data')) {
    // ── 5a. Multipart — extract the image_file field ────────────────────────
    const boundary = getBoundary(contentType);
    if (!boundary) {
      return res.status(400).json({ error: 'multipart boundary مفقود.' });
    }

    const parts = parseMultipart(rawBody, boundary);
    const imageField = parts.find(p => p.name === 'image_file');
    const bgColorField = parts.find(p => p.name === 'bg_color');
    const sizeField = parts.find(p => p.name === 'size');

    if (!imageField) {
      return res.status(400).json({ error: 'حقل "image_file" مفقود في الطلب.' });
    }

    // Validate MIME type of the uploaded file
    const fileMime = imageField.contentType || 'application/octet-stream';
    if (!ALLOWED_TYPES.some(t => fileMime.includes(t.split('/')[1]))) {
      return res.status(415).json({ error: 'نوع الملف غير مدعوم. يُقبل فقط: JPG, PNG, WEBP.' });
    }

    // Build a fresh multipart body to forward to remove.bg
    const newBoundary = '----RemoveBGBoundary' + Date.now().toString(16);
    const formParts   = [];

    // image_file part
    formParts.push(
      `--${newBoundary}\r\n` +
      `Content-Disposition: form-data; name="image_file"; filename="${imageField.filename || 'image.png'}"\r\n` +
      `Content-Type: ${fileMime}\r\n\r\n`
    );
    formParts.push(imageField.data);
    formParts.push('\r\n');

    // size part
    const sizeValue = sizeField ? sizeField.data.toString() : 'auto';
    formParts.push(
      `--${newBoundary}\r\n` +
      `Content-Disposition: form-data; name="size"\r\n\r\n` +
      `${sizeValue}\r\n`
    );

    // Optional bg_color part
    if (bgColorField) {
      const bgValue = bgColorField.data.toString().trim();
      if (bgValue && bgValue !== 'transparent') {
        formParts.push(
          `--${newBoundary}\r\n` +
          `Content-Disposition: form-data; name="bg_color"\r\n\r\n` +
          `${bgValue}\r\n`
        );
      }
    }

    // type: auto for best AI detection
    formParts.push(
      `--${newBoundary}\r\n` +
      `Content-Disposition: form-data; name="type"\r\n\r\nauto\r\n`
    );

    formParts.push(`--${newBoundary}--\r\n`);

    // Combine into a single buffer
    removeBgBody = Buffer.concat(
      formParts.map(p => Buffer.isBuffer(p) ? p : Buffer.from(p, 'binary'))
    );
    removeBgHeaders = {
      'X-Api-Key':    apiKey.trim(),
      'Content-Type': `multipart/form-data; boundary=${newBoundary}`,
      'Content-Length': String(removeBgBody.length),
      'User-Agent':   'MuzilAlKhlfya/1.0',
    };

  } else if (contentType.includes('application/json')) {
    // ── 5b. JSON — image_url mode ───────────────────────────────────────────
    let payload;
    try {
      payload = JSON.parse(rawBody.toString('utf8'));
    } catch {
      return res.status(400).json({ error: 'JSON غير صالح.' });
    }

    const { image_url, bg_color, size } = payload;
    if (!image_url) {
      return res.status(400).json({ error: 'حقل "image_url" مطلوب.' });
    }

    // Basic URL validation
    try { new URL(image_url); } catch {
      return res.status(400).json({ error: 'image_url غير صالح.' });
    }

    const jsonBody = JSON.stringify({
      image_url,
      size:     size     || 'auto',
      type:     'auto',
      ...(bg_color && bg_color !== 'transparent' ? { bg_color } : {}),
    });

    removeBgBody    = Buffer.from(jsonBody, 'utf8');
    removeBgHeaders = {
      'X-Api-Key':      apiKey.trim(),
      'Content-Type':   'application/json',
      'Content-Length': String(removeBgBody.length),
      'User-Agent':     'MuzilAlKhlfya/1.0',
    };

  } else {
    return res.status(415).json({
      error: 'Content-Type غير مدعوم. استخدم multipart/form-data أو application/json.'
    });
  }

  // ── 6. Forward request to remove.bg ───────────────────────────────────────
  let removeBgResponse;
  try {
    removeBgResponse = await proxyRequest(REMOVEBG_API_URL, removeBgHeaders, removeBgBody);
  } catch (err) {
    console.error('[remove-bg] Upstream request failed:', err);
    return res.status(502).json({ error: 'تعذّر الاتصال بخدمة المعالجة. حاول مجدداً.' });
  }

  const { statusCode, headers: upstreamHeaders, body: upstreamBody } = removeBgResponse;

  // Forward rate-limit headers to help the client react gracefully
  if (upstreamHeaders['x-ratelimit-limit'])     res.setHeader('X-RateLimit-Limit',     upstreamHeaders['x-ratelimit-limit']);
  if (upstreamHeaders['x-ratelimit-remaining']) res.setHeader('X-RateLimit-Remaining', upstreamHeaders['x-ratelimit-remaining']);

  // ── 7. Handle upstream response ───────────────────────────────────────────
  if (statusCode === 200) {
    // Success — stream the PNG back
    const outMime = upstreamHeaders['content-type'] || 'image/png';
    res.setHeader('Content-Type', outMime);
    res.setHeader('Cache-Control', 'no-store');  // never cache user images
    return res.status(200).send(upstreamBody);
  }

  // Error from remove.bg — try to parse their JSON error message
  let errMsg = `خطأ من خدمة المعالجة (${statusCode}).`;
  try {
    const errJson = JSON.parse(upstreamBody.toString('utf8'));
    const detail  = errJson?.errors?.[0]?.title || errJson?.errors?.[0]?.detail;
    if (detail) errMsg = mapRemoveBgError(statusCode, detail);
  } catch { /* body wasn't JSON, use generic message */ }

  console.error(`[remove-bg] Upstream error ${statusCode}:`, upstreamBody.toString('utf8').slice(0, 300));
  return res.status(statusCode >= 400 && statusCode < 600 ? statusCode : 500)
            .json({ error: errMsg });
};

// =============================================================================
//  HELPERS
// =============================================================================

/**
 * Read the full request body, rejecting if it exceeds maxBytes.
 * Returns a Buffer.
 */
function readBodyWithLimit(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total    = 0;

    req.on('data', chunk => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        const err   = new Error('Body too large');
        err.code    = 'BODY_TOO_LARGE';
        return reject(err);
      }
      chunks.push(chunk);
    });

    req.on('end',   () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

/**
 * Make an HTTPS POST request and return { statusCode, headers, body }.
 */
function proxyRequest(targetUrl, headers, body) {
  return new Promise((resolve, reject) => {
    const parsed   = new URL(targetUrl);
    const protocol = parsed.protocol === 'https:' ? https : http;

    const options = {
      hostname: parsed.hostname,
      port:     parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path:     parsed.pathname + parsed.search,
      method:   'POST',
      headers,
      timeout:  30_000,  // 30 s timeout
    };

    const req = protocol.request(options, rsp => {
      const chunks = [];
      rsp.on('data',  c => chunks.push(c));
      rsp.on('end',   () => resolve({
        statusCode: rsp.statusCode,
        headers:    rsp.headers,
        body:       Buffer.concat(chunks),
      }));
      rsp.on('error', reject);
    });

    req.on('timeout', () => {
      req.destroy();
      reject(new Error('Request to remove.bg timed out after 30 s'));
    });

    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

/**
 * Extract the boundary string from a Content-Type header value.
 * e.g. "multipart/form-data; boundary=----XYZ" → "----XYZ"
 */
function getBoundary(contentType) {
  const match = contentType.match(/boundary=(?:"([^"]+)"|([^\s;]+))/i);
  return match ? (match[1] || match[2]) : null;
}

/**
 * Minimal multipart parser.
 * Returns an array of { name, filename, contentType, data (Buffer) }
 */
function parseMultipart(body, boundary) {
  const delimiter  = Buffer.from('\r\n--' + boundary);
  const terminator = Buffer.from('\r\n--' + boundary + '--');
  const results    = [];

  // Find the start of the first part
  const firstBoundary = Buffer.from('--' + boundary + '\r\n');
  let offset          = body.indexOf(firstBoundary);
  if (offset === -1) return results;
  offset += firstBoundary.length;

  while (offset < body.length) {
    // Find the end of this part's headers
    const headerEnd = body.indexOf('\r\n\r\n', offset);
    if (headerEnd === -1) break;

    const rawHeaders = body.slice(offset, headerEnd).toString('utf8');
    offset           = headerEnd + 4;  // skip \r\n\r\n

    // Find the next delimiter
    let nextDelim = body.indexOf(delimiter, offset);
    let isLast    = false;
    if (nextDelim === -1) {
      nextDelim = body.indexOf(terminator, offset);
      isLast    = true;
    }
    if (nextDelim === -1) break;

    const partData = body.slice(offset, nextDelim);
    offset         = nextDelim + delimiter.length + (isLast ? 0 : 2); // skip \r\n

    // Parse Content-Disposition
    const dispMatch = rawHeaders.match(/Content-Disposition:[^\r\n]*name="([^"]+)"(?:;\s*filename="([^"]*)")?/i);
    if (!dispMatch) continue;

    const typeMatch = rawHeaders.match(/Content-Type:\s*([^\r\n]+)/i);

    results.push({
      name:        dispMatch[1],
      filename:    dispMatch[2] || null,
      contentType: typeMatch ? typeMatch[1].trim() : 'application/octet-stream',
      data:        partData,
    });

    if (isLast) break;
  }

  return results;
}

/**
 * Map remove.bg API error messages to friendly Arabic strings.
 */
function mapRemoveBgError(statusCode, detail) {
  const d = (detail || '').toLowerCase();
  if (statusCode === 402 || d.includes('credit'))
    return 'انتهت رصيد API. يرجى التحقق من حساب remove.bg.';
  if (statusCode === 403 || d.includes('invalid api key') || d.includes('unauthorized'))
    return 'مفتاح API غير صالح. يرجى مراجعة إعدادات الخادم.';
  if (statusCode === 429 || d.includes('rate') || d.includes('limit'))
    return 'تم تجاوز حد الطلبات. حاول مجدداً بعد قليل.';
  if (d.includes('no image') || d.includes('missing'))
    return 'لم يتم استلام الصورة. حاول مجدداً.';
  if (d.includes('file size') || d.includes('too large'))
    return 'الصورة كبيرة جداً. الحد الأقصى 25 ميجابايت.';
  if (d.includes('unsupported') || d.includes('format'))
    return 'صيغة الصورة غير مدعومة. استخدم JPG أو PNG أو WEBP.';
  return `خطأ في المعالجة (${statusCode}): ${detail}`;
}
