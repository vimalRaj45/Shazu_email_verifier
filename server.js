import http from 'http';
import fs from 'fs';
import path from 'path';
import net from 'net';
import { promises as dnsPromises } from 'dns';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const htmlPath = path.join(__dirname, 'email_verifier.htm');

const PORT = parseInt(process.env.PORT || '5000', 10);
const HOST = process.env.HOST || '0.0.0.0';

const DISPOSABLE_DOMAINS = new Set([
  'mailinator.com', 'tempmail.com', '10minutemail.com', 'guerrillamail.com',
  'sharklasers.com', 'grr.la', 'guerrillamail.biz', 'guerrillamail.de',
  'guerrillamail.net', 'guerrillamail.org', 'yopmail.com', 'yopmail.fr',
  'throwawaymail.com', 'getairmail.com', 'dispostable.com', 'trashmail.com',
  'mytemp.email', 'temp-mail.org', 'fakeinbox.com', 'emailondeck.com',
  'generator.email', 'nada.ltd', 'mohmal.com', 'crazymailing.com',
  'inboxbear.com', 'trashmail.net', 'trashmail.me', 'burnermail.io',
  'burnerapp.com', 'minutemailbox.com', 'fakemailgenerator.com', 'maildrop.cc'
]);

const ROLE_PREFIXES = new Set([
  'admin', 'administrator', 'support', 'help', 'sales', 'billing',
  'info', 'contact', 'team', 'jobs', 'careers', 'hr', 'marketing',
  'media', 'press', 'inquiries', 'feedback', 'abuse', 'postmaster',
  'hostmaster', 'webmaster', 'privacy', 'compliance', 'security',
  'no-reply', 'noreply', 'mailer-daemon'
]);

const mxCache = new Map();

function validateSyntax(email) {
  if (!email || typeof email !== 'string' || email.length > 254) return false;
  return /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/.test(email.trim());
}

async function checkMxRecords(domain) {
  const cleanDomain = (domain || '').trim().toLowerCase();
  if (!cleanDomain) return { hasMx: false, records: [] };
  if (mxCache.has(cleanDomain)) return mxCache.get(cleanDomain);

  try {
    const records = await Promise.race([
      dnsPromises.resolveMx(cleanDomain),
      new Promise((_, reject) => setTimeout(() => reject(new Error('DNS Timeout')), 3500))
    ]);
    const hasMx = Array.isArray(records) && records.length > 0;
    if (hasMx) records.sort((a, b) => (a.priority || 0) - (b.priority || 0));
    const result = { hasMx, records: hasMx ? records.map(r => r.exchange) : [] };
    mxCache.set(cleanDomain, result);
    return result;
  } catch (err) {
    return { hasMx: false, records: [], error: err.message };
  }
}

async function probeSmtpMailbox(rawEmail, timeoutMs = 5500) {
  const email = (rawEmail || '').trim().toLowerCase();
  if (!validateSyntax(email)) {
    return {
      email,
      status: 'syntax_error',
      deliverable: false,
      smtpChecked: false,
      reason: 'Malformed email syntax or invalid domain structure',
      details: { syntax: false, hasMx: false, isDisposable: false, isRole: false }
    };
  }

  const [localPart, domain] = email.split('@');
  if (DISPOSABLE_DOMAINS.has(domain)) {
    return {
      email,
      status: 'disposable',
      deliverable: false,
      smtpChecked: false,
      reason: 'Temporary / disposable throwaway email domain',
      details: { syntax: true, hasMx: true, isDisposable: true, isRole: false, domain }
    };
  }

  const isRole = ROLE_PREFIXES.has(localPart);
  const mxResult = await checkMxRecords(domain);
  if (!mxResult.hasMx) {
    return {
      email,
      status: 'invalid_mx',
      deliverable: false,
      smtpChecked: false,
      reason: `Domain "${domain}" has no active MX DNS records. Emails will bounce.`,
      details: { syntax: true, hasMx: false, isDisposable: false, isRole, domain }
    };
  }

  const mxHost = mxResult.records[0];
  const base = {
    email,
    status: isRole ? 'role_based' : 'valid',
    deliverable: true,
    mxHosts: mxResult.records.slice(0, 2),
    details: { syntax: true, hasMx: true, isDisposable: false, isRole, domain }
  };

  return new Promise((resolve) => {
    let step = 0;
    let resolved = false;
    const socket = net.createConnection(25, mxHost);
    socket.setEncoding('ascii');
    socket.setTimeout(timeoutMs);

    const finish = (result) => {
      if (resolved) return;
      resolved = true;
      try {
        socket.write('QUIT\r\n');
        socket.end();
        socket.destroy();
      } catch (e) {}
      resolve(result);
    };

    socket.on('timeout', () => {
      finish({ ...base, status: 'mx_only', smtpChecked: false, reason: `SMTP probe timed out on ${mxHost}:25. Domain MX is active.` });
    });

    socket.on('error', (err) => {
      finish({ ...base, status: 'mx_only', smtpChecked: false, reason: `Cannot connect to ${mxHost}:25 (${err.message}). Domain MX is active.` });
    });

    let buffer = '';
    socket.on('data', (data) => {
      buffer += data.toString();
      const lines = buffer.split('\r\n');
      buffer = lines.pop();

      for (const line of lines) {
        if (!line.trim()) continue;
        const code = parseInt(line.substring(0, 3), 10);
        if (Number.isNaN(code) || line.charAt(3) === '-') continue;

        if (step === 0 && code === 220) {
          step = 1;
          socket.write(`EHLO ${domain}\r\n`);
        } else if (step === 1 && code === 250) {
          step = 2;
          socket.write(`MAIL FROM:<verify@${domain}>\r\n`);
        } else if (step === 2 && code === 250) {
          step = 3;
          socket.write(`RCPT TO:<${email}>\r\n`);
        } else if (step === 3) {
          if (code === 250 || code === 251) {
            finish({ ...base, status: 'valid', deliverable: true, smtpChecked: true, mxHost, smtpCode: code, reason: `Mailbox exists! Server accepted recipient (${line})` });
          } else if (code >= 500 && code < 600) {
            finish({ ...base, status: 'mailbox_not_found', deliverable: false, smtpChecked: true, mxHost, smtpCode: code, reason: `Mailbox does NOT exist on ${mxHost} (${line})` });
          } else if (code >= 400 && code < 500) {
            finish({ ...base, status: 'greylisted', deliverable: true, smtpChecked: true, mxHost, smtpCode: code, reason: `Temporary rejection / greylisting on ${mxHost} (${line})` });
          } else {
            finish({ ...base, status: 'mx_only', deliverable: true, smtpChecked: false, mxHost, smtpCode: code, reason: `Unexpected SMTP response on ${mxHost}: ${line}` });
          }
        } else if (code >= 400) {
          finish({ ...base, status: 'mx_only', deliverable: true, smtpChecked: false, mxHost, smtpCode: code, reason: `SMTP handshake stopped at step ${step} on ${mxHost}: ${line}` });
        }
      }
    });
  });
}

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type'
  });
  res.end(JSON.stringify(payload));
}

const server = http.createServer((req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    });
    return res.end();
  }

  const urlPath = (req.url || '/').split('?')[0];

  if (req.method === 'GET' && (urlPath === '/' || urlPath === '/verifier' || urlPath === '/verifier.htm')) {
    const html = fs.readFileSync(htmlPath, 'utf8');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html);
  }

  if (req.method === 'GET' && urlPath === '/api/health') {
    return sendJson(res, 200, { status: 'online', service: 'shazu-email-verifier', timestamp: new Date().toISOString() });
  }

  if (req.method === 'POST' && urlPath === '/api/verifier/probe') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', async () => {
      try {
        const { email } = JSON.parse(body || '{}');
        if (!email) return sendJson(res, 400, { success: false, message: 'Email address is required.' });
        const result = await probeSmtpMailbox(email);
        return sendJson(res, 200, { success: true, result });
      } catch (err) {
        return sendJson(res, 500, { success: false, message: err.message });
      }
    });
    return;
  }

  return sendJson(res, 404, { success: false, message: 'Not Found' });
});

server.listen(PORT, HOST, () => {
  console.log(`Shazu Email Verifier running at http://localhost:${PORT}`);
});
