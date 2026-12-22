// CLICKWISE scam detector.
// Modelled on the layers a mail provider like Gmail checks before a message reaches you:
//   1. sender authentication (SPF / DKIM / DMARC results in the headers)
//   2. sender identity (display-name spoofing, look-alike domains, free mailboxes posing as banks)
//   3. link analysis (raw IPs, shorteners, punycode, risky TLDs, brand look-alikes)
//   4. attachment analysis (executables, APKs, password-protected archives)
//   5. content signals (urgency, credential / money requests, threats)
// plus India-specific patterns for digital arrest scams and malicious-app lures.
// Every signal carries a weight w in (0,1); they combine as 1 - Π(1 - w), so many weak
// signals add up but the score never passes 100. Signal ids double as i18n keys.

const OFFICIAL = [
  'sbi.co.in', 'onlinesbi.sbi', 'hdfcbank.com', 'icicibank.com', 'axisbank.com', 'kotak.com', 'pnbindia.in',
  'paytm.com', 'phonepe.com', 'amazon.in', 'amazon.com', 'flipkart.com', 'google.com', 'gmail.com',
  'microsoft.com', 'apple.com', 'netflix.com', 'indiapost.gov.in', 'irctc.co.in', 'incometax.gov.in',
  'uidai.gov.in', 'npci.org.in', 'rbi.org.in', 'cybercrime.gov.in', 'whatsapp.com', 'facebook.com', 'instagram.com',
];
const BRANDS = ['sbi', 'hdfc', 'icici', 'axis', 'kotak', 'pnb', 'paytm', 'phonepe', 'gpay', 'amazon', 'flipkart',
  'google', 'microsoft', 'apple', 'netflix', 'indiapost', 'irctc', 'incometax', 'uidai', 'aadhaar', 'rbi', 'npci',
  'whatsapp', 'facebook', 'instagram', 'fedex', 'dhl', 'bluedart', 'trai', 'cbi', 'police', 'customs'];
const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at', 'ow.ly',
  'tiny.cc', 'rebrand.ly', 'bitly.ws', 's.id', 'v.gd', 'shrtco.de', 'urlz.fr'];
const RISKY_TLDS = ['xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'icu', 'buzz', 'click', 'rest', 'zip', 'mov', 'live',
  'shop', 'online', 'site', 'club', 'monster', 'cyou', 'sbs', 'cfd', 'lol', 'win', 'bid', 'loan'];
const FREE_MAIL = ['gmail.com', 'yahoo.com', 'yahoo.co.in', 'outlook.com', 'hotmail.com', 'rediffmail.com',
  'proton.me', 'protonmail.com', 'aol.com', 'ymail.com', 'mail.com', 'gmx.com'];
const DANGEROUS_EXT = /\.(apk|exe|scr|bat|cmd|msi|js|vbs|jar|ps1|hta|lnk|iso|img)\b/i;
const REMOTE_TOOLS = ['anydesk', 'teamviewer', 'quicksupport', 'rustdesk', 'airdroid', 'ultraviewer', 'supremo', 'alpemix'];

// Keyword families in English, Hinglish, Hindi and Kannada.
const KW = {
  urgency: ['urgent', 'immediately', 'within 24 hours', 'within 2 hours', 'last warning', 'final notice', 'act now',
    'expire', 'expires today', 'will be blocked', 'will be suspended', 'will be deactivated', 'deadline', 'turant', 'jaldi',
    'तुरंत', 'अंतिम चेतावनी', 'आज ही', 'ब्लॉक', 'बंद हो जाएगा', 'ತಕ್ಷಣ', 'ಕೊನೆಯ ಎಚ್ಚರಿಕೆ', 'ಬ್ಲಾಕ್', 'ಇಂದೇ', 'ಸ್ಥಗಿತ'],
  credentials: ['otp', 'one time password', 'password', 'pin', 'cvv', 'kyc', 'verify your account', 'update your account',
    'confirm your identity', 'login details', 'card number', 'aadhaar number', 'pan card', 'net banking',
    'ओटीपी', 'पासवर्ड', 'केवाईसी', 'पिन', 'आधार नंबर', 'ಒಟಿಪಿ', 'ಪಾಸ್‌ವರ್ಡ್', 'ಕೆವೈಸಿ', 'ಪಿನ್', 'ಆಧಾರ್ ಸಂಖ್ಯೆ'],
  money: ['lottery', 'prize', 'you have won', 'you won', 'cashback', 'refund', 'gift card', 'processing fee', 'registration fee',
    'double your money', 'guaranteed returns', 'crypto', 'investment plan', 'work from home', 'part time job', 'task based',
    'pay now', 'transfer the amount', 'upi', 'scan the qr', 'electricity bill', 'disconnected tonight',
    'इनाम', 'लॉटरी', 'रिफंड', 'पैसे भेजें', 'जीत', 'ಬಹುಮಾನ', 'ಲಾಟರಿ', 'ಹಣ ಕಳುಹಿಸಿ', 'ರೀಫಂಡ್', 'ಗೆದ್ದಿದ್ದೀರಿ'],
  authority: ['cbi', 'enforcement directorate', ' ed ', 'narcotics', 'ncb', 'customs', 'cyber cell', 'cyber police', 'trai',
    'supreme court', 'high court', 'rbi officer', 'income tax officer', 'mumbai police', 'delhi police', 'crime branch',
    'सीबीआई', 'पुलिस', 'नारकोटिक्स', 'कस्टम', 'ईडी', 'ಸಿಬಿಐ', 'ಪೊಲೀಸ್', 'ಕಸ್ಟಮ್ಸ್', 'ನಾರ್ಕೋಟಿಕ್ಸ್'],
  threat: ['arrest', 'arrest warrant', 'digital arrest', 'fir', 'case registered', 'money laundering', 'drugs', 'illegal parcel',
    'your aadhaar is linked', 'legal action', 'jail', 'non-bailable', 'warrant',
    'गिरफ्तार', 'गिरफ्तारी', 'डिजिटल अरेस्ट', 'वारंट', 'मनी लॉन्ड्रिंग', 'जेल', 'ಬಂಧನ', 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್', 'ವಾರಂಟ್', 'ಜೈಲು', 'ಅಕ್ರಮ ಹಣ'],
  isolation: ['video call', 'skype', 'stay on the call', 'stay on call', 'do not disconnect', 'do not tell anyone',
    "don't tell anyone", 'keep this confidential', 'secret', 'do not inform', 'safe account', 'verification account',
    'secure account', 'rbi account', 'वीडियो कॉल', 'किसी को मत बताना', 'किसी को न बताएं', 'कॉल मत काटना',
    'ವಿಡಿಯೋ ಕಾಲ್', 'ಯಾರಿಗೂ ಹೇಳಬೇಡಿ', 'ಕಾಲ್ ಕಟ್ ಮಾಡಬೇಡಿ'],
  appLure: ['download the app', 'install the app', 'install this app', 'apk', 'click to install', 'screen share',
    'share your screen', 'remote access', ...REMOTE_TOOLS, 'ऐप डाउनलोड', 'ऐप इंस्टॉल', 'ಆಪ್ ಡೌನ್‌ಲೋಡ್', 'ಆಪ್ ಇನ್‌ಸ್ಟಾಲ್'],
  generic: ['dear customer', 'dear user', 'dear sir/madam', 'dear account holder', 'valued customer', 'प्रिय ग्राहक', 'ಆತ್ಮೀಯ ಗ್ರಾಹಕರೇ'],
};

export const LEVELS = [
  { id: 'safe', min: 0 }, { id: 'low', min: 20 }, { id: 'medium', min: 40 }, { id: 'high', min: 60 }, { id: 'critical', min: 80 },
];

export function levelFor(score) {
  let lvl = LEVELS[0].id;
  for (const l of LEVELS) if (score >= l.min) lvl = l.id;
  return lvl;
}

function findAll(text, list) {
  const t = ` ${text.toLowerCase().replace(/\s+/g, ' ')} `;
  const hits = [];
  for (const k of list) {
    const needle = k.toLowerCase();
    // ASCII words need word boundaries ("pin" must not match "shopping"); Indic phrases are matched as-is.
    const ok = /^[\x20-\x7e]+$/.test(needle)
      ? new RegExp(`(^|[^a-z0-9])${needle.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^a-z0-9]|$)`).test(t)
      : t.includes(needle);
    if (ok) hits.push(k.trim());
  }
  return [...new Set(hits)];
}

function levenshtein(a, b) {
  const m = a.length, n = b.length;
  if (Math.abs(m - n) > 2) return 3;
  const d = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)]);
  for (let j = 1; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= n; j++)
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[m][n];
}

// Normalise common character tricks: 0→o, 1→l, rn→m, vv→w.
const deconfuse = (s) => s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/rn/g, 'm').replace(/vv/g, 'w');

function registrable(host) {
  const parts = host.split('.');
  const two = ['co.in', 'gov.in', 'org.in', 'net.in', 'ac.in', 'nic.in', 'co.uk', 'com.au'];
  const last2 = parts.slice(-2).join('.');
  return two.includes(last2) ? parts.slice(-3).join('.') : last2;
}

const isOfficial = (host) => OFFICIAL.some((o) => host === o || host.endsWith('.' + o));

export function extractUrls(text) {
  const re = /\b((?:https?:\/\/|www\.)[^\s<>"')\]]+|(?:[a-z0-9-]+\.)+(?:com|in|net|org|xyz|top|info|live|online|site|shop|click|ly|gl|co|me|io|app|tk|ml|ga|cf|gq|icu|buzz|sbi)(?:\/[^\s<>"')\]]*)?)/gi;
  return [...new Set((text.match(re) || []).map((u) => u.replace(/[.,;:!?]+$/, '')))];
}

export function analyzeUrl(raw) {
  const signals = [];
  let u;
  try { u = new URL(/^https?:\/\//i.test(raw) ? raw : 'http://' + raw); }
  catch { return [{ id: 'url_malformed', cat: 'links', w: 0.35, detail: raw }]; }
  const host = u.hostname.toLowerCase();
  const reg = registrable(host);
  const official = isOfficial(host);
  const add = (id, w, cat = 'links') => signals.push({ id, cat, w, detail: host });

  if (!/^https?:\/\//i.test(raw) || u.protocol === 'http:') { if (/^http:\/\//i.test(raw)) add('url_http', 0.15); }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[')) add('url_ip', 0.45);
  if (SHORTENERS.includes(host)) add('url_short', 0.3);
  if (host.includes('xn--')) add('url_punycode', 0.5);
  if (u.username || raw.split('?')[0].includes('@')) add('url_at', 0.45);
  if (RISKY_TLDS.includes(host.split('.').pop())) add('url_tld', 0.3);
  if (host.split('.').length > 4) add('url_subdomains', 0.2);
  if ((reg.match(/-/g) || []).length >= 2) add('url_hyphens', 0.2);
  if (/(login|verify|kyc|update|secure|account|reward|refund|claim|bonus|wallet)/.test(host + u.pathname.toLowerCase()) && !official)
    add('url_bait_words', 0.2);

  if (!official) {
    const label = deconfuse(reg.split('.')[0]);
    const lookalike = OFFICIAL.find((o) => {
      const ol = o.split('.')[0];
      return ol.length > 3 && label !== ol && levenshtein(label, ol) <= (ol.length > 6 ? 2 : 1);
    });
    const plainHost = deconfuse(host);
    const brandIn = BRANDS.find((b) => b.length > 2 && (plainHost.includes(b) || u.pathname.toLowerCase().includes('/' + b)));
    if (lookalike) signals.push({ id: 'url_lookalike', cat: 'links', w: 0.6, detail: `${host} ≈ ${lookalike}` });
    else if (brandIn) signals.push({ id: 'url_brand_misuse', cat: 'links', w: 0.45, detail: `${brandIn} → ${host}` });
    if (/gov|police|court|cbi|rbi|customs/.test(host) && !/\.(gov|nic)\.in$/.test(host)) add('url_fake_gov', 0.55);
  }
  if (DANGEROUS_EXT.test(u.pathname)) signals.push({ id: 'att_dangerous', cat: 'attachments', w: 0.6, detail: u.pathname.split('/').pop() });
  return signals;
}

function parseAuthResults(headers) {
  const h = headers.toLowerCase();
  const out = {};
  for (const mech of ['spf', 'dkim', 'dmarc']) {
    const m = h.match(new RegExp(`\\b${mech}=(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)`));
    if (m) out[mech] = m[1];
  }
  const replyTo = headers.match(/^reply-to:.*?([^\s<>"]+@[^\s<>"]+)/im);
  const returnPath = headers.match(/^return-path:.*?([^\s<>"]+@[^\s<>"]+)/im);
  return { ...out, replyTo: replyTo?.[1]?.toLowerCase(), returnPath: returnPath?.[1]?.toLowerCase() };
}

function contentSignals(text) {
  const s = [];
  const hit = (fam) => findAll(text, KW[fam]);
  const urg = hit('urgency'), cred = hit('credentials'), money = hit('money'), auth = hit('authority'),
    thr = hit('threat'), iso = hit('isolation'), app = hit('appLure'), gen = hit('generic');

  if (urg.length) s.push({ id: 'c_urgency', cat: 'content', w: Math.min(0.12 + 0.06 * urg.length, 0.3), detail: urg.join(', ') });
  if (cred.length) s.push({ id: 'c_credentials', cat: 'content', w: Math.min(0.25 + 0.08 * cred.length, 0.45), detail: cred.join(', ') });
  if (money.length) s.push({ id: 'c_money', cat: 'content', w: Math.min(0.2 + 0.07 * money.length, 0.4), detail: money.join(', ') });
  if (gen.length) s.push({ id: 'c_generic', cat: 'content', w: 0.1, detail: gen.join(', ') });
  if (app.length) {
    const remote = app.filter((a) => REMOTE_TOOLS.includes(a.toLowerCase()));
    s.push({ id: remote.length ? 'c_remote_tool' : 'c_app_lure', cat: 'apps', w: remote.length ? 0.55 : 0.35, detail: app.join(', ') });
  }
  // Digital arrest: an "officer" + a threat, worse with isolation demands (stay on video call, tell nobody).
  if (auth.length && thr.length) {
    s.push({ id: 'da_pattern', cat: 'arrest', w: 0.6, detail: [...auth, ...thr].join(', ') });
  } else if (auth.length || thr.length) {
    s.push({ id: 'da_partial', cat: 'arrest', w: 0.25, detail: [...auth, ...thr].join(', ') });
  }
  if (iso.length) s.push({ id: 'da_isolation', cat: 'arrest', w: (auth.length || thr.length) ? 0.6 : 0.35, detail: iso.join(', ') });

  const letters = text.replace(/[^A-Za-z]/g, '');
  if (letters.length > 30 && letters.replace(/[^A-Z]/g, '').length / letters.length > 0.5) s.push({ id: 'c_shouting', cat: 'content', w: 0.08 });
  if ((text.match(/!/g) || []).length >= 4) s.push({ id: 'c_exclaim', cat: 'content', w: 0.06 });
  return s;
}

function attachmentSignals(text) {
  const s = [];
  const files = text.match(/[\w\-. ]{1,60}\.(apk|exe|scr|bat|cmd|msi|js|vbs|jar|ps1|hta|lnk|iso|img|zip|rar|7z)\b/gi) || [];
  for (const f of new Set(files.map((x) => x.trim()))) {
    if (DANGEROUS_EXT.test(f)) s.push({ id: 'att_dangerous', cat: 'attachments', w: 0.6, detail: f });
    else s.push({ id: 'att_archive', cat: 'attachments', w: 0.15, detail: f });
  }
  if (/password[- ]protected|archive password|zip password/i.test(text)) s.push({ id: 'att_locked', cat: 'attachments', w: 0.35 });
  return s;
}

function linkSignals(text) {
  const out = [];
  for (const u of extractUrls(text).slice(0, 10)) out.push(...analyzeUrl(u));
  return out;
}

function finish(signals, trust = []) {
  // Keep the strongest instance of each signal id (with its detail) so repeated links don't inflate the score.
  const best = new Map();
  for (const s of signals) {
    const prev = best.get(s.id);
    if (!prev || s.w > prev.w) best.set(s.id, s);
  }
  const list = [...best.values()].sort((a, b) => b.w - a.w);
  let p = 1;
  for (const s of list) p *= 1 - s.w;
  let score = Math.round((1 - p) * 100);
  for (const t of trust) score = Math.max(0, score - t.bonus);
  return { score, level: levelFor(score), signals: list, trust };
}

// ---------- public analysers ----------

/** Email: fromName, fromAddress, subject, body, headers (optional raw headers). */
export function analyzeEmail({ fromName = '', fromAddress = '', subject = '', body = '', headers = '' } = {}) {
  const signals = [], trust = [];
  const addr = fromAddress.trim().toLowerCase();
  const domain = addr.includes('@') ? addr.split('@').pop() : '';
  const text = `${subject}\n${body}`;

  // 1. Authentication
  if (headers.trim()) {
    const a = parseAuthResults(headers);
    for (const mech of ['spf', 'dkim', 'dmarc']) {
      if (a[mech] === 'fail' || a[mech] === 'permerror') signals.push({ id: `auth_${mech}_fail`, cat: 'auth', w: mech === 'dmarc' ? 0.5 : 0.35 });
      else if (a[mech] === 'softfail' || a[mech] === 'none' || a[mech] === 'neutral') signals.push({ id: `auth_${mech}_weak`, cat: 'auth', w: 0.15 });
    }
    if (a.spf === 'pass' && a.dkim === 'pass' && a.dmarc === 'pass') trust.push({ id: 't_auth_pass', bonus: 10 });
    if (a.replyTo && domain && a.replyTo.split('@').pop() !== domain)
      signals.push({ id: 'id_replyto', cat: 'identity', w: 0.3, detail: a.replyTo });
    if (!a.spf && !a.dkim && !a.dmarc) signals.push({ id: 'auth_missing', cat: 'auth', w: 0.05 });
  }

  // 2. Identity
  if (domain) {
    const nameLc = fromName.toLowerCase();
    const brand = BRANDS.find((b) => b.length > 2 && new RegExp(`\\b${b}\\b`).test(nameLc));
    const official = isOfficial(domain);
    if (brand && FREE_MAIL.includes(domain)) signals.push({ id: 'id_freemail_brand', cat: 'identity', w: 0.55, detail: `${fromName} <${addr}>` });
    else if (brand && !official && !domain.includes(brand)) signals.push({ id: 'id_display_spoof', cat: 'identity', w: 0.45, detail: `${fromName} <${addr}>` });
    if (/\b(bank|police|government|govt|customs|court|tax|cbi|rbi)\b/.test(nameLc) && FREE_MAIL.includes(domain))
      signals.push({ id: 'id_freemail_brand', cat: 'identity', w: 0.55, detail: `${fromName} <${addr}>` });
    const urlish = analyzeUrl(domain).filter((s) => ['url_lookalike', 'url_tld', 'url_punycode', 'url_fake_gov', 'url_hyphens'].includes(s.id));
    for (const s of urlish) signals.push({ ...s, id: s.id.replace('url_', 'sender_'), cat: 'identity' });
    if (official && !brand) trust.push({ id: 't_known_sender', bonus: 5 });
  } else if (fromAddress.trim()) {
    signals.push({ id: 'id_bad_address', cat: 'identity', w: 0.2, detail: fromAddress });
  }

  signals.push(...linkSignals(text), ...attachmentSignals(text), ...contentSignals(text));
  return finish(signals, trust);
}

/** SMS / WhatsApp: sender (number or header like VM-HDFCBK-S), text. */
export function analyzeSms({ sender = '', text = '' } = {}) {
  const signals = [];
  const snd = sender.trim();
  const digits = snd.replace(/[^\d]/g, '');
  const claimsBrand = BRANDS.some((b) => new RegExp(`\\b${b}\\b`, 'i').test(text));
  if (snd) {
    if (/^\+/.test(snd) && !/^\+91/.test(snd)) signals.push({ id: 'sms_foreign', cat: 'identity', w: 0.35, detail: snd });
    if (digits.length >= 10 && claimsBrand) signals.push({ id: 'sms_personal_brand', cat: 'identity', w: 0.45, detail: snd });
    else if (digits.length >= 10) signals.push({ id: 'sms_personal', cat: 'identity', w: 0.1, detail: snd });
    if (/^[A-Z]{2}-[A-Z0-9]{6}(-[STPG])?$/i.test(snd)) signals.push({ id: 'sms_header_ok', cat: 'identity', w: 0 });
  }
  signals.push(...linkSignals(text), ...attachmentSignals(text), ...contentSignals(text));
  const trust = signals.some((s) => s.id === 'sms_header_ok') ? [{ id: 't_header', bonus: 5 }] : [];
  return finish(signals.filter((s) => s.w > 0), trust);
}

/** A single link. */
export function analyzeLink({ url = '' } = {}) {
  const u = url.trim();
  if (!u) return finish([]);
  const sig = analyzeUrl(u);
  const host = (() => { try { return new URL(/^https?:\/\//i.test(u) ? u : 'http://' + u).hostname; } catch { return ''; } })();
  const trust = host && isOfficial(host) && sig.length === 0 ? [{ id: 't_official_domain', bonus: 0 }] : [];
  return finish(sig, trust);
}

/** Android app check. */
export function analyzeApp({ name = '', source = 'store', permissions = [], callerAsked = false, downloads = 'unknown' } = {}) {
  const s = [];
  const n = name.toLowerCase();
  const srcW = { store: 0, website: 0.3, link: 0.45, apk: 0.55 }[source] ?? 0.2;
  if (srcW) s.push({ id: `app_src_${source}`, cat: 'apps', w: srcW });
  const P = {
    sms: 0.35, accessibility: 0.5, overlay: 0.35, admin: 0.45, screen: 0.35, unknown: 0.4,
    notifications: 0.25, contacts: 0.15, calls: 0.2,
  };
  for (const p of permissions) if (P[p]) s.push({ id: `perm_${p}`, cat: 'apps', w: P[p] });
  if (permissions.includes('sms') && permissions.includes('accessibility')) s.push({ id: 'perm_combo', cat: 'apps', w: 0.5 });
  if (REMOTE_TOOLS.some((t) => n.includes(t))) s.push({ id: 'app_remote', cat: 'apps', w: callerAsked ? 0.7 : 0.25, detail: name });
  if (/\.apk\b/.test(n)) s.push({ id: 'att_dangerous', cat: 'attachments', w: 0.5, detail: name });
  if (/(kyc|rto|challan|e-?challan|pm ?kisan|electricity|bill|wedding|invitation|customs|parcel|refund|reward|aadhaar|loan|income ?tax|bank ?update)/.test(n))
    s.push({ id: 'app_lure_name', cat: 'apps', w: 0.4, detail: name });
  const brand = BRANDS.find((b) => b.length > 2 && n.includes(b));
  if (brand && source !== 'store') s.push({ id: 'app_fake_brand', cat: 'apps', w: 0.5, detail: brand });
  if (callerAsked) s.push({ id: 'app_caller', cat: 'arrest', w: 0.55 });
  if (downloads === 'few' && source === 'store') s.push({ id: 'app_few_downloads', cat: 'apps', w: 0.15 });
  const trust = source === 'store' && downloads === 'many' ? [{ id: 't_popular_store', bonus: 8 }] : [];
  return finish(s, trust);
}
