# CLICKWISE

A cyber safety platform for **phishing**, **digital arrest scams** and **malicious apps**. It works in English, हिन्दी and ಕನ್ನಡ.

## Run it

Requires Node.js 22.13 or newer. There are no npm packages to install.

```powershell
cd clickwise
npm start            # http://localhost:8080   (set $env:PORT to change)
npm test             # detector + API tests
```

Accounts are stored in `data/clickwise.db` (SQLite), which is created on first run.

## Screens

| # | Screen | What it does |
|---|--------|--------------|
| 01 | Intro | Hero with a 3D phone scene that follows the mouse |
| 02 | Sign in / Sign up | Real accounts: scrypt password hashes, HttpOnly session cookie |
| 03 | Scan | Email, SMS/WhatsApp, link and app checks, with a 0–100 risk meter |
| 04 | Play & learn | Level map with hearts, stars, combos, XP and a daily streak, plus a searchable Q&A |
| 05 | Helplines | 1930, 112, cybercrime.gov.in, Sanchar Saathi (Chakshu), CERT-In, RBI, and link checkers |
| 06 | Awareness | 3D flip cards for the three threats, how a digital arrest scam unfolds, golden rules |

## How the scam meter works

`public/js/detector.js` checks messages in layers, the same way an inbox provider such as Gmail screens mail:

1. **Sender authentication**: SPF / DKIM / DMARC results parsed from pasted headers.
2. **Sender identity**: brand names on free mailboxes, display-name spoofing, Reply-To mismatch, look-alike domains.
3. **Links**: raw IPs, shorteners, punycode, `@` tricks, risky TLDs, brand look-alikes (edit distance plus 0→o / 1→l normalisation), fake government sites.
4. **Attachments**: APK/EXE/scripts and password-protected archives.
5. **Content**: urgency, OTP/KYC requests, money bait, in English, Hindi and Kannada.
6. **Digital arrest pattern**: a fake authority plus a threat plus isolation ("stay on video call, tell no one").
7. **App risk**: install source, dangerous permissions (SMS + Accessibility combo), remote-control tools, lure names.

Each signal has a weight *w*. The score is `100 × (1 − Π(1 − w))`, which grows with more evidence but never passes 100.
Bands: 0–19 safe · 20–39 low · 40–59 suspicious · 60–79 high · 80–100 scam alert.

The detector is rule-based and runs in the browser. It cannot query live blocklists, so the helplines screen links to Google Safe Browsing and VirusTotal for that.

## API

| Method | Path | Auth |
|--------|------|------|
| POST | `/api/register` `{name,email,password,lang}` | – |
| POST | `/api/login` `{email,password}` | – |
| POST | `/api/logout` | – |
| GET | `/api/me` | – |
| POST | `/api/lang` `{lang}` | ✔ |
| GET / PUT | `/api/progress` | ✔ |
| GET / POST | `/api/scans` | ✔ |

Non-GET calls must send the header `X-Clickwise: 1`, which works as a simple CSRF guard. Failed logins are rate-limited to 8 per 15 minutes per IP + email.
