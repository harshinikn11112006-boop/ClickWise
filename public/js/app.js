import { STRINGS } from './i18n.js';
import { LEVELS, FAQ, THREATS, TIMELINE, RULES, HELPLINES, SAMPLES } from './data.js';
import { analyzeEmail, analyzeSms, analyzeLink, analyzeApp } from './detector.js';

// ---------- state & helpers ----------
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const state = {
  lang: localStorage.getItem('cw_lang') || 'en',
  user: null,
  progress: loadGuestProgress(),
  kind: 'email',
  lastResult: null,
};

function t(key, vars = {}) {
  const v = STRINGS[state.lang]?.[key] ?? STRINGS.en[key] ?? key;
  return typeof v === 'string' ? v.replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? '') : v;
}
const L = (o) => (o && (o[state.lang] ?? o.en)) ?? '';

/** Tiny element builder; children are strings (as text) or nodes. Never uses innerHTML for data. */
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c.nodeType ? c : document.createTextNode(String(c)));
  return el;
}

async function api(method, path, body) {
  let res;
  try {
    res = await fetch(path, {
      method, credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-Clickwise': '1' },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch { throw new Error('network'); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'generic');
  return data;
}

let toastTimer;
function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.classList.add('on');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('on'), 3200);
}
const errText = (e) => { const k = `err.${e.message}`; return STRINGS.en[k] ? t(k) : t('err.generic'); };

// ---------- i18n ----------
function applyI18n() {
  document.documentElement.lang = state.lang;
  $$('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
  $$('[data-i18n-ph]').forEach((el) => { el.placeholder = t(el.dataset.i18nPh); });
  $$('.lang button').forEach((b) => b.classList.toggle('on', b.dataset.lang === state.lang));
  renderAuthMode();
  renderUser();
  renderPerms();
  renderMap();
  renderFaq();
  renderLeaderboard();
  renderHelp();
  renderAware();
  renderRecent();
  if (state.lastResult) renderResult(state.lastResult, false);
  if (player.level != null) renderQuestion();
}

$$('.lang button').forEach((b) => b.addEventListener('click', () => {
  state.lang = b.dataset.lang;
  localStorage.setItem('cw_lang', state.lang);
  applyI18n();
  if (state.user) api('POST', '/api/lang', { lang: state.lang }).catch(() => {});
}));

// ---------- theme ----------
const themeBtn = $('#themeBtn');
const currentTheme = () => document.documentElement.dataset.theme || 'light';
function syncThemeBtn() {
  const dark = currentTheme() === 'dark';
  themeBtn.setAttribute('aria-pressed', String(dark));
  themeBtn.title = dark ? 'Light mode' : 'Dark mode';
}
function applyTheme(theme, origin) {
  const swap = () => { document.documentElement.dataset.theme = theme; syncThemeBtn(); };
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (!document.startViewTransition || reduce || !origin) { swap(); return; }
  // Circular reveal growing out of the toggle button.
  const r = origin.getBoundingClientRect();
  const x = r.left + r.width / 2, y = r.top + r.height / 2;
  const end = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
  document.startViewTransition(swap).ready.then(() => {
    document.documentElement.animate(
      { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${end}px at ${x}px ${y}px)`] },
      { duration: 650, easing: 'cubic-bezier(.2,.8,.2,1)', pseudoElement: '::view-transition-new(root)' });
  });
}
themeBtn.addEventListener('click', () => {
  const next = currentTheme() === 'dark' ? 'light' : 'dark';
  localStorage.setItem('cw_theme', next);
  applyTheme(next, themeBtn);
});
// Follow the OS setting until the user picks a theme themselves.
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', (e) => {
  if (!localStorage.getItem('cw_theme')) applyTheme(e.matches ? 'dark' : 'light');
});
syncThemeBtn();

// ---------- router ----------
const SCREENS = ['intro', 'signin', 'scan', 'quiz', 'help', 'aware'];
function route() {
  let id = location.hash.slice(1);
  if (!SCREENS.includes(id)) id = 'intro';
  if (id === 'signin' && state.user) id = 'scan';
  $$('.screen').forEach((s) => s.classList.toggle('on', s.id === id));
  document.body.dataset.screen = id; // picks the background image (waves on intro, glow elsewhere)
  $$('.rail a').forEach((a) => a.classList.toggle('on', a.getAttribute('href') === '#' + id));
  window.scrollTo({ top: 0 });
  if (id === 'quiz') { requestAnimationFrame(drawMapPath); loadLeaderboard(); }
}
window.addEventListener('hashchange', route);

// ---------- 3D tilt ----------
const scene = $('#heroScene .scene-inner');
document.addEventListener('pointermove', (e) => {
  const x = e.clientX / innerWidth - 0.5, y = e.clientY / innerHeight - 0.5;
  if (scene) { scene.style.setProperty('--ry', `${-18 + x * 26}deg`); scene.style.setProperty('--rx', `${8 - y * 16}deg`); }
});
$$('.tilt').forEach((el) => {
  el.addEventListener('pointermove', (e) => {
    const r = el.getBoundingClientRect();
    el.style.setProperty('--ty', `${((e.clientX - r.left) / r.width - 0.5) * 8}deg`);
    el.style.setProperty('--tx', `${-((e.clientY - r.top) / r.height - 0.5) * 8}deg`);
  });
  el.addEventListener('pointerleave', () => { el.style.setProperty('--tx', '0deg'); el.style.setProperty('--ty', '0deg'); });
});

// ---------- auth ----------
let authMode = 'in';
function renderAuthMode() {
  $$('#signin .seg button').forEach((b) => b.classList.toggle('on', b.dataset.mode === authMode));
  $('#authTitle').textContent = t(authMode === 'in' ? 'auth.title.in' : 'auth.title.up');
  $('#authSubmit').textContent = t(authMode === 'in' ? 'auth.submit.in' : 'auth.submit.up');
  $('#nameField').hidden = authMode === 'in';
  $('#authForm [name=password]').autocomplete = authMode === 'in' ? 'current-password' : 'new-password';
}
$$('#signin .seg button').forEach((b) => b.addEventListener('click', () => {
  authMode = b.dataset.mode; $('#authError').textContent = ''; renderAuthMode();
}));

$('#authForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  const body = { email: f.get('email'), password: f.get('password') };
  if (authMode === 'up') Object.assign(body, { name: f.get('name'), lang: state.lang });
  const btn = $('#authSubmit');
  btn.disabled = true; $('#authError').textContent = '';
  try {
    const { user } = await api('POST', authMode === 'in' ? '/api/login' : '/api/register', body);
    e.target.reset();
    await onSignedIn(user, authMode === 'up');
    location.hash = '#scan';
  } catch (err) {
    if (err.message === 'no_account') {
      // Unregistered email: switch to sign-up, keep what they typed, focus the name field.
      authMode = 'up'; renderAuthMode();
      $('#authError').textContent = t('err.no_account');
      $('#authForm [name=name]').focus();
    } else {
      $('#authError').textContent = errText(err);
    }
  } finally { btn.disabled = false; }
});

async function onSignedIn(user, isNew) {
  state.user = user;
  if (!isNew && user.lang && user.lang !== state.lang) { state.lang = user.lang; localStorage.setItem('cw_lang', state.lang); }
  try {
    const { progress } = await api('GET', '/api/progress');
    if (progress) state.progress = mergeProgress(progress, state.progress);
    else state.progress = mergeProgress(blankProgress(), state.progress);
    await saveProgress();
  } catch { /* keep local */ }
  applyI18n();
  route();
}

$('#logoutBtn').addEventListener('click', async () => {
  await api('POST', '/api/logout').catch(() => {});
  state.user = null;
  state.progress = loadGuestProgress();
  applyI18n();
  location.hash = '#intro';
});

function renderUser() {
  const u = state.user;
  $('#userChip').hidden = !u;
  $('.rail a[href="#signin"]').hidden = !!u;
  if (u) {
    $('#userAvatar').textContent = (u.name || '?').trim().charAt(0).toUpperCase();
    $('#userHello').textContent = t('auth.hello', { name: u.name.split(' ')[0] });
  }
  $('#saveNote').hidden = !!u;
  $('#recentCard').hidden = !u;
}

// ---------- scanner ----------
const PERMS = ['sms', 'accessibility', 'overlay', 'admin', 'screen', 'unknown', 'notifications', 'contacts', 'calls'];
function renderPerms() {
  const box = $('#permChips');
  const checked = new Set($$('input', box).filter((i) => i.checked).map((i) => i.value));
  box.replaceChildren(...PERMS.map((p) => h('label', { class: 'chip' },
    h('input', { type: 'checkbox', name: 'perm', value: p, checked: checked.has(p) }), h('span', {}, t(`perm.${p}`)))));
}

$$('#scanTabs button').forEach((b) => b.addEventListener('click', () => {
  state.kind = b.dataset.kind;
  $$('#scanTabs button').forEach((x) => x.classList.toggle('on', x === b));
  $$('.pane').forEach((p) => { p.hidden = p.dataset.pane !== state.kind; });
}));

$('#sampleBtn').addEventListener('click', () => {
  const f = $('#scanForm');
  const s = SAMPLES[state.kind];
  if (state.kind === 'app') {
    f.appName.value = s.name; f.source.value = s.source; f.downloads.value = s.downloads; f.callerAsked.checked = s.callerAsked;
    $$('#permChips input').forEach((i) => { i.checked = s.permissions.includes(i.value); });
  } else {
    for (const [k, v] of Object.entries(s)) if (f[k]) f[k].value = v;
    if (state.kind === 'email') f.querySelector('details').open = true;
  }
});

$('#scanForm').addEventListener('reset', () => {
  state.lastResult = null;
  setTimeout(() => { setMeter(null); $('#banner').hidden = true; $('#advice').textContent = ''; $('#signalList').replaceChildren(); });
});

$('#scanForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const f = e.target;
  let r, summary;
  switch (state.kind) {
    case 'email':
      r = analyzeEmail({ fromName: f.fromName.value, fromAddress: f.fromAddress.value, subject: f.subject.value, body: f.body.value, headers: f.headers.value });
      summary = f.subject.value || f.fromAddress.value || f.body.value; break;
    case 'sms':
      r = analyzeSms({ sender: f.sender.value, text: f.text.value });
      summary = f.text.value || f.sender.value; break;
    case 'url':
      r = analyzeLink({ url: f.url.value });
      summary = f.url.value; break;
    case 'app':
      r = analyzeApp({
        name: f.appName.value, source: f.source.value, downloads: f.downloads.value, callerAsked: f.callerAsked.checked,
        permissions: $$('#permChips input').filter((i) => i.checked).map((i) => i.value),
      });
      summary = f.appName.value || t(`src.${f.source.value}`); break;
  }
  state.lastResult = r;
  renderResult(r, true);
  if (state.user) {
    api('POST', '/api/scans', { kind: state.kind, score: r.score, level: r.level, summary: summary.trim().slice(0, 120) || '-' })
      .then(renderRecent).catch(() => {});
  }
  if (innerWidth < 1080) $('#scanResult').scrollIntoView({ behavior: 'smooth', block: 'start' });
});

// Gauge: semicircle radius 120 → arc length π·120 ≈ 377.
(function buildTicks() {
  const g = $('#ticks');
  const ns = 'http://www.w3.org/2000/svg';
  for (let v = 0; v <= 100; v += 10) {
    const a = Math.PI * (1 - v / 100);
    const x1 = 150 + Math.cos(a) * 100, y1 = 160 - Math.sin(a) * 100;
    const x2 = 150 + Math.cos(a) * (v % 20 ? 94 : 90), y2 = 160 - Math.sin(a) * (v % 20 ? 94 : 90);
    const line = document.createElementNS(ns, 'line');
    line.setAttribute('x1', x1); line.setAttribute('y1', y1); line.setAttribute('x2', x2); line.setAttribute('y2', y2);
    g.append(line);
    if (v % 20 === 0) {
      const tx = document.createElementNS(ns, 'text');
      tx.setAttribute('x', 150 + Math.cos(a) * 78); tx.setAttribute('y', 164 - Math.sin(a) * 78);
      tx.textContent = v; g.append(tx);
    }
  }
})();

let countRaf;
function setMeter(score, animate = true) {
  const pill = $('#levelPill');
  if (score == null) {
    $('#arcFill').style.strokeDashoffset = 377;
    $('#needle').style.transform = 'rotate(-90deg)';
    $('#scoreNum').textContent = '--';
    pill.removeAttribute('data-level');
    pill.textContent = t('scan.empty');
    return;
  }
  $('#arcFill').style.strokeDashoffset = 377 * (1 - score / 100);
  $('#needle').style.transform = `rotate(${-90 + 180 * score / 100}deg)`;
  cancelAnimationFrame(countRaf);
  const el = $('#scoreNum');
  if (!animate) { el.textContent = score; return; }
  const start = performance.now();
  const step = (now) => {
    const p = Math.min(1, (now - start) / 1400);
    el.textContent = Math.round(score * (1 - Math.pow(1 - p, 3)));
    if (p < 1) countRaf = requestAnimationFrame(step);
  };
  countRaf = requestAnimationFrame(step);
}

const CAT_ORDER = ['arrest', 'auth', 'identity', 'links', 'attachments', 'apps', 'content'];
function renderResult(r, animate) {
  setMeter(r.score, animate);
  const pill = $('#levelPill');
  pill.dataset.level = r.level;
  pill.textContent = t(`lvl.${r.level}`);

  const banner = $('#banner');
  banner.hidden = !['medium', 'high', 'critical'].includes(r.level);
  banner.dataset.level = r.level;
  banner.textContent = banner.hidden ? '' : t(`banner.${r.level}`);
  $('#advice').textContent = t(`adv.${r.level}`);

  const list = $('#signalList');
  const groups = [];
  if (r.signals.length) {
    groups.push(h('h3', {}, t('scan.signals')));
    for (const cat of CAT_ORDER) {
      const items = r.signals.filter((s) => s.cat === cat);
      if (!items.length) continue;
      groups.push(h('div', { class: 'sig-group' }, h('h4', {}, t(`cat.${cat}`)),
        items.map((s, i) => h('div', { class: `sig${s.w >= 0.45 ? ' hot' : ''}`, style: `animation-delay:${i * 60}ms` },
          h('b', {}, t(`sig.${s.id}`)), h('span', { class: 'w' }, `+${Math.round(s.w * 100)}`),
          s.detail ? h('small', {}, s.detail) : null))));
    }
  } else {
    groups.push(h('p', { class: 'muted' }, t('scan.nosignals')));
  }
  if (r.trust.length) {
    groups.push(h('div', { class: 'sig-group' }, h('h4', {}, t('scan.trust')),
      r.trust.map((s) => h('div', { class: 'sig good' }, h('b', {}, t(`sig.${s.id}`)), s.bonus ? h('span', { class: 'w' }, `−${s.bonus}`) : null))));
  }
  list.replaceChildren(...groups);
}

const LEVEL_COLOR = { safe: 'var(--safe)', low: 'var(--low)', medium: 'var(--medium)', high: 'var(--high)', critical: 'var(--critical)' };
async function renderRecent() {
  if (!state.user) return;
  try {
    const { scans, total, dangerous } = await api('GET', '/api/scans');
    $('#recentStats').textContent = t('scan.stats', { total, dangerous });
    const fmt = new Intl.DateTimeFormat(state.lang === 'en' ? 'en-IN' : state.lang + '-IN', { dateStyle: 'medium', timeStyle: 'short' });
    $('#recentList').replaceChildren(...(scans.length ? scans.map((s) => h('li', {},
      h('span', { class: 'rs', style: `background:${LEVEL_COLOR[s.level]}` }, s.score),
      h('div', { class: 'rt' }, h('b', {}, t(`lvl.${s.level}`)), h('span', {}, `${t(`scan.tab.${s.kind}`)} · ${s.summary}`), h('span', {}, fmt.format(s.created_at)))))
      : [h('li', { class: 'muted' }, t('scan.norecent'))]));
  } catch { /* signed out elsewhere */ }
}

// ---------- progress ----------
function blankProgress() { return { stars: {}, xp: 0, streak: 0, best: 0, lastDay: null }; }
function loadGuestProgress() {
  try { return { ...blankProgress(), ...JSON.parse(localStorage.getItem('cw_guest_progress') || '{}') }; }
  catch { return blankProgress(); }
}
function mergeProgress(a, b) {
  const stars = { ...a.stars };
  for (const [k, v] of Object.entries(b.stars || {})) stars[k] = Math.max(stars[k] || 0, v);
  const newer = (a.lastDay || '') >= (b.lastDay || '') ? a : b;
  return { stars, xp: Math.max(a.xp, b.xp), streak: newer.streak, best: Math.max(a.best, b.best), lastDay: newer.lastDay };
}
async function saveProgress() {
  if (state.user) {
    const { progress } = await api('PUT', '/api/progress', { progress: state.progress });
    state.progress = progress;
    localStorage.removeItem('cw_guest_progress');
  } else {
    localStorage.setItem('cw_guest_progress', JSON.stringify(state.progress));
  }
}
const dayKey = (d = new Date()) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
function liveStreak(p) {
  // A streak survives if you played today or yesterday.
  if (!p.lastDay) return 0;
  const y = new Date(); y.setDate(y.getDate() - 1);
  return p.lastDay === dayKey() || p.lastDay === dayKey(y) ? p.streak : 0;
}
function bumpStreak(p) {
  const today = dayKey();
  if (p.lastDay === today) return;
  const y = new Date(); y.setDate(y.getDate() - 1);
  p.streak = p.lastDay === dayKey(y) ? p.streak + 1 : 1;
  p.best = Math.max(p.best, p.streak);
  p.lastDay = today;
}

// ---------- quiz map ----------
function renderMap() {
  const p = state.progress;
  const totalStars = Object.values(p.stars).reduce((a, b) => a + b, 0);
  $('#hudStreak').textContent = liveStreak(p);
  $('#hudBest').textContent = t('quiz.best', { n: p.best });
  $('#hudStars').textContent = `${totalStars}/${LEVELS.length * 3}`;
  $('#hudXp').textContent = p.xp;

  const firstOpen = LEVELS.findIndex((_, i) => !p.stars[i]);
  $('#levelMap').replaceChildren(...LEVELS.map((lv, i) => {
    const stars = p.stars[i] || 0;
    const unlocked = i === 0 || p.stars[i - 1] > 0;
    return h('li', {},
      h('button', {
        class: `node${stars ? ' done' : ''}${i === firstOpen ? ' current' : ''}`, disabled: !unlocked,
        title: unlocked ? L(lv.theme) : t('quiz.locked'), 'aria-label': `${t('quiz.level', { n: i + 1 })}: ${L(lv.theme)}`,
        onclick: () => openLevel(i),
      }, unlocked ? lv.icon : '🔒'),
      h('div', { class: 'node-info' }, h('b', {}, t('quiz.level', { n: i + 1 })), h('span', {}, L(lv.theme)),
        h('div', { class: 'node-stars' }, [0, 1, 2].map((s) => h('span', { class: s < stars ? '' : 'off' }, '★')))));
  }));
  requestAnimationFrame(drawMapPath);
}

function drawMapPath() {
  const svg = $('#mapPath'), card = $('.map-card');
  if (!card.offsetParent) return;
  const cr = card.getBoundingClientRect();
  const pts = $$('.node', card).map((n) => { const r = n.getBoundingClientRect(); return [r.left - cr.left + r.width / 2, r.top - cr.top + r.height / 2]; });
  svg.setAttribute('viewBox', `0 0 ${cr.width} ${cr.height}`);
  svg.style.inset = '0'; svg.style.width = cr.width + 'px'; svg.style.height = cr.height + 'px';
  if (pts.length < 2) return;
  let d = `M${pts[0][0]} ${pts[0][1]}`;
  for (let i = 1; i < pts.length; i++) {
    const [x0, y0] = pts[i - 1], [x1, y1] = pts[i], my = (y0 + y1) / 2;
    d += ` C${x0} ${my} ${x1} ${my} ${x1} ${y1}`;
  }
  const ns = 'http://www.w3.org/2000/svg';
  const a = document.createElementNS(ns, 'path'); a.setAttribute('d', d);
  const b = document.createElementNS(ns, 'path'); b.setAttribute('d', d); b.setAttribute('class', 'dash');
  svg.replaceChildren(a, b);
}
window.addEventListener('resize', () => requestAnimationFrame(drawMapPath));

// ---------- level player ----------
const player = { level: null, qi: 0, hearts: 3, mistakes: 0, combo: 0, answered: null, xp: 0, done: false };

function openLevel(i) {
  Object.assign(player, { level: i, qi: 0, hearts: 3, mistakes: 0, combo: 0, answered: null, xp: 0, done: false });
  $('#player').hidden = false;
  renderQuestion();
}
function closePlayer() { player.level = null; $('#player').hidden = true; renderMap(); }
$('#playerClose').addEventListener('click', closePlayer);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('#player').hidden) closePlayer(); });

function renderHearts() {
  $('#hearts').replaceChildren(...[0, 1, 2].map((i) => h('span', { class: i < player.hearts ? '' : 'lost' }, '❤️')));
}

function renderQuestion() {
  const lv = LEVELS[player.level];
  renderHearts();
  const n = lv.qs.length;
  $('#progressBar').style.width = `${((player.qi + (player.answered != null ? 1 : 0)) / n) * 100}%`;
  if (player.done) return renderEnd();
  const q = lv.qs[player.qi];
  const body = [
    h('div', { class: 'q-meta' }, `${lv.icon} ${L(lv.theme)} · ${t('quiz.q', { i: player.qi + 1, n })}`),
    h('p', { class: 'q-text' }, L(q.q)),
    h('div', { class: 'opts' }, q.o.map((o, i) => {
      let cls = 'opt';
      if (player.answered != null) {
        if (i === q.a) cls += ' right';
        else if (i === player.answered) cls += ' wrong';
      }
      return h('button', { class: cls, disabled: player.answered != null, onclick: () => answer(i) }, L(o));
    })),
  ];
  if (player.answered != null) {
    const ok = player.answered === q.a;
    body.push(h('div', { class: 'explain' }, h('b', {}, t(ok ? 'quiz.correct' : 'quiz.wrong')), L(q.x)));
    const last = player.qi === n - 1 || player.hearts === 0;
    body.push(h('div', { class: 'player-foot' }, h('button', { class: 'btn btn-ink', onclick: next }, t(last ? 'quiz.finish' : 'quiz.next'))));
  }
  $('#playerBody').replaceChildren(...body);
}

function answer(i) {
  const q = LEVELS[player.level].qs[player.qi];
  player.answered = i;
  if (i === q.a) {
    player.combo++;
    player.xp += 10 + (player.combo - 1) * 5;
    if (player.combo >= 2) showCombo(t('quiz.combo')[Math.min(player.combo - 2, 3)]);
  } else {
    player.combo = 0; player.mistakes++; player.hearts--;
  }
  renderQuestion();
  $('.player-foot .btn')?.focus();
}

function next() {
  const n = LEVELS[player.level].qs.length;
  if (player.hearts === 0 || player.qi === n - 1) { player.done = true; finishLevel(); }
  else { player.qi++; player.answered = null; }
  renderQuestion();
}

function finishLevel() {
  player.won = player.hearts > 0;
  player.stars = player.won ? Math.max(1, 3 - player.mistakes) : 0;
  const p = state.progress;
  if (player.won) {
    player.xp += player.stars * 10;
    p.stars[player.level] = Math.max(p.stars[player.level] || 0, player.stars);
    bumpStreak(p);
    confetti();
  }
  p.xp += player.xp;
  saveProgress().then(refreshRankAfterLevel).catch(() => toast(t('err.network')));
}

function renderEnd() {
  const won = player.won;
  $('#progressBar').style.width = '100%';
  const btns = [h('button', { class: 'btn btn-ghost', onclick: () => openLevel(player.level) }, t('quiz.retry'))];
  if (won && player.level < LEVELS.length - 1) btns.push(h('button', { class: 'btn btn-ink', onclick: () => openLevel(player.level + 1) }, `${t('quiz.level', { n: player.level + 2 })} →`));
  btns.push(h('button', { class: 'btn btn-text', onclick: closePlayer }, t('quiz.map')));
  $('#playerBody').replaceChildren(h('div', { class: 'result' },
    h('div', { class: 'big-stars' }, [0, 1, 2].map((s) => h('span', { class: s < player.stars ? '' : 'off' }, '⭐'))),
    h('h3', {}, t(won ? 'quiz.done' : 'quiz.fail')),
    h('p', { class: 'muted' }, won ? `${t('quiz.earned', { xp: player.xp })} · 🔥 ${liveStreak(state.progress)} ${t('quiz.streak')}` : t('quiz.failsub')),
    h('div', { class: 'btn-row' }, btns)));
}

function showCombo(word) {
  const el = $('#combo');
  el.textContent = word;
  el.classList.remove('on'); void el.offsetWidth; el.classList.add('on');
}

// ---------- leaderboard ----------
const lb = { period: 'week', data: null };
$$('.lb-seg button').forEach((b) => b.addEventListener('click', () => {
  lb.period = b.dataset.period;
  $$('.lb-seg button').forEach((x) => x.classList.toggle('on', x === b));
  loadLeaderboard();
}));

async function loadLeaderboard() {
  try { lb.data = await api('GET', `/api/leaderboard?period=${lb.period}`); }
  catch { lb.data = null; }
  renderLeaderboard();
  return lb.data;
}

const avatarHue = (s) => [...s].reduce((a, c) => a + c.charCodeAt(0), 0) % 5;
function lbAvatar(e, cls = '') {
  return h('span', { class: `lb-av av-${avatarHue(e.name)} ${cls}` }, e.initial);
}
function lbName(e) { return e.me ? `${e.name} · ${t('lb.you')}` : e.name; }

function renderLeaderboard() {
  const d = lb.data;
  if (d?.period === 'week' && d.resetsAt) {
    const ms = Math.max(0, d.resetsAt - Date.now());
    $('#lbSub').textContent = t('lb.resets', { d: Math.floor(ms / 86_400_000), h: Math.floor((ms % 86_400_000) / 3_600_000) });
  } else {
    $('#lbSub').textContent = t('lb.allsub');
  }
  const top = d?.top ?? [];
  if (!top.length) {
    $('#podium').replaceChildren(h('p', { class: 'muted lb-empty' }, t('lb.empty')));
    $('#lbList').replaceChildren();
  } else {
    // Podium order: 2nd, 1st, 3rd, so the winner stands in the middle.
    const podium = [top[1], top[0], top[2]].filter(Boolean).map((e) => h('div', { class: `pod pod-${e.rank}${e.me ? ' me' : ''}` },
      e.rank === 1 ? h('span', { class: 'crown', 'aria-hidden': 'true' }, '👑') : null,
      lbAvatar(e, 'lb-av-lg'),
      h('b', { class: 'pod-name' }, lbName(e)),
      h('span', { class: 'pod-xp' }, `${e.xp} XP`),
      h('div', { class: 'pod-block' }, h('span', {}, e.rank))));
    $('#podium').replaceChildren(...podium);
    $('#lbList').replaceChildren(...top.slice(3).map((e) => lbRow(e)));
  }
  const meBox = $('#lbMe');
  meBox.hidden = false;
  if (!state.user) {
    meBox.replaceChildren(h('a', { href: '#signin', class: 'lb-join' }, t('lb.join')));
  } else if (d?.me?.rank && d.me.rank > 10) {
    meBox.replaceChildren(lbRow({ rank: d.me.rank, name: state.user.name.split(' ')[0], initial: state.user.name[0].toUpperCase(), xp: d.me.xp, me: true }));
  } else if (d?.me && !d.me.rank) {
    meBox.replaceChildren(h('p', { class: 'muted' }, t('lb.unranked')));
  } else {
    meBox.hidden = true; // already visible in the top 10
  }
}

function lbRow(e) {
  return h('li', { class: `lb-row${e.me ? ' me' : ''}` },
    h('span', { class: 'lb-rank' }, `#${e.rank}`),
    lbAvatar(e),
    h('span', { class: 'lb-name' }, lbName(e)),
    e.streak ? h('span', { class: 'lb-meta', title: t('quiz.streak') }, `🔥${e.streak}`) : null,
    e.stars != null ? h('span', { class: 'lb-meta', title: t('quiz.stars') }, `⭐${e.stars}`) : null,
    h('b', { class: 'lb-xp' }, `${e.xp} XP`));
}

// After a level: refresh the board and celebrate if the player moved up.
async function refreshRankAfterLevel() {
  if (!state.user) return;
  const before = lb.data?.period === lb.period ? lb.data?.me?.rank : null;
  await loadLeaderboard();
  const after = lb.data?.me?.rank;
  if (after && (!before || after < before)) toast(t('lb.climb', { n: after }));
}

// ---------- Q&A ----------
$('#qaSearch').addEventListener('input', renderFaq);
function highlight(text, terms) {
  if (!terms.length) return [text];
  const re = new RegExp(`(${terms.map((x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'gi');
  return text.split(re).map((part, i) => (i % 2 ? h('mark', {}, part) : part));
}
function renderFaq() {
  const qv = $('#qaSearch').value.trim().toLowerCase();
  const terms = qv.split(/\s+/).filter((w) => w.length > 1);
  const scored = FAQ.map((f) => {
    const hay = `${L(f.q)} ${L(f.a)} ${f.q.en} ${f.a.en}`.toLowerCase();
    return { f, score: terms.reduce((s, w) => s + (hay.includes(w) ? 1 : 0), 0) };
  }).filter((x) => !terms.length || x.score > 0).sort((a, b) => b.score - a.score);
  $('#faqList').replaceChildren(...(scored.length
    ? scored.map(({ f }, i) => h('details', { open: terms.length > 0 && i === 0 }, h('summary', {}, highlight(L(f.q), terms)), h('p', {}, highlight(L(f.a), terms))))
    : [h('p', { class: 'muted' }, t('qa.none'))]));
}

// ---------- helplines ----------
function renderHelp() {
  $('#helpGrid').replaceChildren(...HELPLINES.map((x) => h('a', {
    class: `card help-card tilt-lite ${x.kind}${x.hot ? ' hot' : ''}`, href: x.href,
    ...(x.kind === 'web' ? { target: '_blank', rel: 'noopener noreferrer' } : {}),
  }, h('span', { class: 'big' }, x.big), h('span', { class: 'name' }, L(x.name)), h('span', { class: 'muted' }, L(x.desc)),
    h('span', { class: 'go' }, t(x.kind === 'call' ? 'help.call' : 'help.visit')))));
}

// ---------- awareness ----------
const ART = {
  hook: '<svg viewBox="0 0 120 120"><circle cx="60" cy="60" r="56" fill="#3BE8FF"/><path d="M60 18v52a16 16 0 1 1-16-16" fill="none" stroke="#121212" stroke-width="9" stroke-linecap="round"/><path d="m36 46 8 8 8-8" fill="none" stroke="#121212" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/><rect x="48" y="10" width="24" height="12" rx="4" fill="#121212"/></svg>',
  badge: '<svg viewBox="0 0 120 120"><circle cx="60" cy="60" r="56" fill="#121212"/><path d="M60 22 86 32v20c0 20-11 33-26 40-15-7-26-20-26-40V32z" fill="#E5253B"/><path d="m46 46 28 28M74 46 46 74" stroke="#fff" stroke-width="8" stroke-linecap="round"/></svg>',
  bug: '<svg viewBox="0 0 120 120"><circle cx="60" cy="60" r="56" fill="#EEECE6" stroke="#121212" stroke-width="4"/><rect x="36" y="26" width="48" height="70" rx="10" fill="#121212"/><rect x="42" y="34" width="36" height="48" rx="4" fill="#A855F7"/><ellipse cx="60" cy="60" rx="9" ry="12" fill="#121212"/><path d="M51 54h-7M76 54h-7M51 66h-7M76 66h-7M56 48l-4-5M64 48l4-5" stroke="#121212" stroke-width="3" stroke-linecap="round"/></svg>',
};
function renderAware() {
  $('#flipRow').replaceChildren(...THREATS.map((th) => {
    const art = h('div', { class: 'flip-art' });
    art.innerHTML = ART[th.icon]; // static, trusted markup
    const btn = h('button', { class: 'flip', 'aria-label': L(th.title), onclick: () => btn.classList.toggle('on') },
      h('div', { class: 'flip-inner' },
        h('div', { class: 'flip-face flip-front' }, art, h('h3', {}, L(th.title)), h('p', {}, L(th.blurb)), h('span', { class: 'hint' }, `↻ ${t('aware.flip')}`)),
        h('div', { class: 'flip-face flip-back' }, h('h4', {}, `${L(th.title)} · ${t('aware.flags')}`), h('ul', {}, th.flags[state.lang].map((f) => h('li', {}, f))))));
    return btn;
  }));
  $('#timeline').replaceChildren(...TIMELINE.map((s, i) => h('li', { 'data-n': String(i + 1).padStart(2, '0') }, L(s))));
  $('#rules').replaceChildren(...RULES.map((r) => h('li', {}, L(r))));
}

// ---------- confetti ----------
function confetti() {
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const c = $('#confetti'), ctx = c.getContext('2d');
  c.width = innerWidth * devicePixelRatio; c.height = innerHeight * devicePixelRatio;
  ctx.scale(devicePixelRatio, devicePixelRatio);
  const colors = ['#3BE8FF', '#A855F7', '#FF4FD8', currentTheme() === 'dark' ? '#EDEBF7' : '#14122A', '#FFD447'];
  const parts = Array.from({ length: 140 }, () => ({
    x: innerWidth / 2, y: innerHeight * 0.35, vx: (Math.random() - 0.5) * 16, vy: Math.random() * -14 - 4,
    s: 5 + Math.random() * 7, r: Math.random() * 6, vr: (Math.random() - 0.5) * 0.4, c: colors[(Math.random() * colors.length) | 0],
  }));
  const start = performance.now();
  (function frame(now) {
    ctx.clearRect(0, 0, innerWidth, innerHeight);
    for (const p of parts) {
      p.vy += 0.45; p.vx *= 0.99; p.x += p.vx; p.y += p.vy; p.r += p.vr;
      ctx.save(); ctx.translate(p.x, p.y); ctx.rotate(p.r); ctx.fillStyle = p.c; ctx.fillRect(-p.s / 2, -p.s / 4, p.s, p.s / 2); ctx.restore();
    }
    if (now - start < 2600) requestAnimationFrame(frame); else ctx.clearRect(0, 0, innerWidth, innerHeight);
  })(start);
}

// ---------- boot ----------
(async function boot() {
  applyI18n();
  try {
    const { user } = await api('GET', '/api/me');
    if (user) { await onSignedIn(user, false); return; }
  } catch (e) {
    if (e.message === 'network') toast(t('err.network'));
  }
  route();
})();
