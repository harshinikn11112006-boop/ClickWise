import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeEmail, analyzeSms, analyzeLink, analyzeApp, levelFor } from '../public/js/detector.js';
import { SAMPLES } from '../public/js/data.js';
import { STRINGS } from '../public/js/i18n.js';

const ids = (r) => r.signals.map((s) => s.id);

test('levels map to score bands', () => {
  assert.equal(levelFor(0), 'safe');
  assert.equal(levelFor(39), 'low');
  assert.equal(levelFor(40), 'medium');
  assert.equal(levelFor(79), 'high');
  assert.equal(levelFor(100), 'critical');
});

test('sample phishing email is critical with auth, identity and link signals', () => {
  const r = analyzeEmail(SAMPLES.email);
  assert.equal(r.level, 'critical');
  for (const id of ['auth_dmarc_fail', 'auth_dkim_fail', 'id_freemail_brand', 'id_replyto', 'att_dangerous', 'c_credentials', 'c_urgency'])
    assert.ok(ids(r).includes(id), `missing ${id}: ${ids(r)}`);
});

test('ordinary email from a known domain with passing auth stays safe', () => {
  const r = analyzeEmail({
    fromName: 'Priya', fromAddress: 'priya@amazon.in', subject: 'Lunch on Friday?', body: 'Shall we meet at 1pm near the office?',
    headers: 'Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass',
  });
  assert.equal(r.level, 'safe', JSON.stringify(r));
});

test('digital arrest SMS is critical', () => {
  const r = analyzeSms(SAMPLES.sms);
  assert.equal(r.level, 'critical');
  assert.ok(ids(r).includes('da_pattern'));
  assert.ok(ids(r).includes('da_isolation'));
});

test('digital arrest in Hindi and Kannada is detected', () => {
  const hi = analyzeSms({ sender: '+91 9000000000', text: 'मैं सीबीआई से बोल रहा हूँ। आपके खिलाफ गिरफ्तारी वारंट है। वीडियो कॉल पर रहें, किसी को मत बताना।' });
  assert.ok(['high', 'critical'].includes(hi.level), JSON.stringify(hi));
  const kn = analyzeSms({ sender: '+91 9000000000', text: 'ನಾನು ಪೊಲೀಸ್. ನಿಮ್ಮ ಮೇಲೆ ಬಂಧನ ವಾರಂಟ್ ಇದೆ. ವಿಡಿಯೋ ಕಾಲ್ ನಲ್ಲಿರಿ, ಯಾರಿಗೂ ಹೇಳಬೇಡಿ.' });
  assert.ok(['high', 'critical'].includes(kn.level), JSON.stringify(kn));
});

test('"pin" does not match inside "shopping"', () => {
  const r = analyzeSms({ sender: 'AX-MYNTRA-S', text: 'Your shopping order has shipped.' });
  assert.ok(!ids(r).includes('c_credentials'));
  assert.equal(r.level, 'safe');
});

test('link checks', () => {
  assert.ok(ids(analyzeLink({ url: 'http://192.168.0.5/sbi/login' })).includes('url_ip'));
  assert.ok(ids(analyzeLink({ url: 'https://bit.ly/abc' })).includes('url_short'));
  assert.ok(ids(analyzeLink({ url: 'https://xn--pple-43d.com' })).includes('url_punycode'));
  assert.ok(ids(analyzeLink({ url: 'https://hdfcbnak.com/kyc' })).includes('url_lookalike'));
  assert.ok(ids(analyzeLink({ url: 'https://cyberpolice-gov.in' })).includes('url_fake_gov'));
  assert.equal(analyzeLink(SAMPLES.url).level, 'critical');
  const ok = analyzeLink({ url: 'https://www.incometax.gov.in/iec/foportal/' });
  assert.equal(ok.level, 'safe', JSON.stringify(ok));
});

test('app checks', () => {
  assert.equal(analyzeApp(SAMPLES.app).level, 'critical');
  const ok = analyzeApp({ name: 'Calculator', source: 'store', permissions: [], downloads: 'many' });
  assert.equal(ok.level, 'safe');
  const remote = analyzeApp({ name: 'AnyDesk', source: 'store', permissions: ['screen'], callerAsked: true, downloads: 'many' });
  assert.ok(['high', 'critical'].includes(remote.level));
});

test('every signal id the detector can emit has a translation in all 3 languages', () => {
  const src = [SAMPLES.email, SAMPLES.sms].flatMap((s) => [...ids(analyzeEmail(s)), ...ids(analyzeSms(s))]);
  const all = new Set([...src, ...ids(analyzeApp(SAMPLES.app)), ...ids(analyzeLink(SAMPLES.url))]);
  for (const lang of ['en', 'hi', 'kn']) for (const id of all) assert.ok(STRINGS[lang][`sig.${id}`], `${lang} missing sig.${id}`);
});

test('all three languages have the same keys', () => {
  const en = Object.keys(STRINGS.en).sort();
  for (const lang of ['hi', 'kn']) assert.deepEqual(Object.keys(STRINGS[lang]).sort(), en, lang);
});
