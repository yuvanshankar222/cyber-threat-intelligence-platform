import assert from 'node:assert/strict';
import test from 'node:test';
import { maybeCreateAlertForIndicator } from './alerts';
import { MemoryDataStore } from './db';
import {
  BASELINE_CORPUS,
  classifyThreatText,
  parseLabeledCsv,
  stratifiedSplit,
  trainThreatClassifier,
} from './ml/classifier';
import { normalizeAndDedupe, normalizeIndicator } from './parser';
import { calculateRiskScore, getSeverityBand } from './scoring';

test('parser normalizes defanged URLs, domains, IPs, and hashes', () => {
  const url = normalizeIndicator('hxxps://Login-Example[.]org:443/reset#frag');
  assert.equal(url?.type, 'url');
  assert.equal(url?.value, 'https://login-example.org/reset');

  const domain = normalizeIndicator('WWW.Malicious-Host[.]Example.');
  assert.equal(domain?.type, 'domain');
  assert.equal(domain?.value, 'malicious-host.example');

  const ipv4 = normalizeIndicator('198.51.100.42');
  assert.equal(ipv4?.type, 'ip');
  assert.equal(ipv4?.value, '198.51.100.42');

  const sha256 = normalizeIndicator('E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855');
  assert.equal(sha256?.type, 'hash_sha256');
  assert.equal(sha256?.value.length, 64);

  const md5 = normalizeIndicator('44d88612fea8a8f36de82e1278abb02f');
  assert.equal(md5?.type, 'hash_md5');

  assert.equal(normalizeIndicator('not-a-valid-ioc!!!'), null);
});

test('normalizeAndDedupe tracks invalid and duplicate indicators accurately', () => {
  const raw = [
    { val: '198.51.100.10' },
    { val: '198.51.100.10' },
    { val: 'bad input' },
    { val: 'hxxp://phish[.]example' },
    { val: 'http://phish.example/' },
  ];
  const res = normalizeAndDedupe(raw, (x) => x.val);
  assert.equal(res.unique.length, 2);
  assert.equal(res.duplicateCount, 2);
  assert.equal(res.invalidCount, 1);
});

test('scoring applies exact 40/35/15/10 weights and severity bands', () => {
  const now = new Date('2026-12-23T12:00:00Z');
  const breakdown = calculateRiskScore({
    category: 'APT', // 95 * 0.40 = 38
    feedConfidence: 80, // 80 * 0.35 = 28
    lastSeen: new Date(now.getTime() - 10 * 60 * 1000), // <=1h -> 100 * 0.15 = 15
    sourceCount: 2, // 65 * 0.10 = 6.5
    now,
  });

  assert.equal(breakdown.category.weightedScore, 38);
  assert.equal(breakdown.confidence.weightedScore, 28);
  assert.equal(breakdown.recency.weightedScore, 15);
  assert.equal(breakdown.sources.weightedScore, 6.5);
  assert.equal(breakdown.total, 88);
  assert.equal(breakdown.band, 'High');

  assert.equal(getSeverityBand(49), 'Low');
  assert.equal(getSeverityBand(50), 'Medium');
  assert.equal(getSeverityBand(69), 'Medium');
  assert.equal(getSeverityBand(70), 'High');
});

test('ML stratified split preserves 80/20 proportions and classifier returns unknown on empty/unseen text', () => {
  const { train, test: testSet } = stratifiedSplit(BASELINE_CORPUS, 0.2, 42);
  assert.equal(train.length + testSet.length, BASELINE_CORPUS.length);
  assert.equal(testSet.length, 12); // 3 of each of 4 classes (15 * 0.2 = 3)

  const model = trainThreatClassifier(BASELINE_CORPUS, {
    datasetSource: 'baseline-corpus',
    datasetName: 'unit-test-baseline',
  });
  assert.equal(model.evaluation.confusionMatrix.length, 4);
  assert.equal(model.evaluation.testSamples, 12);
  assert.ok(model.evaluation.accuracy >= 0 && model.evaluation.accuracy <= 1);

  const unseen = classifyThreatText(model, 'zzzzqqqq nonexistent token');
  assert.equal(unseen.category, 'unknown');

  const phish = classifyThreatText(model, 'fake microsoft 365 login portal credential harvesting');
  assert.equal(phish.category, 'phishing');
});

test('CSV parser handles quoted values and validates headers', () => {
  const bad = parseLabeledCsv('foo,bar\na,b');
  assert.ok(bad.error);

  const rows = [
    'text,label',
    ...Array.from({ length: 6 }, (_, i) => `"credential phishing login lure ${i}",phishing`),
    ...Array.from({ length: 6 }, (_, i) => `"mirai botnet ddos telnet scanner ${i}",botnet`),
    'invalid row,notaclass',
  ].join('\n');
  const parsed = parseLabeledCsv(rows);
  assert.equal(parsed.error, undefined);
  assert.equal(parsed.samples.length, 12);
  assert.equal(parsed.skippedRows, 1);
});

test('alerts are created once per High indicator with no duplicates', async () => {
  const store = new MemoryDataStore();
  const scoreBreakdown = calculateRiskScore({
    category: 'malware',
    feedConfidence: 90,
    lastSeen: new Date(),
    sourceCount: 2,
  });

  const { record } = await store.upsertIndicator({
    key: 'ip:198.51.100.77',
    value: '198.51.100.77',
    type: 'ip',
    category: 'malware',
    classificationConfidence: 0.85,
    classificationProbabilities: { phishing: 0.05, botnet: 0.05, malware: 0.85, APT: 0.05, unknown: 0 },
    description: 'Malware drop server',
    tags: ['malware'],
    sources: ['TestFeed'],
    feedConfidence: 90,
    isDemo: true,
    score: scoreBreakdown.total,
    severity: scoreBreakdown.band,
    scoreBreakdown,
    firstSeen: new Date().toISOString(),
    lastSeen: new Date().toISOString(),
  });

  const first = await maybeCreateAlertForIndicator(store, record);
  const second = await maybeCreateAlertForIndicator(store, record);
  assert.equal(first.created, true);
  assert.equal(second.created, false);
  const alerts = await store.listAlerts();
  assert.equal(alerts.length, 1);
});
