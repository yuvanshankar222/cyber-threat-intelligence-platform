import type { ClassMetrics, ModelEvaluation, ThreatCategory } from '../../src/types';

export const TRAINABLE_LABELS: ThreatCategory[] = ['phishing', 'botnet', 'malware', 'APT'];
export const ALL_CATEGORIES: ThreatCategory[] = ['phishing', 'botnet', 'malware', 'APT', 'unknown'];

export interface LabeledSample {
  text: string;
  label: ThreatCategory;
}

export interface SerializedClassifierModel {
  version: string;
  trainedAt: string;
  datasetSource: 'baseline-corpus' | 'uploaded-csv';
  datasetName: string;
  labels: ThreatCategory[];
  vocabulary: string[];
  idf: number[];
  weights: number[][]; // [classIdx][vocabIdx]
  bias: number[]; // [classIdx]
  confidenceThreshold: number;
  evaluation: ModelEvaluation;
}

const STOPWORDS = new Set([
  'the', 'and', 'for', 'with', 'that', 'this', 'from', 'are', 'was', 'were',
  'have', 'has', 'had', 'not', 'but', 'into', 'over', 'after', 'before',
  'been', 'being', 'will', 'would', 'could', 'should', 'via', 'used', 'using',
]);

/**
 * Deterministic mulberry32 PRNG for reproducible stratified splits
 */
function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state += 0x6d2b79f5;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function shuffleInPlace<T>(arr: T[], rng: () => number): T[] {
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

/**
 * Tokenizes text into normalized unigrams and bigrams
 */
export function extractNgrams(text: string): string[] {
  const cleaned = text
    .toLowerCase()
    .replace(/https?:\/\//g, ' ')
    .replace(/[^a-z0-9._-]+/g, ' ')
    .trim();
  if (!cleaned) return [];

  const tokens = cleaned
    .split(/\s+/)
    .flatMap((tok) => tok.split(/[._-]+/))
    .filter((tok) => tok.length >= 2 && !STOPWORDS.has(tok) && !/^\d+$/.test(tok));

  const features: string[] = [];
  for (let i = 0; i < tokens.length; i += 1) {
    features.push(tokens[i]);
    if (i < tokens.length - 1) {
      features.push(`${tokens[i]}_${tokens[i + 1]}`);
    }
  }
  return features;
}

function buildVocabularyAndIdf(docs: string[][]): {
  vocab: string[];
  vocabIndex: Map<string, number>;
  idf: number[];
} {
  const df = new Map<string, number>();
  const totalDocs = docs.length;

  for (const tokens of docs) {
    const unique = new Set(tokens);
    for (const tok of unique) {
      df.set(tok, (df.get(tok) || 0) + 1);
    }
  }

  // Keep all tokens appearing in >= 1 doc, cap at 3000 most informative features
  const entries = Array.from(df.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 3000);

  const vocab: string[] = [];
  const vocabIndex = new Map<string, number>();
  const idf: number[] = [];

  for (const [tok, count] of entries) {
    vocabIndex.set(tok, vocab.length);
    vocab.push(tok);
    // Smoothed IDF
    idf.push(Math.log((1 + totalDocs) / (1 + count)) + 1);
  }

  return { vocab, vocabIndex, idf };
}

function vectorizeSparse(
  tokens: string[],
  vocabIndex: Map<string, number>,
  idf: number[],
): Array<[number, number]> {
  if (tokens.length === 0) return [];
  const counts = new Map<number, number>();
  for (const tok of tokens) {
    const idx = vocabIndex.get(tok);
    if (idx !== undefined) {
      counts.set(idx, (counts.get(idx) || 0) + 1);
    }
  }
  if (counts.size === 0) return [];

  const entries: Array<[number, number]> = [];
  let normSq = 0;
  for (const [idx, count] of counts.entries()) {
    const tfidf = (1 + Math.log(count)) * idf[idx];
    entries.push([idx, tfidf]);
    normSq += tfidf * tfidf;
  }

  const norm = Math.sqrt(normSq);
  if (norm > 0) {
    for (let i = 0; i < entries.length; i += 1) {
      entries[i][1] /= norm;
    }
  }
  return entries;
}

function softmax(logits: number[]): number[] {
  let maxLogit = -Infinity;
  for (const v of logits) {
    if (v > maxLogit) maxLogit = v;
  }
  const exps = logits.map((v) => Math.exp(v - maxLogit));
  const sum = exps.reduce((a, b) => a + b, 0);
  return exps.map((e) => (sum > 0 ? e / sum : 1 / logits.length));
}

/**
 * Stratified 80/20 split preserving class proportions deterministically
 */
export function stratifiedSplit(
  samples: LabeledSample[],
  testRatio = 0.2,
  seed = 42,
): { train: LabeledSample[]; test: LabeledSample[] } {
  const rng = createRng(seed);
  const byLabel = new Map<ThreatCategory, LabeledSample[]>();

  for (const sample of samples) {
    const bucket = byLabel.get(sample.label) || [];
    bucket.push(sample);
    byLabel.set(sample.label, bucket);
  }

  const train: LabeledSample[] = [];
  const test: LabeledSample[] = [];

  for (const [, bucket] of Array.from(byLabel.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
    const shuffled = shuffleInPlace([...bucket], rng);
    if (shuffled.length < 2) {
      train.push(...shuffled);
      continue;
    }
    const testCount = Math.max(1, Math.min(shuffled.length - 1, Math.round(shuffled.length * testRatio)));
    test.push(...shuffled.slice(0, testCount));
    train.push(...shuffled.slice(testCount));
  }

  return { train, test };
}

function computeMetrics(
  actualLabels: ThreatCategory[],
  predictedLabels: ThreatCategory[],
  labels: ThreatCategory[],
): {
  accuracy: number;
  macroF1: number;
  weightedF1: number;
  perClass: ClassMetrics[];
  confusionMatrix: number[][];
} {
  const idxMap = new Map<ThreatCategory, number>();
  labels.forEach((lbl, i) => idxMap.set(lbl, i));

  const n = labels.length;
  const matrix: number[][] = Array.from({ length: n }, () => Array(n).fill(0));
  let correct = 0;

  for (let i = 0; i < actualLabels.length; i += 1) {
    const r = idxMap.get(actualLabels[i]);
    const c = idxMap.get(predictedLabels[i]);
    if (r !== undefined && c !== undefined) {
      matrix[r][c] += 1;
      if (r === c) correct += 1;
    }
  }

  const total = actualLabels.length || 1;
  const perClass: ClassMetrics[] = [];
  let macroF1Sum = 0;
  let weightedF1Sum = 0;

  for (let i = 0; i < n; i += 1) {
    const tp = matrix[i][i];
    let fp = 0;
    let fn = 0;
    let support = 0;
    for (let j = 0; j < n; j += 1) {
      support += matrix[i][j];
      if (j !== i) {
        fp += matrix[j][i];
        fn += matrix[i][j];
      }
    }
    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

    perClass.push({
      label: labels[i],
      precision: Number(precision.toFixed(4)),
      recall: Number(recall.toFixed(4)),
      f1: Number(f1.toFixed(4)),
      support,
    });

    macroF1Sum += f1;
    weightedF1Sum += f1 * support;
  }

  return {
    accuracy: Number((correct / total).toFixed(4)),
    macroF1: Number((macroF1Sum / (n || 1)).toFixed(4)),
    weightedF1: Number((weightedF1Sum / total).toFixed(4)),
    perClass,
    confusionMatrix: matrix,
  };
}

/**
 * Normalizes raw CSV label text to a supported ThreatCategory
 */
export function normalizeLabel(raw: string): ThreatCategory | null {
  const lower = raw.trim().toLowerCase();
  if (lower === 'phishing' || lower === 'phish') return 'phishing';
  if (lower === 'botnet' || lower === 'bot' || lower === 'c2') return 'botnet';
  if (lower === 'malware' || lower === 'ransomware' || lower === 'trojan') return 'malware';
  if (lower === 'apt' || lower === 'nation-state' || lower === 'espionage') return 'APT';
  return null;
}

/**
 * Parses a labelled CSV with headers `text,label` (handles quoted fields and CRLF).
 */
export function parseLabeledCsv(csvContent: string): {
  samples: LabeledSample[];
  skippedRows: number;
  error?: string;
} {
  const text = csvContent.replace(/^\uFEFF/, '').trim();
  if (!text) {
    return { samples: [], skippedRows: 0, error: 'CSV file is empty.' };
  }

  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const next = text[i + 1];
    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r' && next === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      i += 1;
    } else if (ch === '\n' || ch === '\r') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  if (rows.length < 2) {
    return { samples: [], skippedRows: 0, error: 'CSV must include a header row and data rows.' };
  }

  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const textCol = headers.indexOf('text');
  const labelCol = headers.indexOf('label');

  if (textCol === -1 || labelCol === -1) {
    return {
      samples: [],
      skippedRows: 0,
      error: 'CSV header must contain "text" and "label" columns.',
    };
  }

  const samples: LabeledSample[] = [];
  let skippedRows = 0;

  for (let i = 1; i < rows.length; i += 1) {
    const cols = rows[i];
    if (cols.length === 1 && !cols[0].trim()) continue;
    const sampleText = (cols[textCol] || '').trim();
    const label = normalizeLabel(cols[labelCol] || '');
    if (!sampleText || !label) {
      skippedRows += 1;
      continue;
    }
    samples.push({ text: sampleText, label });
  }

  if (samples.length < 10) {
    return {
      samples,
      skippedRows,
      error: 'Provide at least 10 valid labelled rows (phishing, botnet, malware, or APT).',
    };
  }

  const distinctLabels = new Set(samples.map((s) => s.label));
  if (distinctLabels.size < 2) {
    return {
      samples,
      skippedRows,
      error: 'CSV must contain at least 2 distinct threat classes.',
    };
  }

  return { samples, skippedRows };
}

/**
 * Trains a TF-IDF (unigram + bigram) + multiclass logistic regression classifier
 * with L2 regularization, evaluates on a stratified 80/20 held-out split, and
 * returns the real evaluation metrics (never fabricated).
 */
export function trainThreatClassifier(
  samples: LabeledSample[],
  options: {
    datasetSource: 'baseline-corpus' | 'uploaded-csv';
    datasetName: string;
    confidenceThreshold?: number;
    epochs?: number;
    learningRate?: number;
    l2?: number;
    seed?: number;
  },
): SerializedClassifierModel {
  const confidenceThreshold = options.confidenceThreshold ?? 0.42;
  const epochs = options.epochs ?? 120;
  const learningRate = options.learningRate ?? 0.45;
  const l2 = options.l2 ?? 0.002;
  const seed = options.seed ?? 42;

  const presentLabels = TRAINABLE_LABELS.filter((lbl) =>
    samples.some((s) => s.label === lbl),
  );
  const labels = presentLabels.length >= 2 ? presentLabels : TRAINABLE_LABELS;
  const labelIndex = new Map<ThreatCategory, number>();
  labels.forEach((lbl, idx) => labelIndex.set(lbl, idx));

  const { train, test } = stratifiedSplit(samples, 0.2, seed);
  const trainDocs = train.map((s) => extractNgrams(s.text));
  const { vocab, vocabIndex, idf } = buildVocabularyAndIdf(trainDocs);
  const V = vocab.length;
  const C = labels.length;

  const Xtrain = trainDocs.map((tokens) => vectorizeSparse(tokens, vocabIndex, idf));
  const ytrain = train.map((s) => labelIndex.get(s.label) ?? 0);

  const weights: number[][] = Array.from({ length: C }, () => Array(V).fill(0));
  const bias: number[] = Array(C).fill(0);

  // Batch gradient descent with softmax cross-entropy and L2 regularization
  const n = Math.max(1, Xtrain.length);
  for (let epoch = 0; epoch < epochs; epoch += 1) {
    const gradW: number[][] = Array.from({ length: C }, () => Array(V).fill(0));
    const gradB: number[] = Array(C).fill(0);

    for (let i = 0; i < Xtrain.length; i += 1) {
      const vec = Xtrain[i];
      const logits = Array(C).fill(0);
      for (let c = 0; c < C; c += 1) {
        let sum = bias[c];
        for (const [idx, val] of vec) {
          sum += weights[c][idx] * val;
        }
        logits[c] = sum;
      }
      const probs = softmax(logits);
      for (let c = 0; c < C; c += 1) {
        const diff = probs[c] - (c === ytrain[i] ? 1 : 0);
        gradB[c] += diff;
        for (const [idx, val] of vec) {
          gradW[c][idx] += diff * val;
        }
      }
    }

    const lr = learningRate / (1 + epoch * 0.005);
    for (let c = 0; c < C; c += 1) {
      bias[c] -= lr * (gradB[c] / n);
      for (let j = 0; j < V; j += 1) {
        weights[c][j] -= lr * (gradW[c][j] / n + l2 * weights[c][j]);
      }
    }
  }

  // Evaluate honestly on the stratified held-out 20% test set
  const actualLabels: ThreatCategory[] = [];
  const predictedLabels: ThreatCategory[] = [];

  for (const sample of test) {
    const tokens = extractNgrams(sample.text);
    const vec = vectorizeSparse(tokens, vocabIndex, idf);
    const logits = Array(C).fill(0);
    for (let c = 0; c < C; c += 1) {
      let sum = bias[c];
      for (const [idx, val] of vec) {
        sum += weights[c][idx] * val;
      }
      logits[c] = sum;
    }
    const probs = softmax(logits);
    let bestC = 0;
    for (let c = 1; c < C; c += 1) {
      if (probs[c] > probs[bestC]) bestC = c;
    }
    actualLabels.push(sample.label);
    predictedLabels.push(labels[bestC]);
  }

  const metrics = computeMetrics(actualLabels, predictedLabels, labels);
  const trainedAt = new Date().toISOString();
  const version = `tfidf-logreg-${trainedAt.slice(0, 10).replace(/-/g, '')}-${samples.length}`;

  const evaluation: ModelEvaluation = {
    modelVersion: version,
    trainedAt,
    datasetSource: options.datasetSource,
    datasetName: options.datasetName,
    totalSamples: samples.length,
    trainSamples: train.length,
    testSamples: test.length,
    labels,
    accuracy: metrics.accuracy,
    macroF1: metrics.macroF1,
    weightedF1: metrics.weightedF1,
    perClass: metrics.perClass,
    confusionMatrix: metrics.confusionMatrix,
    confidenceThreshold,
    vocabularySize: vocab.length,
    note:
      options.datasetSource === 'baseline-corpus'
        ? 'Evaluated on stratified 80/20 split of built-in baseline corpus. Upload a domain-specific labelled CSV to retrain.'
        : 'Evaluated strictly on held-out stratified 20% split of uploaded CSV.',
  };

  return {
    version,
    trainedAt,
    datasetSource: options.datasetSource,
    datasetName: options.datasetName,
    labels,
    vocabulary: vocab,
    idf,
    weights,
    bias,
    confidenceThreshold,
    evaluation,
  };
}

export function classifyThreatText(
  model: SerializedClassifierModel,
  text: string,
): {
  category: ThreatCategory;
  confidence: number;
  probabilities: Record<ThreatCategory, number>;
} {
  const vocabIndex = new Map<string, number>();
  model.vocabulary.forEach((tok, i) => vocabIndex.set(tok, i));

  const tokens = extractNgrams(text);
  const vec = vectorizeSparse(tokens, vocabIndex, model.idf);

  const probabilities: Record<ThreatCategory, number> = {
    phishing: 0,
    botnet: 0,
    malware: 0,
    APT: 0,
    unknown: 0,
  };

  // If no known features matched, immediately return unknown
  if (vec.length === 0) {
    probabilities.unknown = 1;
    return { category: 'unknown', confidence: 0, probabilities };
  }

  const C = model.labels.length;
  const logits = Array(C).fill(0);
  for (let c = 0; c < C; c += 1) {
    let sum = model.bias[c] ?? 0;
    for (const [idx, val] of vec) {
      sum += (model.weights[c]?.[idx] ?? 0) * val;
    }
    logits[c] = sum;
  }

  const probs = softmax(logits);
  let bestC = 0;
  for (let c = 0; c < C; c += 1) {
    probabilities[model.labels[c]] = Number(probs[c].toFixed(4));
    if (probs[c] > probs[bestC]) bestC = c;
  }

  const topProb = probs[bestC];
  const topLabel = model.labels[bestC];

  if (topProb < model.confidenceThreshold) {
    probabilities.unknown = Number((1 - topProb).toFixed(4));
    return {
      category: 'unknown',
      confidence: Number(topProb.toFixed(4)),
      probabilities,
    };
  }

  return {
    category: topLabel,
    confidence: Number(topProb.toFixed(4)),
    probabilities,
  };
}

/**
 * Compact baseline labelled corpus used strictly to initialize the classifier
 * before an Admin uploads their own labelled CSV dataset.
 */
export const BASELINE_CORPUS: LabeledSample[] = [
  // Phishing (15)
  { text: 'credential harvesting login portal spoofing microsoft 365 verify account', label: 'phishing' },
  { text: 'fake banking sign in page paypal security alert reset password immediately', label: 'phishing' },
  { text: 'phishing domain impersonating dhl parcel delivery invoice payment form', label: 'phishing' },
  { text: 'oauth consent phishing kit targeting corporate webmail outlook credentials', label: 'phishing' },
  { text: 'spoofed okta sso login url harvesting mfa session tokens reverse proxy', label: 'phishing' },
  { text: 'smishing lure fake tax refund claim banking card details verification', label: 'phishing' },
  { text: 'business email compromise spoofed invoice urgent wire transfer redirect page', label: 'phishing' },
  { text: 'fake docuSign document review link stealing enterprise office passwords', label: 'phishing' },
  { text: 'spear phishing attachment html smuggling credential capture form', label: 'phishing' },
  { text: 'clone webmail portal soliciting corporate username password reset code', label: 'phishing' },
  { text: 'phishing kit hosted newly registered domain mimicking chase online banking', label: 'phishing' },
  { text: 'fraudulent crypto wallet recovery seed phrase phishing landing page', label: 'phishing' },
  { text: 'apple id suspended account lure phishing redirect stealing card number', label: 'phishing' },
  { text: 'fake zoom meeting update login screen harvesting google workspace credentials', label: 'phishing' },
  { text: 'dropbox shared file phishing link redirecting to fake microsoft sign in', label: 'phishing' },

  // Botnet (15)
  { text: 'mirai botnet ddos scanner exploiting telnet iot routers port 23', label: 'botnet' },
  { text: 'command and control c2 beacon node coordinating automated zombie flood', label: 'botnet' },
  { text: 'emotet botnet relay ip sending bulk spam waves and ssh brute force', label: 'botnet' },
  { text: 'qakbot infected bot host polling rotating dga domains every five minutes', label: 'botnet' },
  { text: 'botnet udp amplification reflector node participating in volumetric ddos attack', label: 'botnet' },
  { text: 'ssh brute force spray credential stuffing from compromised proxy botnet', label: 'botnet' },
  { text: 'gafgyt iot botnet scanning exposed dvr devices default credentials', label: 'botnet' },
  { text: 'distributed proxy botnet node forwarding malicious http flood traffic', label: 'botnet' },
  { text: 'irc botnet controller dispatching ddos syn flood commands to zombies', label: 'botnet' },
  { text: 'mozi dht botnet node spreading across vulnerable home gateways', label: 'botnet' },
  { text: 'fast flux botnet infrastructure serving automated click fraud bots', label: 'botnet' },
  { text: 'trickbot c2 botnet node harvesting network neighbors for lateral spread', label: 'botnet' },
  { text: 'residential proxy botnet relaying high volume web scraping and brute force', label: 'botnet' },
  { text: 'necurs spam botnet ip generating automated SMTP relay abuse reports', label: 'botnet' },
  { text: 'ramnit botnet beacon ip port 443 periodic keepalive heartbeat traffic', label: 'botnet' },

  // Malware (15)
  { text: 'ransomware payload sha256 encrypts files appends extension drops ransom note', label: 'malware' },
  { text: 'infostealer trojan binary steals browser cookies passwords and crypto wallets', label: 'malware' },
  { text: 'malicious executable dropper loads cobalt strike shellcode into memory', label: 'malware' },
  { text: 'redline stealer malware sample packaged inside cracked software installer', label: 'malware' },
  { text: 'keylogger trojan executable records keystrokes exfiltrates clipboard data', label: 'malware' },
  { text: 'lockbit ransomware encryptor payload hash detected in endpoint quarantine', label: 'malware' },
  { text: 'agent tesla spyware dll harvesting saved ftp and email client passwords', label: 'malware' },
  { text: 'lumma stealer malware binary communicating with staging drop server', label: 'malware' },
  { text: 'obfuscated powershell downloader fetching second stage trojan executable', label: 'malware' },
  { text: 'banking trojan apk overlay attack intercepting sms one time passwords', label: 'malware' },
  { text: 'rootkit kernel driver malware hiding malicious persistence service', label: 'malware' },
  { text: 'cryptominer xmrig payload deployed via vulnerable container image', label: 'malware' },
  { text: 'rat remote access trojan asyncrat executable enabling screen capture', label: 'malware' },
  { text: 'malicious macro office document dropping packed pe binary trojan', label: 'malware' },
  { text: 'wiper malware destructive payload overwriting master boot record sectors', label: 'malware' },

  // APT (15)
  { text: 'state sponsored apt campaign exploiting zero day vpn appliance espionage', label: 'APT' },
  { text: 'advanced persistent threat lateral movement kerberoasting active directory', label: 'APT' },
  { text: 'supply chain compromise signed update backdoor attributed to nation state', label: 'APT' },
  { text: 'apt group spear phishing defense contractor diplomatic espionage implant', label: 'APT' },
  { text: 'custom stealth backdoor implant targeting government exchange servers', label: 'APT' },
  { text: 'long term cyber espionage intrusion exfiltrating intellectual property archives', label: 'APT' },
  { text: 'nation state threat actor living off the land wmi persistence domain controller', label: 'APT' },
  { text: 'apt29 cozy bear style cloud token forgery targeting identity federation', label: 'APT' },
  { text: 'lazarus apt watering hole attack targeting financial swift infrastructure', label: 'APT' },
  { text: 'volt typhoon stealth router compromise critical infrastructure positioning', label: 'APT' },
  { text: 'zero day web shell deployment targeting telecommunications core network', label: 'APT' },
  { text: 'apt custom dns tunneling covert channel exfiltration government ministry', label: 'APT' },
  { text: 'targeted espionage campaign utilizing stolen code signing certificate implant', label: 'APT' },
  { text: 'golden saml persistence technique attributed to sophisticated apt adversary', label: 'APT' },
  { text: 'diplomatic embassy network intrusion staging custom memory resident loader', label: 'APT' },
];
