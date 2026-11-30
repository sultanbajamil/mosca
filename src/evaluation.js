/**
 * MOSCA - evaluation harness and LaTeX table generator
 * ======================================================
 *
 * Measures detection quality (Confusion Matrix, Precision, Recall, F1, FPR,
 * Accuracy) against a labeled ground-truth corpus across all four scanning
 * layers (source, configuration, cryptographic artifacts, dependencies),
 * benchmarks wall-clock throughput & RSS memory on the reference estate, runs
 * stochastic and one-at-a-time (OAT) risk sensitivity analyses, and emits
 * publication-ready `booktabs` LaTeX tables.
 */

import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { scanSourceContentDetailed, detectLanguage } from './scan/source.js';
import { scanConfigContent } from './scan/config.js';
import { scanArtifactFile } from './scan/artifacts.js';
import { scanDependencyContent } from './scan/deps.js';
import { lookup } from './rules/algorithms.js';
import { analyse } from './analysis/risk.js';
import { evaluateAllCompliance } from './analysis/compliance.js';
import { oatWeightSensitivity, THREAT_MODELS, crqcCdf } from './analysis/stochastic.js';
import { loadConfig } from './config.js';
import { scan } from './index.js';

function isActionableFinding(f) {
  if (f.positive) return false;
  const algo = lookup(f.algorithm);
  const safe = algo.quantum === 'safe' && (algo.classical === 'strong' || algo.classical === 'acceptable');
  return !safe;
}

function round4(n) {
  return Math.round(n * 10000) / 10000;
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

function computeMetrics({ tp, fp, fn, tn }) {
  const total = tp + fp + fn + tn;
  const precision = tp + fp === 0 ? 1 : round4(tp / (tp + fp));
  const recall = tp + fn === 0 ? 1 : round4(tp / (tp + fn));
  const f1 = precision + recall === 0 ? 0 : round4((2 * precision * recall) / (precision + recall));
  const fpr = fp + tn === 0 ? 0 : round4(fp / (fp + tn));
  const accuracy = total === 0 ? 1 : round4((tp + tn) / total);
  return { tp, fp, fn, tn, total, precision, recall, f1, fpr, accuracy };
}

function scanCase(c, corpusRoot) {
  const filePath = path.join(corpusRoot, c.file);
  if (c.layer === 'artifact') {
    return scanArtifactFile(filePath, c.file);
  }
  const content = fs.readFileSync(filePath, 'utf8');
  if (c.layer === 'source') {
    const language = c.language || detectLanguage(filePath);
    return scanSourceContentDetailed({ content, rel: c.file, language }).findings;
  }
  if (c.layer === 'config') {
    return scanConfigContent({ content, rel: c.file });
  }
  if (c.layer === 'dependency') {
    return scanDependencyContent({ content, rel: c.file }).findings;
  }
  throw new Error(`Unknown evaluation layer: ${c.layer}`);
}

/**
 * Evaluate detection accuracy against a labeled ground-truth corpus.
 * @param {{corpusRoot:string, groundTruthPath:string}} opts
 */
export function evaluateCorpus({ corpusRoot, groundTruthPath }) {
  const doc = JSON.parse(fs.readFileSync(groundTruthPath, 'utf8'));
  const cases = doc.cases || [];

  const overall = { tp: 0, fp: 0, fn: 0, tn: 0 };
  const byLayer = new Map();
  const byLanguage = new Map();
  const verdicts = [];

  const bump = (map, key, outcome) => {
    if (!map.has(key)) map.set(key, { tp: 0, fp: 0, fn: 0, tn: 0 });
    map.get(key)[outcome] += 1;
  };

  for (const c of cases) {
    const rawFindings = scanCase(c, corpusRoot);
    const actionable = rawFindings.filter(isActionableFinding);
    const detectedAlgos = [...new Set(actionable.map((f) => f.algorithm))];
    const expectedAlgos = c.expectedAlgorithms || [];

    let outcome;
    let passed = false;
    if (c.expected === 'tp') {
      const matched = expectedAlgos.length === 0
        ? actionable.length > 0
        : expectedAlgos.every((alg) => detectedAlgos.includes(alg));
      if (matched) {
        outcome = 'tp';
        passed = true;
      } else {
        outcome = 'fn';
        passed = false;
      }
    } else {
      if (actionable.length === 0) {
        outcome = 'tn';
        passed = true;
      } else {
        outcome = 'fp';
        passed = false;
      }
    }

    overall[outcome] += 1;
    bump(byLayer, c.layer, outcome);
    if (c.language) bump(byLanguage, c.language, outcome);

    verdicts.push({
      id: c.id,
      file: c.file,
      layer: c.layer,
      language: c.language || null,
      expected: c.expected,
      expectedAlgorithms: expectedAlgos,
      detectedAlgorithms: detectedAlgos,
      totalRawFindings: rawFindings.length,
      actionableCount: actionable.length,
      outcome,
      passed,
      rationale: c.rationale || '',
    });
  }

  return {
    corpusVersion: doc.version || '1.0',
    totalCases: cases.length,
    overall: computeMetrics(overall),
    byLayer: Object.fromEntries([...byLayer.entries()].map(([k, v]) => [k, computeMetrics(v)])),
    byLanguage: Object.fromEntries([...byLanguage.entries()].map(([k, v]) => [k, computeMetrics(v)])),
    verdicts,
  };
}

/**
 * Measure wall-clock scan latency, file throughput and peak RSS memory on a
 * target directory (defaults to examples/vulnerable-app).
 * @param {{targetRoot:string, iterations?:number}} opts
 */
export async function benchmarkPerformance({ targetRoot, iterations = 5 }) {
  const times = [];
  let filesScanned = 0;
  let findingsCount = 0;

  for (let i = 0; i < iterations; i++) {
    const t0 = performance.now();
    const res = await scan({ root: targetRoot, config: { endpoints: [] }, quiet: true });
    const dt = performance.now() - t0;
    times.push(dt);
    filesScanned =
      (res.meta.sourceStats?.filesScanned || 0) +
      (res.meta.configStats?.filesScanned || 0) +
      (res.meta.artifactStats?.stats?.filesScanned || res.artifacts?.stats?.filesScanned || 0) +
      (res.meta.dependencyStats?.filesScanned || 0);
    findingsCount = res.analysis.items.length;
  }

  const sorted = [...times].sort((a, b) => a - b);
  const meanMs = round2(times.reduce((s, t) => s + t, 0) / times.length);
  const variance = times.reduce((s, t) => s + (t - meanMs) ** 2, 0) / times.length;
  const stdDevMs = round2(Math.sqrt(variance));
  const p95Idx = Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1);
  const p95Ms = round2(sorted[p95Idx]);
  const filesPerSec = meanMs > 0 ? round2((filesScanned / meanMs) * 1000) : 0;
  const peakRssMb = round2(process.memoryUsage().rss / (1024 * 1024));

  return {
    target: path.basename(targetRoot),
    iterations,
    filesScanned,
    findingsCount,
    meanMs,
    stdDevMs,
    p95Ms,
    minMs: round2(sorted[0]),
    maxMs: round2(sorted[sorted.length - 1]),
    filesPerSec,
    peakRssMb,
  };
}

/**
 * Run the complete empirical evaluation suite:
 *  1. Ground-truth detection accuracy (Precision, Recall, F1, FPR)
 *  2. Scan throughput & memory benchmark on examples/vulnerable-app
 *  3. Stochastic Weibull HNDL & deterministic horizon sensitivity
 *  4. One-at-a-Time (OAT) scoring weight perturbation analysis
 *  5. Compliance gate matrix across all 6 standards
 *
 * @param {{projectRoot:string, corpusRoot?:string, groundTruthPath?:string, iterations?:number, now?:Date}} opts
 */
export async function runFullEvaluation({
  projectRoot,
  corpusRoot = path.join(projectRoot, 'evaluation', 'corpus'),
  groundTruthPath = path.join(projectRoot, 'evaluation', 'ground-truth.json'),
  iterations = 5,
  now = new Date('2026-01-01T00:00:00Z'),
}) {
  const corpus = evaluateCorpus({ corpusRoot, groundTruthPath });
  const demoRoot = path.join(projectRoot, 'examples', 'vulnerable-app');
  const performanceStats = await benchmarkPerformance({ targetRoot: demoRoot, iterations });

  const demoScan = await scan({ root: demoRoot, config: { endpoints: [] }, quiet: true });
  const { config } = loadConfig();
  const baseFindings = demoScan.analysis.items.map((item) => ({ ...item }));
  const oat = oatWeightSensitivity(analyse, { findings: baseFindings, config, now }, { delta: 0.2 });

  const threatComparison = Object.keys(THREAT_MODELS).map((modelId) => {
    const res = analyse({
      findings: baseFindings,
      config: { ...config, threatModel: modelId },
      now,
    });
    return {
      model: modelId,
      label: THREAT_MODELS[modelId].label,
      medianCrqcYear: res.summary.stochastic.medianCrqcYear,
      cdf2030: crqcCdf(2030, modelId),
      cdf2033: crqcCdf(2033, modelId),
      cdf2038: crqcCdf(2038, modelId),
      meanHndlProbability: res.summary.stochastic.meanHndlProbability,
      maxHndlProbability: res.summary.stochastic.maxHndlProbability,
    };
  });

  const complianceResults = evaluateAllCompliance(demoScan.analysis);
  const complianceMatrix = complianceResults.map((std) => ({
    id: std.id,
    label: std.label,
    authority: std.authority,
    status: std.status,
    score: std.score,
    violationCount: std.violationCount,
    passedControls: std.controls.filter((c) => c.status === 'pass').length,
    totalControls: std.controls.length,
  }));

  return {
    generatedAt: new Date().toISOString(),
    corpus,
    performance: performanceStats,
    demoEstate: {
      totalFindings: demoScan.analysis.summary.totalFindings,
      actionable: demoScan.analysis.summary.actionable,
      qri: demoScan.analysis.summary.quantumReadinessIndex,
      effortDays: demoScan.analysis.summary.effortDays,
      uniqueMigrationSites: demoScan.analysis.summary.uniqueMigrationSites,
      deterministicSensitivity: demoScan.analysis.summary.sensitivity,
      stochastic: demoScan.analysis.summary.stochastic,
    },
    threatComparison,
    oatSensitivity: oat,
    complianceMatrix,
  };
}

function texEscape(s) {
  return String(s).replace(/([_%&#])/g, '\\$1');
}

function pctStr(val) {
  return `${(val * 100).toFixed(1)}\\%`;
}

/**
 * Render `booktabs` LaTeX tables from an evaluation result.
 * @param {object} evalResult output of `runFullEvaluation`
 * @returns {string}
 */
export function renderLatexTables(evalResult) {
  const { corpus, performance: perf, oatSensitivity: oat, threatComparison, complianceMatrix } = evalResult;
  const lines = [];

  lines.push('% MOSCA v4.0.0 - Evaluation Tables');
  lines.push('% Requires \\usepackage{booktabs}');
  lines.push('');

  // Table 1: Overall & Per-Layer Detection Metrics
  lines.push('\\begin{table}[htbp]');
  lines.push('\\centering');
  lines.push('\\caption{MOSCA Static Detection Performance Across Repository Layers}');
  lines.push('\\label{tab:mosca-detection-layers}');
  lines.push('\\begin{tabular}{lrrrrrrr}');
  lines.push('\\toprule');
  lines.push('Layer & TP & FP & FN & TN & Precision & Recall & F1 \\\\');
  lines.push('\\midrule');
  for (const [layer, m] of Object.entries(corpus.byLayer)) {
    lines.push(
      `${texEscape(layer)} & ${m.tp} & ${m.fp} & ${m.fn} & ${m.tn} & ${m.precision.toFixed(3)} & ${m.recall.toFixed(3)} & ${m.f1.toFixed(3)} \\\\`,
    );
  }
  lines.push('\\midrule');
  const o = corpus.overall;
  lines.push(
    `\\textbf{Overall} & ${o.tp} & ${o.fp} & ${o.fn} & ${o.tn} & \\textbf{${o.precision.toFixed(3)}} & \\textbf{${o.recall.toFixed(3)}} & \\textbf{${o.f1.toFixed(3)}} \\\\`,
  );
  lines.push('\\bottomrule');
  lines.push('\\end{tabular}');
  lines.push('\\end{table}');
  lines.push('');

  // Table 2: Per-Language Detection Accuracy
  lines.push('\\begin{table}[htbp]');
  lines.push('\\centering');
  lines.push('\\caption{Per-Language Source Detection Accuracy on Labeled Ground-Truth Corpus}');
  lines.push('\\label{tab:mosca-detection-languages}');
  lines.push('\\begin{tabular}{lrrrrrr}');
  lines.push('\\toprule');
  lines.push('Language & TP & FP & FN & TN & Accuracy & F1 \\\\');
  lines.push('\\midrule');
  for (const [lang, m] of Object.entries(corpus.byLanguage)) {
    lines.push(
      `${texEscape(lang)} & ${m.tp} & ${m.fp} & ${m.fn} & ${m.tn} & ${pctStr(m.accuracy)} & ${m.f1.toFixed(3)} \\\\`,
    );
  }
  lines.push('\\bottomrule');
  lines.push('\\end{tabular}');
  lines.push('\\end{table}');
  lines.push('');

  // Table 3: Stochastic CRQC Threat Models
  lines.push('\\begin{table}[htbp]');
  lines.push('\\centering');
  lines.push('\\caption{Stochastic Weibull CRQC Threat Models Evaluated on Reference Estate}');
  lines.push('\\label{tab:mosca-stochastic-models}');
  lines.push('\\begin{tabular}{lrrrrr}');
  lines.push('\\toprule');
  lines.push('Threat Model & Median Year & $P(Z \\le 2030)$ & $P(Z \\le 2033)$ & Mean $P_{\\text{HNDL}}$ & Max $P_{\\text{HNDL}}$ \\\\');
  lines.push('\\midrule');
  for (const row of threatComparison) {
    lines.push(
      `${texEscape(row.model)} & ${row.medianCrqcYear.toFixed(1)} & ${pctStr(row.cdf2030)} & ${pctStr(row.cdf2033)} & ${pctStr(row.meanHndlProbability)} & ${pctStr(row.maxHndlProbability)} \\\\`,
    );
  }
  lines.push('\\bottomrule');
  lines.push('\\end{tabular}');
  lines.push('\\end{table}');
  lines.push('');

  // Table 4: OAT Weight Sensitivity
  lines.push('\\begin{table}[htbp]');
  lines.push('\\centering');
  lines.push('\\caption{One-at-a-Time ($\\pm 20\\%$) Risk Weight Perturbation Sensitivity}');
  lines.push('\\label{tab:mosca-oat-sensitivity}');
  lines.push('\\begin{tabular}{lrrrrrc}');
  lines.push('\\toprule');
  lines.push('Weight Factor & Base $w_i$ & Low Mean & Base Mean & High Mean & Max Swing & Crit/High Stable \\\\');
  lines.push('\\midrule');
  for (const f of oat.factors) {
    lines.push(
      `${texEscape(f.weight)} & ${f.baseWeight.toFixed(2)} & ${f.lowMeanScore.toFixed(1)} & ${f.baseMeanScore.toFixed(1)} & ${f.highMeanScore.toFixed(1)} & ${f.maxScoreSwing.toFixed(1)} & ${f.rankStable ? 'Yes' : 'No'} \\\\`,
    );
  }
  lines.push('\\bottomrule');
  lines.push('\\end{tabular}');
  lines.push('\\end{table}');
  lines.push('');

  // Table 5: Compliance Gate Comparison + Throughput Summary
  lines.push('\\begin{table}[htbp]');
  lines.push('\\centering');
  lines.push('\\caption{Compliance Gate Evaluation on Reference Estate (6 Standards; Mean Scan Latency ' + perf.meanMs.toFixed(1) + ' ms)}');
  lines.push('\\label{tab:mosca-compliance}');
  lines.push('\\begin{tabular}{llrrr}');
  lines.push('\\toprule');
  lines.push('Standard & Authority & Status & Score & Violations \\\\');
  lines.push('\\midrule');
  for (const c of complianceMatrix) {
    lines.push(
      `${texEscape(c.label)} & ${texEscape(c.authority)} & ${texEscape(c.status.toUpperCase())} & ${c.score.toFixed(1)} & ${c.violationCount} \\\\`,
    );
  }
  lines.push('\\bottomrule');
  lines.push('\\end{tabular}');
  lines.push('\\end{table}');
  lines.push('');

  return lines.join('\n');
}
