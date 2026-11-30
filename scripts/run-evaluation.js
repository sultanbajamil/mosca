#!/usr/bin/env node
/**
 * Run MOSCA's full scientific evaluation suite and write:
 *   - evaluation/results.json
 *   - evaluation/tables.tex
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runFullEvaluation, renderLatexTables } from '../src/evaluation.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outDir = path.join(root, 'evaluation');

const result = await runFullEvaluation({ projectRoot: root });
const latex = renderLatexTables(result);

fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, 'results.json'), JSON.stringify(result, null, 2) + '\n', 'utf8');
fs.writeFileSync(path.join(outDir, 'tables.tex'), latex, 'utf8');

const o = result.corpus.overall;
console.log(
  `MOSCA evaluation complete: ${result.corpus.totalCases} cases · ` +
    `TP=${o.tp} FP=${o.fp} FN=${o.fn} TN=${o.tn} · ` +
    `Precision=${o.precision.toFixed(3)} Recall=${o.recall.toFixed(3)} F1=${o.f1.toFixed(3)} FPR=${o.fpr.toFixed(3)}`,
);
console.log(
  `Benchmark (${result.performance.target}): ${result.performance.meanMs} ms mean · ` +
    `${result.performance.filesPerSec} files/s · ${result.performance.peakRssMb} MB RSS`,
);
for (const v of result.corpus.verdicts.filter((x) => !x.passed)) {
  console.error(`  FAIL ${v.id} (${v.file}): outcome=${v.outcome}, expected=${JSON.stringify(v.expectedAlgorithms)}, got=${JSON.stringify(v.detectedAlgorithms)}`);
}
if (o.f1 < 0.95) process.exit(1);
