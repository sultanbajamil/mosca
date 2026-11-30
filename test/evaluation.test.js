/**
 * Scientific evaluation harness & LaTeX generator tests.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  evaluateCorpus,
  benchmarkPerformance,
  runFullEvaluation,
  renderLatexTables,
} from '../src/evaluation.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('evaluateCorpus achieves >= 0.95 Precision, Recall and F1 on the 44-case ground-truth corpus', () => {
  const result = evaluateCorpus({
    corpusRoot: path.join(ROOT, 'evaluation', 'corpus'),
    groundTruthPath: path.join(ROOT, 'evaluation', 'ground-truth.json'),
  });
  assert.equal(result.totalCases, 44);
  assert.ok(result.overall.precision >= 0.95, `precision ${result.overall.precision}`);
  assert.ok(result.overall.recall >= 0.95, `recall ${result.overall.recall}`);
  assert.ok(result.overall.f1 >= 0.95, `f1 ${result.overall.f1}`);
  assert.equal(result.overall.fp, 0);
  assert.ok(result.byLayer.source && result.byLayer.config && result.byLayer.artifact && result.byLayer.dependency);
});

test('benchmarkPerformance measures throughput and memory on examples/vulnerable-app', async () => {
  const perf = await benchmarkPerformance({
    targetRoot: path.join(ROOT, 'examples', 'vulnerable-app'),
    iterations: 2,
  });
  assert.ok(perf.filesScanned >= 10);
  assert.ok(perf.findingsCount >= 50);
  assert.ok(perf.meanMs > 0);
  assert.ok(perf.filesPerSec > 0);
  assert.ok(perf.peakRssMb > 0);
});

test('runFullEvaluation and renderLatexTables emit valid booktabs tables', async () => {
  const evalResult = await runFullEvaluation({ projectRoot: ROOT, iterations: 2 });
  assert.equal(evalResult.complianceMatrix.length, 6);
  assert.equal(evalResult.threatComparison.length, 3);
  assert.equal(evalResult.oatSensitivity.factors.length, 5);

  const tex = renderLatexTables(evalResult);
  assert.match(tex, /\\toprule/);
  assert.match(tex, /\\bottomrule/);
  assert.match(tex, /tab:mosca-detection-layers/);
  assert.match(tex, /tab:mosca-oat-sensitivity/);
  assert.match(tex, /BSI TR-02102/);
  assert.match(tex, /EU PQC Roadmap/);
});
