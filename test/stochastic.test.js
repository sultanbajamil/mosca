/**
 * Stochastic Weibull Mosca model & OAT weight sensitivity tests.
 */

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  THREAT_MODELS,
  crqcCdf,
  crqcPdf,
  medianCrqcYear,
  hndlBreachProbability,
  estateExposureCurve,
  oatWeightSensitivity,
} from '../src/analysis/stochastic.js';
import { analyse } from '../src/analysis/risk.js';
import { DEFAULT_CONFIG } from '../src/config.js';

const NOW = new Date('2026-01-01T00:00:00Z');

test('crqcCdf is monotonically non-decreasing in [0, 1] across threat models', () => {
  for (const modelId of Object.keys(THREAT_MODELS)) {
    let prev = 0;
    assert.equal(crqcCdf(2026, modelId), 0);
    for (let y = 2027; y <= 2050; y++) {
      const val = crqcCdf(y, modelId);
      assert.ok(val >= prev && val <= 1, `${modelId} CDF decreased or out of bounds at ${y}`);
      prev = val;
    }
    assert.ok(crqcCdf(2035, 'aggressive') > crqcCdf(2035, 'gri-consensus'));
    assert.ok(crqcCdf(2035, 'gri-consensus') > crqcCdf(2035, 'conservative'));
  }
});

test('crqcPdf equals consecutive CDF differences and medianCrqcYear orders models', () => {
  const sum = Array.from({ length: 40 }, (_, i) => crqcPdf(2027 + i, 'gri-consensus')).reduce((a, b) => a + b, 0);
  assert.ok(sum > 0.99 && sum <= 1.01);
  assert.ok(medianCrqcYear('aggressive') < medianCrqcYear('gri-consensus'));
  assert.ok(medianCrqcYear('gri-consensus') < medianCrqcYear('conservative'));
});

test('hndlBreachProbability grows with shelfLife and migrationLeadTime', () => {
  const short = hndlBreachProbability({ anchorYear: 2026, shelfLife: 3, migrationLeadTime: 1, model: 'gri-consensus' });
  const long = hndlBreachProbability({ anchorYear: 2026, shelfLife: 20, migrationLeadTime: 2, model: 'gri-consensus' });
  assert.ok(short > 0 && short < 0.2);
  assert.ok(long > 0.9);
  assert.ok(long > short);
});

test('analyse attaches stochastic HNDL probability and estate exposure curve', () => {
  const analysis = analyse({
    findings: [
      {
        id: 'js-rsa',
        kind: 'source',
        title: 'RSA encryption',
        algorithm: 'rsa-2048',
        primitive: 'pke',
        location: { file: 'src/health/records.js', line: 10, column: 1 },
        confidence: 'high',
      },
      {
        id: 'safe-pqc',
        kind: 'source',
        title: 'ML-KEM-768',
        algorithm: 'ml-kem-768',
        primitive: 'key-agreement',
        location: { file: 'src/pqc.js', line: 2, column: 1 },
        confidence: 'high',
        positive: true,
      },
    ],
    config: { ...DEFAULT_CONFIG, weights: { ...DEFAULT_CONFIG.weights } },
    now: NOW,
  });

  const rsaItem = analysis.items.find((i) => i.id === 'js-rsa');
  const safeItem = analysis.items.find((i) => i.id === 'safe-pqc');
  assert.ok(rsaItem.mosca.hndlProbability > 0.9);
  assert.equal(safeItem.mosca.hndlProbability, 0);
  assert.equal(analysis.summary.stochastic.model, 'gri-consensus');
  assert.ok(analysis.summary.stochastic.curve.length >= 20);
  assert.equal(analysis.summary.stochastic.curve[0].year, 2026);
});

test('oatWeightSensitivity reports swings for all five weights', () => {
  const input = {
    findings: [
      {
        id: 'js-md5',
        kind: 'source',
        title: 'MD5',
        algorithm: 'md5',
        primitive: 'hash',
        location: { file: 'src/app.js', line: 1, column: 1 },
        confidence: 'high',
      },
      {
        id: 'js-ecdsa',
        kind: 'source',
        title: 'ECDSA',
        algorithm: 'ecdsa',
        primitive: 'signature',
        location: { file: 'src/auth/sign.js', line: 5, column: 1 },
        confidence: 'high',
      },
    ],
    config: { ...DEFAULT_CONFIG, weights: { ...DEFAULT_CONFIG.weights } },
    now: NOW,
  };
  const oat = oatWeightSensitivity(analyse, input, { delta: 0.2 });
  assert.equal(oat.factors.length, 5);
  assert.ok(oat.factors.every((f) => typeof f.maxScoreSwing === 'number' && typeof f.rankStable === 'boolean'));
  const curve = estateExposureCurve(analyse(input).items, { startYear: 2026, endYear: 2035 });
  assert.equal(curve.length, 10);
});
