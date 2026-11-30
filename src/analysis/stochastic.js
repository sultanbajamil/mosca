/**
 * MOSCA - stochastic risk model and sensitivity analysis
 * ======================================================
 *
 * Classical Mosca analysis models CRQC arrival as a point estimate Z:
 *
 *   exposed  <=>  x + y > Z - anchorYear
 *
 * In reality, CRQC arrival Z is an uncertain future event. Following the
 * Global Risk Institute (GRI) Quantum Threat Timeline expert elicitations,
 * this module models Z as a continuous Weibull-distributed random variable
 * shifted to a baseline year t0:
 *
 *   F_Z(t) = P(Z <= t) = 1 - exp( -((max(0, t - t0)) / lambda)^k )
 *
 * For a finding anchored at `anchorYear` with confidentiality shelf life `x`
 * and migration lead time `y`, the Harvest-Now-Decrypt-Later (HNDL) breach
 * probability is:
 *
 *   P_HNDL = P(Z <= anchorYear + x + y) = F_Z(anchorYear + x + y)
 *
 * This module also provides one-at-a-time (OAT) weight perturbation analysis
 * to quantify how sensitive the Quantum Readiness Index (QRI) and score
 * distribution are to the five scoring weights.
 */

export const THREAT_MODELS = {
  aggressive: {
    id: 'aggressive',
    label: 'Aggressive CRQC (early fault-tolerant arrival)',
    t0: 2026,
    lambda: 7.5,
    k: 2.2,
    note: 'Calibrated to upper-tail expert estimates (~50% CRQC probability around 2032).',
  },
  'gri-consensus': {
    id: 'gri-consensus',
    label: 'GRI Consensus (Weibull)',
    t0: 2026,
    lambda: 12.8,
    k: 2.4,
    note: 'Calibrated to Global Risk Institute Quantum Threat Timeline consensus (~50% probability by ~2037).',
  },
  conservative: {
    id: 'conservative',
    label: 'Conservative CRQC (extended horizon)',
    t0: 2026,
    lambda: 17.5,
    k: 2.6,
    note: 'Calibrated to sceptical fault-tolerant scaling estimates (~50% probability around 2041).',
  },
};

function resolveThreatModel(modelId = 'gri-consensus') {
  return THREAT_MODELS[modelId] || THREAT_MODELS['gri-consensus'];
}

function round4(n) {
  return Math.round(n * 10000) / 10000;
}

function round1(n) {
  return Math.round(n * 10) / 10;
}

/**
 * Cumulative distribution function P(Z <= year) for CRQC arrival.
 * @param {number} year
 * @param {string} [modelId]
 * @returns {number} probability in [0, 1]
 */
export function crqcCdf(year, modelId = 'gri-consensus') {
  const m = resolveThreatModel(modelId);
  const dt = Number(year) - m.t0;
  if (!Number.isFinite(dt) || dt <= 0) return 0;
  const val = 1 - Math.exp(-Math.pow(dt / m.lambda, m.k));
  return round4(Math.max(0, Math.min(1, val)));
}

/**
 * Annual probability mass P(year - 1 < Z <= year).
 * @param {number} year
 * @param {string} [modelId]
 * @returns {number}
 */
export function crqcPdf(year, modelId = 'gri-consensus') {
  return round4(Math.max(0, crqcCdf(year, modelId) - crqcCdf(year - 1, modelId)));
}

/**
 * Median CRQC arrival year (50th percentile) under the chosen Weibull model.
 * @param {string} [modelId]
 * @returns {number}
 */
export function medianCrqcYear(modelId = 'gri-consensus') {
  const m = resolveThreatModel(modelId);
  return round1(m.t0 + m.lambda * Math.pow(Math.LN2, 1 / m.k));
}

/**
 * Compute HNDL breach probability P(Z <= anchorYear + shelfLife + migrationLeadTime).
 * @param {{anchorYear:number, shelfLife:number, migrationLeadTime:number, model?:string}} params
 * @returns {number} probability in [0, 1]
 */
export function hndlBreachProbability({
  anchorYear,
  shelfLife,
  migrationLeadTime,
  model = 'gri-consensus',
}) {
  const horizon = Number(anchorYear) + Number(shelfLife || 0) + Number(migrationLeadTime || 0);
  if (!Number.isFinite(horizon)) return 0;
  return crqcCdf(horizon, model);
}

/**
 * Compute an estate-wide stochastic exposure curve across [startYear, endYear].
 * For each candidate CRQC year y:
 *  - crqcProbability: P(Z <= y)
 *  - exposedConfidentialityCount: actionable confidentiality items with anchor + x + l > y
 *  - exposedTotalCount: all actionable non-safe items with anchor + x + l > y
 *  - expectedHndlLossIndex: mean HNDL breach probability across actionable items
 *
 * @param {object[]} items enriched items
 * @param {{startYear?:number, endYear?:number, model?:string}} [opts]
 */
export function estateExposureCurve(items = [], { startYear = 2026, endYear = 2045, model = 'gri-consensus' } = {}) {
  const actionable = items.filter((i) => !i.positive && i.quantum !== 'safe');
  const confidentialityItems = actionable.filter(
    (i) => i.mosca?.kind === 'confidentiality' || ['key-agreement', 'pke', 'symmetric', 'kdf'].includes(i.primitive),
  );

  const curve = [];
  for (let year = startYear; year <= endYear; year++) {
    const crqcProbability = crqcCdf(year, model);
    let exposedTotalCount = 0;
    let exposedConfidentialityCount = 0;

    for (const item of actionable) {
      const anchor = Number.isFinite(Number(item.mosca?.anchorYear)) ? Number(item.mosca.anchorYear) : startYear;
      const horizon = anchor + (Number(item.shelfLife) || 0) + (Number(item.leadTime) || 0);
      if (horizon > year) exposedTotalCount++;
    }
    for (const item of confidentialityItems) {
      const anchor = Number.isFinite(Number(item.mosca?.anchorYear)) ? Number(item.mosca.anchorYear) : startYear;
      const horizon = anchor + (Number(item.shelfLife) || 0) + (Number(item.leadTime) || 0);
      if (horizon > year) exposedConfidentialityCount++;
    }

    const active = confidentialityItems.length ? confidentialityItems : actionable;
    const meanProb =
      active.length === 0
        ? 0
        : active.reduce((sum, item) => {
            const anchor = Number.isFinite(Number(item.mosca?.anchorYear)) ? Number(item.mosca.anchorYear) : startYear;
            const prob = hndlBreachProbability({
              anchorYear: anchor,
              shelfLife: item.shelfLife,
              migrationLeadTime: item.leadTime,
              model,
            });
            return sum + prob;
          }, 0) / active.length;

    curve.push({
      year,
      crqcProbability,
      crqcAnnualDensity: crqcPdf(year, model),
      exposedConfidentialityCount,
      exposedTotalCount,
      expectedHndlLossIndex: round4(meanProb),
    });
  }
  return curve;
}

/** Normalise a weights object so all components sum to 1.0. */
function normaliseWeights(weights) {
  const keys = Object.keys(weights);
  const total = keys.reduce((sum, k) => sum + Math.max(0, Number(weights[k]) || 0), 0);
  if (total <= 0) return { ...weights };
  const out = {};
  for (const k of keys) {
    out[k] = Math.round(((Math.max(0, Number(weights[k]) || 0) / total) * 10000)) / 10000;
  }
  return out;
}

/**
 * One-at-a-Time (OAT) sensitivity analysis on the five risk scoring weights.
 * Perturbs each weight by ±delta (default ±20%), re-normalises the weight vector
 * to sum to 1, and records the effect on mean actionable finding score and
 * critical/high item count.
 *
 * @param {Function} analyseFn `analyse` function from `./risk.js`
 * @param {{findings:object[], endpoints?:object[], sshEndpoints?:object[], capturedSessions?:object[], config:object, now?:Date}} input
 * @param {{delta?:number}} [opts]
 */
export function oatWeightSensitivity(analyseFn, input, { delta = 0.2 } = {}) {
  const baseAnalysis = analyseFn(input);
  const baseWeights = input.config.weights;
  const meanScore = (a) => {
    const act = a.items.filter((i) => !i.positive);
    return act.length === 0 ? 0 : round1(act.reduce((s, i) => s + i.score, 0) / act.length);
  };
  const criticalOrHigh = (a) =>
    a.items.filter((i) => !i.positive && (i.severity === 'critical' || i.severity === 'high')).length;

  const baseMeanScore = meanScore(baseAnalysis);
  const baseCritHigh = criticalOrHigh(baseAnalysis);

  const factors = Object.keys(baseWeights).map((key) => {
    const lowRaw = { ...baseWeights, [key]: baseWeights[key] * (1 - delta) };
    const highRaw = { ...baseWeights, [key]: baseWeights[key] * (1 + delta) };
    const lowW = normaliseWeights(lowRaw);
    const highW = normaliseWeights(highRaw);

    const lowAnalysis = analyseFn({ ...input, config: { ...input.config, weights: lowW } });
    const highAnalysis = analyseFn({ ...input, config: { ...input.config, weights: highW } });

    const lowMeanScore = meanScore(lowAnalysis);
    const highMeanScore = meanScore(highAnalysis);
    const lowCritHigh = criticalOrHigh(lowAnalysis);
    const highCritHigh = criticalOrHigh(highAnalysis);

    return {
      weight: key,
      baseWeight: baseWeights[key],
      delta,
      lowMeanScore,
      baseMeanScore,
      highMeanScore,
      maxScoreSwing: round1(Math.max(Math.abs(lowMeanScore - baseMeanScore), Math.abs(highMeanScore - baseMeanScore))),
      lowCritHigh,
      baseCritHigh,
      highCritHigh,
      rankStable: lowCritHigh === baseCritHigh && highCritHigh === baseCritHigh,
    };
  });

  return {
    delta,
    baseMeanScore,
    baseCritHigh,
    baseQri: baseAnalysis.summary.quantumReadinessIndex,
    factors,
  };
}
