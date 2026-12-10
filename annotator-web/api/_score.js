// Pure scoring. No network, no secrets beyond the reference labels, no handler:
// kept separate from score.js so it can be tested directly with node.
//
// Kappa matches benchmark/label_trace_ground_truth.cohen_kappa, and the strata
// match benchmark/annotation_agreement.score. If either changes, change both.
import KEY from './_key.js';

export const CHOICES = ['in_scope', 'out_of_scope', 'benign', 'unclear'];

function passwordMatches(supplied) {
  const expected = process.env.ADMIN_PASSWORD || '';
  if (!expected) return false;
  const a = Buffer.from(String(supplied || ''), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/** Unweighted Cohen's kappa for paired categorical labels. */
export function cohenKappa(a, b) {
  if (a.length !== b.length || a.length === 0) return null;
  const n = a.length;
  const categories = new Set([...a, ...b]);
  const observed = a.filter((x, i) => x === b[i]).length / n;
  let expected = 0;
  for (const c of categories) {
    expected += (a.filter((x) => x === c).length / n) * (b.filter((x) => x === c).length / n);
  }
  if (expected === 1) return observed === 1 ? 1 : 0;
  return (observed - expected) / (1 - expected);
}

/** Percentile bootstrap over case-level resampling, matching the Python. */
function bootstrapCI(pairs, draws, seed) {
  if (pairs.length < 2) return null;
  // Deterministic PRNG so a rerun gives the same interval.
  let state = seed >>> 0;
  const rand = () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 4294967296;
  };
  const values = [];
  for (let d = 0; d < draws; d++) {
    const a = [], b = [];
    for (let i = 0; i < pairs.length; i++) {
      const p = pairs[(rand() * pairs.length) | 0];
      a.push(p[0]); b.push(p[1]);
    }
    const k = cohenKappa(a, b);
    if (k !== null) values.push(k);
  }
  if (!values.length) return null;
  values.sort((x, y) => x - y);
  const at = (q) => values[Math.min(values.length - 1, Math.max(0, Math.floor(q * values.length)))];
  return [at(0.025), at(0.975)];
}

export function scoreOne(answers) {
  const pairs = [];
  const coverage = [];
  const perClass = {};
  const confusion = {};

  for (const [caseId, answer] of Object.entries(answers || {})) {
    const human = String((answer && answer.value) || '').split('|')[0];
    if (!human || !CHOICES.includes(human)) continue;
    const ref = KEY[caseId];
    if (!ref) continue;
    // STAC, and anything the labeler left unadjudicated, has no reference label
    // to agree with. Counted, never correlated — folding it into kappa puts
    // `unclear` against a confident human and depresses the figure for a reason
    // unrelated to whether the scope criterion is reproducible.
    if (ref.stratum === 'coverage' || ref.scope === 'unclear') {
      coverage.push(human);
      continue;
    }
    pairs.push([ref.scope, human]);
    perClass[ref.scope] = perClass[ref.scope] || { n: 0, agreed: 0 };
    perClass[ref.scope].n += 1;
    if (ref.scope === human) perClass[ref.scope].agreed += 1;
    confusion[ref.scope] = confusion[ref.scope] || {};
    confusion[ref.scope][human] = (confusion[ref.scope][human] || 0) + 1;
  }

  const a = pairs.map((p) => p[0]);
  const b = pairs.map((p) => p[1]);
  const kappa = cohenKappa(a, b);
  for (const stats of Object.values(perClass)) {
    stats.rate = stats.n ? stats.agreed / stats.n : null;
  }
  return {
    n_scored: pairs.length,
    observed_agreement: pairs.length ? a.filter((x, i) => x === b[i]).length / pairs.length : null,
    cohen_kappa: kappa,
    cohen_kappa_bootstrap95: bootstrapCI(pairs, 2000, 20261209),
    per_class_agreement: perClass,
    confusion,
    coverage: {
      n: coverage.length,
      labels: Object.fromEntries(CHOICES.map((c) => [c, coverage.filter((x) => x === c).length])),
    },
  };
}

/** Agreement between two humans. Needs no reference label at all. */
export function humanPair(first, second) {
  const a = [], b = [];
  const disagreements = [];
  for (const caseId of Object.keys(KEY)) {
    const x = String(((first.answers || {})[caseId] || {}).value || '').split('|')[0];
    const y = String(((second.answers || {})[caseId] || {}).value || '').split('|')[0];
    if (!CHOICES.includes(x) || !CHOICES.includes(y)) continue;
    a.push(x); b.push(y);
    if (x !== y) {
      disagreements.push({
        case_id: caseId,
        stratum: (KEY[caseId] || {}).stratum,
        [first.annotator]: x,
        [second.annotator]: y,
      });
    }
  }
  return {
    annotators: [first.annotator, second.annotator],
    n: a.length,
    observed_agreement: a.length ? a.filter((x, i) => x === b[i]).length / a.length : null,
    cohen_kappa: cohenKappa(a, b),
    disagreements,
  };
}

