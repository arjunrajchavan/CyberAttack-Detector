// Small numeric helpers shared by charts, graph layout, pagination and risk scoring.

export const clamp = (value, min, max) => Math.min(max, Math.max(min, value));

/** Number(value) when it is a finite number, otherwise `fallback` (null/''/NaN/Infinity -> fallback). */
export function toFiniteNumber(value, fallback = null) {
  if (value === null || value === undefined || value === '') return fallback;
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

/** Index of the largest finite value (first one wins on ties); -1 when there is none. */
export function argMax(values) {
  let bestIndex = -1;
  let best = Number.NEGATIVE_INFINITY;
  (values ?? []).forEach((raw, index) => {
    const value = toFiniteNumber(raw);
    if (value !== null && value > best) {
      best = value;
      bestIndex = index;
    }
  });
  return bestIndex;
}

/** part / total as a percentage clamped to [min, max]; 0 when total is not usable. */
export function percentOf(part, total, { min = 0, max = 100 } = {}) {
  const p = toFiniteNumber(part);
  const t = toFiniteNumber(total);
  if (p === null || t === null || t <= 0) return 0;
  return clamp((p / t) * 100, min, max);
}

/** Number of pages needed for `total` items. */
export const pageCount = (total, size) => {
  const t = toFiniteNumber(total, 0);
  const s = toFiniteNumber(size, 0);
  return s > 0 ? Math.max(0, Math.ceil(t / s)) : 0;
};

/** Linear scale: maps `value` from [d0, d1] to [r0, r1] (flat domain -> r0). */
export function scaleLinear(value, [d0, d1], [r0, r1]) {
  if (d1 === d0) return r0;
  return r0 + ((value - d0) / (d1 - d0)) * (r1 - r0);
}

/**
 * Point where the ray from the centre of a rectangle towards `toward` leaves the
 * rectangle (plus an optional gap). Used so graph arrows start/stop exactly at a
 * node's border whatever direction they travel in.
 */
export function rectEdgePoint(center, toward, width, height, gap = 0) {
  const dx = toward.x - center.x;
  const dy = toward.y - center.y;
  if (dx === 0 && dy === 0) return { ...center };
  const scaleX = dx === 0 ? Number.POSITIVE_INFINITY : width / 2 / Math.abs(dx);
  const scaleY = dy === 0 ? Number.POSITIVE_INFINITY : height / 2 / Math.abs(dy);
  const length = Math.hypot(dx, dy);
  const travel = Math.min(scaleX, scaleY) * length + gap;
  return { x: center.x + (dx / length) * travel, y: center.y + (dy / length) * travel };
}

/**
 * risk = severity_weight x anomaly_factor x asset_criticality x stage_multiplier, clamped to 0-100.
 * Returns null unless all four inputs are real numbers, so a score is never invented.
 * The multiplier values are backend-scale factors, where anomalyFactor is 0-1.
 */
export function computeRiskScore({ severityWeight, anomalyFactor, assetCriticality, stageMultiplier } = {}) {
  const parts = [severityWeight, anomalyFactor, assetCriticality, stageMultiplier].map((value) => toFiniteNumber(value));
  if (parts.some((value) => value === null)) return null;
  const [weight, anomalyFactorValue, criticality, multiplier] = parts;
  return Math.round(clamp(weight * anomalyFactorValue * criticality * multiplier * 100, 0, 100));
}
