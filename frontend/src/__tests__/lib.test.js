import { describe, expect, it } from 'vitest';
import { argMax, clamp, computeRiskScore, pageCount, percentOf, rectEdgePoint, scaleLinear, toFiniteNumber } from '../lib/math.js';
import { formatUtc, shortUtc, toEpoch } from '../lib/format.js';
import { buildSearchText, matchesQuery } from '../lib/search.js';
import { getAlertDetails, pickPrimaryIncident } from '../lib/overview.js';

describe('math', () => {
  it('handles bad numbers safely', () => {
    expect(toFiniteNumber('12')).toBe(12);
    expect(toFiniteNumber(null, 5)).toBe(5);
    expect(toFiniteNumber('abc')).toBeNull();
    expect(clamp(150, 0, 100)).toBe(100);
    expect(percentOf(1, 0)).toBe(0);
    expect(percentOf(3, 6)).toBe(50);
    expect(pageCount(21, 10)).toBe(3);
    expect(pageCount(0, 10)).toBe(0);
    expect(scaleLinear(5, [0, 10], [20, 620])).toBe(320);
    expect(scaleLinear(1, [3, 3], [20, 620])).toBe(20);
  });
  it('finds the peak wherever it is', () => {
    expect(argMax([10, 90, 40])).toBe(1);
    expect(argMax([])).toBe(-1);
    expect(argMax([null, 'x'])).toBe(-1);
  });
  it('graph edges leave the node border in any direction', () => {
    // vertical neighbour: border is half the HEIGHT away, not half the width
    const p = rectEdgePoint({ x: 100, y: 100 }, { x: 100, y: 300 }, 188, 72);
    expect(p).toEqual({ x: 100, y: 136 });
    const q = rectEdgePoint({ x: 100, y: 100 }, { x: 400, y: 100 }, 188, 72);
    expect(q).toEqual({ x: 194, y: 100 });
  });
  it('only computes a risk score from complete inputs', () => {
    expect(computeRiskScore({ severityWeight: 1, anomalyFactor: 0.88, assetCriticality: 1, stageMultiplier: 1 })).toBe(88);
    expect(computeRiskScore({ severityWeight: 1, anomalyFactor: 0.9 })).toBeNull();
    expect(computeRiskScore({ severityWeight: 2, anomalyFactor: 0.9, assetCriticality: 2, stageMultiplier: 2 })).toBe(100);
    expect(computeRiskScore({ severityWeight: 1, anomalyScore: 0.8, assetCriticality: 1, stageMultiplier: 1 })).toBeNull();
  });
});

describe('format + search', () => {
  it('formats timestamps with and without seconds', () => {
    expect(formatUtc('2026-12-16T10:24:31Z')).toBe('2026-12-16 10:24:31 UTC');
    expect(formatUtc('2026-12-16T10:08Z')).toBe('2026-12-16 10:08 UTC');
    expect(formatUtc(null)).toBe('Timestamp unavailable');
    expect(shortUtc('2026-12-16T10:24:31Z')).toBe('10:24 UTC');
    expect(shortUtc('10:02 UTC')).toBe('10:02 UTC');
  });
  it('sorts both ISO and clock-time values', () => {
    expect(toEpoch('10:02 UTC', '2026-12-16')).toBe(Date.parse('2026-12-16T10:02:00Z'));
    expect(toEpoch('2026-12-16T10:02:00Z')).toBe(Date.parse('2026-12-16T10:02:00Z'));
    expect(toEpoch('nonsense')).toBe(0);
  });
  it('search looks at values, not field names, and ANDs the terms', () => {
    const event = { id: 'EV-1', severity: 'HIGH', description: 'Archive created on db-report-02' };
    expect(matchesQuery(buildSearchText(event), 'severity')).toBe(false);
    expect(matchesQuery(buildSearchText(event), 'archive db-report')).toBe(true);
    expect(matchesQuery(buildSearchText(event), 'archive missing')).toBe(false);
    expect(matchesQuery('anything', '   ')).toBe(true);
  });
});

describe('overview helpers', () => {
  it('never throws for unknown stages or a missing incident', () => {
    const details = getAlertDetails({ stage: 'Brand New Stage', risk: 140 }, null);
    expect(details.staticGuidance.length).toBeGreaterThan(0);
    expect(details.riskFactors[0].value).toBe(100);
  });
  it('does not fabricate missing alert risk indicators', () => {
    const details = getAlertDetails({ stage: 'Collection' }, null);
    expect(details.riskFactors).toEqual([]);
    expect(details.staticGuidance.length).toBeGreaterThan(0);
  });
  it('picks the highest-risk incident', () => {
    expect(pickPrimaryIncident([{ id: 'a', riskScore: 40 }, { id: 'b', riskScore: 90 }, { id: 'c', riskScore: null }]).id).toBe('b');
    expect(pickPrimaryIncident([])).toBeNull();
  });
});
