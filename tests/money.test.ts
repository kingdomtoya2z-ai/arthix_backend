import { describe, expect, it } from 'vitest';
import { computeLineTotals, computeMovingWac, divRoundHalfUp, fromPaise, toPaise } from '../src/lib/money.js';

describe('ARTHIX exact money math', () => {
  it('converts rupees <-> paise without floating-point drift', () => {
    expect(toPaise(19.99)).toBe(1999);
    expect(fromPaise(1999)).toBe(19.99);
    expect(fromPaise(toPaise(0.1) + toPaise(0.2))).toBe(0.3);
  });

  it('uses half-up integer rounding', () => {
    expect(divRoundHalfUp(5, 2)).toBe(3);
    expect(divRoundHalfUp(-5, 2)).toBe(-3);
  });

  it('computes line totals with discount and GST accurately', () => {
    const res = computeLineTotals({
      quantity: 3,
      unitPrice: 100,
      discount: 30,
      gstRate: 18,
      applyGst: true,
    });
    expect(res.gross).toBe(300);
    expect(res.taxable).toBe(270);
    expect(res.tax).toBe(48.6);
    expect(res.total).toBe(318.6);
  });

  it('omits GST when applyGst is false', () => {
    const res = computeLineTotals({
      quantity: 2,
      unitPrice: 250,
      gstRate: 18,
      applyGst: false,
    });
    expect(res.tax).toBe(0);
    expect(res.total).toBe(500);
  });

  it('computes moving weighted-average cost (WAC)', () => {
    const wac = computeMovingWac({
      existingStock: 10,
      existingWac: 100,
      incomingQty: 10,
      incomingLandedUnitCost: 120,
    });
    expect(wac).toBe(110);
  });
});
