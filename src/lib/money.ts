/**
 * Exact integer minor-unit (paise) math to prevent IEEE-754 floating-point drift.
 */
export function toPaise(amount: number | string): number {
  const num = typeof amount === 'string' ? Number(amount) : amount;
  if (!Number.isFinite(num)) {
    throw new Error(`Invalid monetary value: ${amount}`);
  }
  return Math.round(num * 100);
}

export function fromPaise(paise: number): number {
  return Number((paise / 100).toFixed(2));
}

export function divRoundHalfUp(numerator: number, denominator: number): number {
  if (denominator === 0) return 0;
  const sign = (numerator < 0) !== (denominator < 0) ? -1 : 1;
  const n = Math.abs(Math.trunc(numerator));
  const d = Math.abs(Math.trunc(denominator));
  const q = Math.floor(n / d);
  const r = n % d;
  return sign * (r * 2 >= d ? q + 1 : q);
}

export function computeLineTotals(input: {
  quantity: number;
  unitPrice: number;
  discount?: number;
  gstRate?: number;
  applyGst?: boolean;
}) {
  const qtyMilli = Math.round(input.quantity * 1000);
  if (qtyMilli <= 0) throw new Error('Quantity must be greater than zero.');
  const unitPaise = toPaise(input.unitPrice);
  if (unitPaise < 0) throw new Error('Unit price cannot be negative.');
  const discountPaise = toPaise(input.discount ?? 0);
  if (discountPaise < 0) throw new Error('Discount cannot be negative.');

  const grossPaise = divRoundHalfUp(unitPaise * qtyMilli, 1000);
  if (discountPaise > grossPaise) {
    throw new Error('Line discount cannot exceed gross amount.');
  }
  const taxablePaise = grossPaise - discountPaise;
  const effectiveGst = input.applyGst === false ? 0 : Math.min(Math.max(input.gstRate ?? 0, 0), 100);
  const gstBps = Math.round(effectiveGst * 100);
  const taxPaise = divRoundHalfUp(taxablePaise * gstBps, 10000);
  const totalPaise = taxablePaise + taxPaise;

  return {
    gross: fromPaise(grossPaise),
    taxable: fromPaise(taxablePaise),
    tax: fromPaise(taxPaise),
    total: fromPaise(totalPaise),
  };
}

export function computeMovingWac(params: {
  existingStock: number;
  existingWac: number;
  incomingQty: number;
  incomingLandedUnitCost: number;
}): number {
  const existingQtyMilli = Math.max(0, Math.round(params.existingStock * 1000));
  const incomingQtyMilli = Math.round(params.incomingQty * 1000);
  const totalQtyMilli = existingQtyMilli + incomingQtyMilli;
  if (totalQtyMilli <= 0) {
    return fromPaise(toPaise(params.incomingLandedUnitCost));
  }
  const existingVal = existingQtyMilli * toPaise(params.existingWac);
  const incomingVal = incomingQtyMilli * toPaise(params.incomingLandedUnitCost);
  return fromPaise(divRoundHalfUp(existingVal + incomingVal, totalQtyMilli));
}
