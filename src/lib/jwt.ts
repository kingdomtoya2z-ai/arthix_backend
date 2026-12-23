import crypto from 'node:crypto';
import { env } from '../config/env.js';

export const BUSINESS_CATEGORIES = [
  'Industrial Hardware & Electricals',
  'Lighting & Home Retail',
  'Wholesale & Distribution',
  'Retail Store',
  'Manufacturing',
  'Textiles & Apparel',
  'Electronics & Appliances',
  'Food & Beverage',
  'Pharmaceuticals & Healthcare',
  'Logistics & Transport',
  'Construction & Building Materials',
  'Professional Services',
  'Other',
  'Retail',
  'Wholesale',
  'Trading',
  'Services',
  'E-commerce',
  'Construction',
] as const;

export interface AccessTokenPayload {
  sub: string;
  email: string;
  role: 'super_admin' | 'user';
  sid: string;
  biz: string | null;
  typ: 'access';
  iat: number;
  exp: number;
}

export interface IssuedToken {
  token: string;
  expiresAt: string;
  expiresIn: number;
}

function b64url(value: Buffer | string): string {
  return Buffer.from(value).toString('base64url');
}

function hmac(data: string): string {
  if (!env.jwtSecret) {
    throw new Error('JWT_SECRET is not configured in backend/.env.');
  }
  return crypto.createHmac('sha256', env.jwtSecret).update(data).digest('base64url');
}

/** Signs an HS256 backend access token bound to a row in app_sessions. */
export function signAccessToken(
  payload: Omit<AccessTokenPayload, 'typ' | 'iat' | 'exp'>,
  ttlSeconds: number = env.accessTokenTtlSeconds
): IssuedToken {
  const now = Math.floor(Date.now() / 1000);
  const full: AccessTokenPayload = {
    ...payload,
    typ: 'access',
    iat: now,
    exp: now + ttlSeconds,
  };
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify(full));
  const signature = hmac(`${header}.${body}`);
  return {
    token: `${header}.${body}.${signature}`,
    expiresAt: new Date(full.exp * 1000).toISOString(),
    expiresIn: ttlSeconds,
  };
}

/** Verifies signature, expiry and claim shape of a backend access token. */
export function verifyAccessToken(token: string): AccessTokenPayload | null {
  try {
    if (!env.jwtSecret) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, body, signature] = parts;
    const expected = hmac(`${header}.${body}`);
    const sigBuf = Buffer.from(signature);
    const expBuf = Buffer.from(expected);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }
    const headerJson = JSON.parse(Buffer.from(header, 'base64url').toString('utf8')) as { alg?: string };
    if (headerJson.alg !== 'HS256') return null;
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as AccessTokenPayload;
    if (payload.typ !== 'access' || !payload.sid || !payload.sub || !payload.role) return null;
    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== 'number' || payload.exp <= now) return null;
    return payload;
  } catch {
    return null;
  }
}

export function generateOpaqueToken(): string {
  return crypto.randomBytes(48).toString('base64url');
}

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

/** Constant-time text comparison (hashes both sides so lengths never leak). */
export function timingSafeEqualText(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}
