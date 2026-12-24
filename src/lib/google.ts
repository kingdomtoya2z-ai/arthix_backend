import { env } from '../config/env.js';
import { AppError } from './errors.js';

const TOKENINFO_URL = 'https://oauth2.googleapis.com/tokeninfo';
const VERIFY_TIMEOUT_MS = 8000;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const VALID_ISSUERS = new Set(['accounts.google.com', 'https://accounts.google.com']);

export interface GoogleIdentity {
  email: string;
  sub: string;
}

interface GoogleTokenInfo {
  aud?: unknown;
  iss?: unknown;
  exp?: unknown;
  email?: unknown;
  email_verified?: unknown;
  sub?: unknown;
}

export interface VerifyGoogleOptions {
  clientId?: string;
  expectedEmail?: string;
  fetchImpl?: typeof fetch;
  nowSeconds?: number;
}

function invalidGoogleToken(message = 'Google sign-in could not be verified. Please try again.'): AppError {
  return new AppError(401, message, 'INVALID_GOOGLE_TOKEN');
}

/**
 * Verifies a Google ID token with Google itself before trusting its email.
 *
 * The client only forwards the token minted by Google Play Services/Credential
 * Manager; it never asserts an identity. We validate the audience matches our
 * web OAuth client, the issuer is Google, the token is unexpired, and the
 * email is verified before returning the normalized address.
 */
export async function verifyGoogleIdToken(
  idToken: string,
  opts: VerifyGoogleOptions = {}
): Promise<GoogleIdentity> {
  const clientId = (opts.clientId ?? env.googleWebClientId).trim();
  if (!clientId) {
    throw new AppError(
      503,
      'Google sign-in is not configured on the server yet. Please sign in with your email and password.',
      'GOOGLE_SIGN_IN_NOT_CONFIGURED'
    );
  }

  const token = idToken.trim();
  if (!token) throw invalidGoogleToken();

  const fetchImpl = opts.fetchImpl ?? fetch;
  let res: Response;
  try {
    res = await fetchImpl(
      `${TOKENINFO_URL}?id_token=${encodeURIComponent(token)}`,
      {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(VERIFY_TIMEOUT_MS),
      }
    );
  } catch (err) {
    const name = err instanceof Error ? err.name : '';
    const timedOut = name === 'TimeoutError' || name === 'AbortError';
    throw new AppError(
      503,
      timedOut
        ? 'Google sign-in verification timed out. Please try again or use your email and password.'
        : 'Google sign-in verification is temporarily unavailable. Please try again or use your email and password.',
      'GOOGLE_VERIFICATION_UNAVAILABLE'
    );
  }

  if (!res.ok) {
    // 400/401/403 are what Google returns for expired, tampered or wrong-audience
    // tokens. Do not pass provider internals through to the client.
    throw invalidGoogleToken();
  }

  let info: GoogleTokenInfo;
  try {
    info = (await res.json()) as GoogleTokenInfo;
  } catch {
    throw invalidGoogleToken();
  }

  const aud = typeof info.aud === 'string' ? info.aud.trim() : '';
  if (!aud || aud !== clientId) throw invalidGoogleToken();

  const iss = typeof info.iss === 'string' ? info.iss.trim() : '';
  if (!VALID_ISSUERS.has(iss)) throw invalidGoogleToken();

  const exp = typeof info.exp === 'number' ? info.exp : Number(info.exp);
  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(exp) || exp <= now) throw invalidGoogleToken();

  const emailVerified = info.email_verified === true || info.email_verified === 'true';
  if (!emailVerified) {
    throw new AppError(
      401,
      'Your Google email address is not verified. Please verify it with Google and try again.',
      'GOOGLE_EMAIL_NOT_VERIFIED'
    );
  }

  const email = typeof info.email === 'string' ? info.email.trim().toLowerCase() : '';
  if (!email || !EMAIL_RE.test(email)) throw invalidGoogleToken();

  const sub = typeof info.sub === 'string' ? info.sub.trim() : '';
  if (!sub) throw invalidGoogleToken();

  const expected = opts.expectedEmail?.trim().toLowerCase();
  if (expected && expected !== email) {
    throw new AppError(
      401,
      'The selected Google account did not match the expected email. Please try again.',
      'GOOGLE_EMAIL_MISMATCH'
    );
  }

  return { email, sub };
}
