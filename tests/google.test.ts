import { describe, expect, it } from 'vitest';
import { verifyGoogleIdToken } from '../src/lib/google.js';
import { AppError } from '../src/lib/errors.js';

const CLIENT_ID = 'test-web-client.apps.googleusercontent.com';

function tokenInfo(
  overrides: Record<string, unknown> = {},
  status = 200
): Response {
  return new Response(
    JSON.stringify({
      aud: CLIENT_ID,
      iss: 'https://accounts.google.com',
      exp: '2000000000',
      email: 'Owner@Example.com',
      email_verified: 'true',
      sub: 'google-user-123',
      ...overrides,
    }),
    { status, headers: { 'content-type': 'application/json' } }
  );
}

function fetchReturning(response: Response): typeof fetch {
  return (async () => response) as unknown as typeof fetch;
}

async function expectCode(promise: Promise<unknown>, code: string, status?: number) {
  let caught: unknown;
  try {
    await promise;
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(AppError);
  const appError = caught as AppError;
  expect(appError.code).toBe(code);
  if (status !== undefined) expect(appError.statusCode).toBe(status);
}

describe('verifyGoogleIdToken', () => {
  it('accepts a valid Google token and normalizes the email', async () => {
    const identity = await verifyGoogleIdToken('valid-token', {
      clientId: CLIENT_ID,
      expectedEmail: 'owner@example.com',
      nowSeconds: 1000,
      fetchImpl: fetchReturning(tokenInfo()),
    });
    expect(identity).toEqual({ email: 'owner@example.com', sub: 'google-user-123' });
  });

  it('rejects a token minted for a different OAuth client', async () => {
    await expectCode(
      verifyGoogleIdToken('valid-token', {
        clientId: CLIENT_ID,
        nowSeconds: 1000,
        fetchImpl: fetchReturning(tokenInfo({ aud: 'other-client' })),
      }),
      'INVALID_GOOGLE_TOKEN',
      401
    );
  });

  it('rejects expired tokens and unverified emails', async () => {
    await expectCode(
      verifyGoogleIdToken('expired-token', {
        clientId: CLIENT_ID,
        nowSeconds: 2000000001,
        fetchImpl: fetchReturning(tokenInfo()),
      }),
      'INVALID_GOOGLE_TOKEN',
      401
    );
    await expectCode(
      verifyGoogleIdToken('unverified-token', {
        clientId: CLIENT_ID,
        nowSeconds: 1000,
        fetchImpl: fetchReturning(tokenInfo({ email_verified: 'false' })),
      }),
      'GOOGLE_EMAIL_NOT_VERIFIED',
      401
    );
  });

  it('rejects an email mismatch between the client claim and verified token', async () => {
    await expectCode(
      verifyGoogleIdToken('valid-token', {
        clientId: CLIENT_ID,
        expectedEmail: 'someone-else@example.com',
        nowSeconds: 1000,
        fetchImpl: fetchReturning(tokenInfo()),
      }),
      'GOOGLE_EMAIL_MISMATCH',
      401
    );
  });

  it('maps provider rejection and outage to clear errors', async () => {
    await expectCode(
      verifyGoogleIdToken('bad-token', {
        clientId: CLIENT_ID,
        nowSeconds: 1000,
        fetchImpl: fetchReturning(tokenInfo({}, 400)),
      }),
      'INVALID_GOOGLE_TOKEN',
      401
    );
    await expectCode(
      verifyGoogleIdToken('valid-token', {
        clientId: CLIENT_ID,
        nowSeconds: 1000,
        fetchImpl: (async () => {
          const err = new Error('timed out');
          err.name = 'TimeoutError';
          throw err;
        }) as unknown as typeof fetch,
      }),
      'GOOGLE_VERIFICATION_UNAVAILABLE',
      503
    );
  });

  it('refuses to verify when no client id is configured', async () => {
    await expectCode(
      verifyGoogleIdToken('valid-token', {
        clientId: '',
        nowSeconds: 1000,
        fetchImpl: fetchReturning(tokenInfo()),
      }),
      'GOOGLE_SIGN_IN_NOT_CONFIGURED',
      503
    );
  });
});
