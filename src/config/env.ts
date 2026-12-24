import dotenv from 'dotenv';

dotenv.config();

function positiveInt(name: string, fallback: number): number {
  const parsed = Number(process.env[name]);
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : fallback;
}

export const env = {
  port: positiveInt('PORT', 4000),
  nodeEnv: process.env.NODE_ENV ?? 'development',
  allowedOrigins: (process.env.ALLOWED_ORIGINS ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
  supabaseUrl: (process.env.SUPABASE_URL ?? '').trim(),
  supabaseAnonKey: (process.env.SUPABASE_ANON_KEY ?? '').trim(),
  supabaseServiceRoleKey: (process.env.SUPABASE_SERVICE_ROLE_KEY ?? '').trim(),
  passwordResetRedirectUrl:
    (process.env.PASSWORD_RESET_REDIRECT_URL ?? 'com.arthix.erp://reset-password').trim(),
  adminEmail: (process.env.ADMIN_EMAIL ?? '').trim().toLowerCase(),
  adminPassword: process.env.ADMIN_PASSWORD ?? '',
  adminUserId: (process.env.ADMIN_USER_ID ?? '').trim(),
  jwtSecret: (process.env.JWT_SECRET ?? '').trim(),
  accessTokenTtlSeconds: positiveInt('ACCESS_TOKEN_TTL_SECONDS', 900),
  refreshTokenTtlDays: positiveInt('REFRESH_TOKEN_TTL_DAYS', 30),
  googleWebClientId: (process.env.GOOGLE_WEB_CLIENT_ID ?? '').trim(),
} as const;

export function assertSupabaseConfigured(): void {
  if (!env.supabaseUrl || !env.supabaseAnonKey) {
    throw new Error('Missing SUPABASE_URL or SUPABASE_ANON_KEY environment variables.');
  }
}

export function assertBackendAuthConfigured(): void {
  assertSupabaseConfigured();
  if (!env.supabaseServiceRoleKey) {
    throw new Error('Missing SUPABASE_SERVICE_ROLE_KEY environment variable.');
  }
  if (!env.jwtSecret || env.jwtSecret.length < 16) {
    throw new Error('Missing or too-short JWT_SECRET environment variable.');
  }
  if (!env.adminEmail || !env.adminPassword) {
    throw new Error('ADMIN_EMAIL and ADMIN_PASSWORD must be configured in backend/.env.');
  }
}

export const hasServiceRoleKey = Boolean(env.supabaseServiceRoleKey);
export const hasJwtSecret = Boolean(env.jwtSecret);
export const hasAdminCredentials = Boolean(env.adminEmail && env.adminPassword);
