import type { SupabaseClient } from '@supabase/supabase-js';
import { env } from '../config/env.js';
import { AppError, ForbiddenError, NotFoundError, UnauthorizedError } from './errors.js';
import {
  generateOpaqueToken,
  hashToken,
  signAccessToken,
  type IssuedToken,
} from './jwt.js';

export type ArthixRole = 'super_admin' | 'user';
export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'deactivated';

export interface ProfileRow {
  id: string;
  full_name: string;
  email: string;
  phone: string;
  username?: string | null;
  company_name?: string | null;
  gstin?: string | null;
  pan?: string | null;
  category?: string | null;
  address?: string | null;
  avatar_url?: string | null;
  approval_status: ApprovalStatus;
  is_active: boolean;
  rejection_reason?: string | null;
  approved_at?: string | null;
  deactivated_at?: string | null;
  last_login_at?: string | null;
  created_at: string;
  updated_at?: string;
}

export interface BusinessRow {
  id: string;
  owner_id: string;
  company_name: string;
  owner_name: string;
  email: string;
  phone: string;
  category: string;
  gst_number: string;
  address: string;
  city?: string | null;
  state?: string | null;
  pin_code?: string | null;
  country?: string | null;
  website?: string | null;
  description?: string | null;
  start_date: string;
  financial_year?: string | null;
  invoice_prefix?: string | null;
  next_invoice_seq?: number | null;
  created_at?: string;
  updated_at?: string;
}

export interface SubscriptionRow {
  id: string;
  user_id: string;
  business_id?: string | null;
  plan_name?: string | null;
  monthly_amount?: number | string | null;
  status?: string | null;
  current_period_start?: string | null;
  current_period_end?: string | null;
  next_billing_date?: string | null;
  billing_cycle_days?: number | null;
  notes?: string | null;
  created_at?: string;
  updated_at?: string;
}

export interface SessionRow {
  id: string;
  user_id: string;
  email: string;
  role: ArthixRole;
  business_id: string | null;
  device_id: string;
  device_label?: string | null;
  refresh_token_hash: string;
  created_at: string;
  last_seen_at: string;
  last_refreshed_at?: string | null;
  expires_at: string;
  revoked_at?: string | null;
  revoked_reason?: string | null;
}

const istDateFmt = new Intl.DateTimeFormat('en-CA', {
  timeZone: 'Asia/Kolkata',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
});

/** Today's date in India as YYYY-MM-DD. */
export function todayIst(): string {
  return istDateFmt.format(new Date());
}

export function addDaysIst(days: number, from: string = todayIst()): string {
  const d = new Date(`${from}T00:00:00.000Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

export function dateOnly(value: string | null | undefined): string | null {
  if (!value) return null;
  const raw = String(value).trim();
  if (!raw) return null;
  return raw.slice(0, 10);
}

export function isoFromDateOnly(value: string | null | undefined): string | null {
  const d = dateOnly(value);
  return d ? `${d}T00:00:00.000Z` : null;
}

export function daysBetween(fromDate: string, toDate: string): number {
  const from = Date.parse(`${fromDate}T00:00:00.000Z`);
  const to = Date.parse(`${toDate}T00:00:00.000Z`);
  if (Number.isNaN(from) || Number.isNaN(to)) return 0;
  return Math.round((to - from) / 86_400_000);
}

/** Throws a clear error when the production migration has not been applied. */
export function throwIfMigrationMissing(
  error: { code?: string | null; message?: string | null } | null | undefined
): void {
  if (!error) return;
  const code = error.code ?? '';
  const message = (error.message ?? '').toLowerCase();
  const missingColumn =
    code === '42703' ||
    code === '42P01' ||
    code === 'PGRST204' ||
    code === 'PGRST205' ||
    message.includes('schema cache') ||
    message.includes('does not exist') ||
    message.includes('could not find the table') ||
    message.includes('could not find the column');
  if (missingColumn) {
    throw new AppError(
      503,
      'Database migration 004_arthix_production.sql has not been applied in Supabase. Run it in the Supabase SQL Editor and restart the backend.',
      'MIGRATION_REQUIRED'
    );
  }
}

export function effectiveSubscriptionStatus(
  sub: Pick<SubscriptionRow, 'next_billing_date' | 'status'> | null | undefined
): 'active' | 'due' | 'overdue' {
  const due = dateOnly(sub?.next_billing_date);
  const today = todayIst();
  if (due) {
    if (due < today) return 'overdue';
    if (due === today) return 'due';
    return 'active';
  }
  if (sub?.status === 'overdue') return 'overdue';
  return 'active';
}

export function isCycleExpired(
  sub: Pick<SubscriptionRow, 'next_billing_date'> | null | undefined
): boolean {
  const due = dateOnly(sub?.next_billing_date);
  return Boolean(due && due < todayIst());
}

export function needsRenewal(
  sub: Pick<SubscriptionRow, 'next_billing_date' | 'status'> | null | undefined
): boolean {
  const due = dateOnly(sub?.next_billing_date);
  if (!due) return true;
  return due <= todayIst();
}

export function serializeSubscription(
  sub: SubscriptionRow | null | undefined,
  business?: BusinessRow | null
): Record<string, unknown> | null {
  if (!sub) {
    return business
      ? {
          id: null,
          monthlyFee: 0,
          monthlyFeeMinor: 0,
          billingCycleDays: 30,
          nextBillingDate: null,
          status: 'overdue',
          dbStatus: 'overdue',
          currentPeriodStart: null,
          currentPeriodEnd: null,
          cycleExpired: false,
          needsRenewal: true,
        }
      : null;
  }
  const monthlyFee = Number(sub.monthly_amount ?? 0);
  const due = dateOnly(sub.next_billing_date);
  return {
    id: sub.id,
    planName: sub.plan_name ?? 'Starter',
    monthlyFee,
    monthlyFeeMinor: Math.round(monthlyFee * 100),
    billingCycleDays: Number(sub.billing_cycle_days ?? 30),
    nextBillingDate: due,
    status: effectiveSubscriptionStatus(sub),
    dbStatus: sub.status ?? 'pending',
    currentPeriodStart: dateOnly(sub.current_period_start),
    currentPeriodEnd: dateOnly(sub.current_period_end),
    cycleExpired: isCycleExpired(sub),
    needsRenewal: needsRenewal(sub),
    notes: sub.notes ?? null,
  };
}

/** Serializes a profile in the AppUser JSON shape consumed by Flutter. */
export function serializeUser(
  profile: ProfileRow | null | undefined,
  opts: {
    role: ArthixRole;
    businessId?: string | null;
    overrideStatus?: string;
  }
): Record<string, unknown> {
  const roleCode = opts.role === 'super_admin' ? 'superAdmin' : 'businessOwner';
  let status: string;
  if (opts.overrideStatus) {
    status = opts.overrideStatus;
  } else if (opts.role === 'super_admin') {
    status = 'active';
  } else if (!profile) {
    status = 'active';
  } else if (profile.approval_status === 'approved') {
    status = profile.is_active ? 'active' : 'suspended';
  } else {
    status = profile.approval_status;
  }
  const businessId = opts.businessId ?? null;
  return {
    id: profile?.id ?? env.adminUserId ?? 'admin',
    fullName: profile?.full_name ?? 'Super Admin',
    email: profile?.email ?? env.adminEmail,
    username: profile?.username ?? '',
    phone: profile?.phone ?? '',
    companyName: profile?.company_name ?? '',
    gstin: profile?.gstin ?? '',
    pan: profile?.pan ?? '',
    address: profile?.address ?? '',
    category: profile?.category ?? '',
    avatarUrl: profile?.avatar_url ?? '',
    role: roleCode,
    status,
    businessIds: opts.role === 'user' && businessId ? [businessId] : [],
    createdAt: profile?.created_at ?? new Date().toISOString(),
    passwordHash: '',
  };
}

/** Serializes a business + live subscription cycle in BusinessProfile JSON shape. */
export function serializeBusiness(
  business: BusinessRow | null | undefined,
  sub: SubscriptionRow | null | undefined,
  profile?: ProfileRow | null
): Record<string, unknown> | null {
  if (!business) return null;
  const monthlyFee = Number(sub?.monthly_amount ?? 0);
  const effectiveStatus = effectiveSubscriptionStatus(sub);
  return {
    id: business.id,
    name: business.company_name,
    ownerName: business.owner_name,
    email: business.email,
    phone: business.phone,
    address: business.address,
    category: business.category,
    gstin: business.gst_number ?? '',
    pan: profile?.pan ?? '',
    startDate: isoFromDateOnly(business.start_date) ?? new Date().toISOString(),
    financialYear: business.financial_year ?? '2026-27',
    invoicePrefix: business.invoice_prefix ?? 'ATX',
    nextInvoiceSeq: Number(business.next_invoice_seq ?? 1),
    status: 'active',
    subscriptionTier: sub?.plan_name ?? 'Starter',
    monthlyFee: Math.round(monthlyFee * 100),
    billingCycleDays: Number(sub?.billing_cycle_days ?? 30),
    nextBillingDate: isoFromDateOnly(sub?.next_billing_date),
    subscriptionStatus: effectiveStatus,
  };
}

export async function resolveAdminIdentity(admin: SupabaseClient): Promise<{
  id: string;
  email: string;
  profile: ProfileRow | null;
}> {
  let profile: ProfileRow | null = null;
  if (env.adminUserId) {
    const { data, error } = await admin
      .from('profiles')
      .select('*')
      .eq('id', env.adminUserId)
      .maybeSingle();
    throwIfMigrationMissing(error);
    if (error) throw error;
    profile = (data as ProfileRow | null) ?? null;
  }
  if (!profile && env.adminEmail) {
    const { data, error } = await admin
      .from('profiles')
      .select('*')
      .eq('email', env.adminEmail)
      .maybeSingle();
    throwIfMigrationMissing(error);
    if (error) throw error;
    profile = (data as ProfileRow | null) ?? null;
  }
  return {
    id: env.adminUserId || profile?.id || '',
    email: env.adminEmail,
    profile,
  };
}

export async function getProfileAndBusiness(
  admin: SupabaseClient,
  userId: string
): Promise<{
  profile: ProfileRow | null;
  business: BusinessRow | null;
  subscription: SubscriptionRow | null;
}> {
  const { data: profile, error: profileErr } = await admin
    .from('profiles')
    .select('*')
    .eq('id', userId)
    .maybeSingle();
  throwIfMigrationMissing(profileErr);

  const { data: business, error: businessErr } = await admin
    .from('businesses')
    .select('*')
    .eq('owner_id', userId)
    .order('created_at', { ascending: true })
    .limit(1)
    .maybeSingle();
  throwIfMigrationMissing(businessErr);

  const { data: subscription, error: subErr } = await admin
    .from('user_subscriptions')
    .select('*')
    .eq('user_id', userId)
    .order('created_at', { ascending: false })
    .limit(1)
    .maybeSingle();
  throwIfMigrationMissing(subErr);

  return {
    profile: (profile as ProfileRow | null) ?? null,
    business: (business as BusinessRow | null) ?? null,
    subscription: (subscription as SubscriptionRow | null) ?? null,
  };
}

export async function ensureSubscriptionForUser(
  admin: SupabaseClient,
  userId: string,
  businessId: string | null
): Promise<SubscriptionRow> {
  const { data: existing, error } = await admin
    .from('user_subscriptions')
    .select('*')
    .eq('user_id', userId)
    .order('created_at', { ascending: false })
    .limit(1)
    .maybeSingle();
  throwIfMigrationMissing(error);
  if (existing) {
    const row = existing as SubscriptionRow;
    if (!row.next_billing_date) {
      const start = todayIst();
      const end = addDaysIst(Number(row.billing_cycle_days ?? 30), start);
      const { data: fixed } = await admin
        .from('user_subscriptions')
        .update({
          current_period_start: row.current_period_start ?? start,
          current_period_end: row.current_period_end ?? end,
          next_billing_date: end,
        })
        .eq('id', row.id)
        .select('*')
        .single();
      if (fixed) return fixed as SubscriptionRow;
    }
    return row;
  }

  const start = todayIst();
  const end = addDaysIst(30, start);
  const { data: created, error: insertErr } = await admin
    .from('user_subscriptions')
    .insert({
      user_id: userId,
      business_id: businessId,
      plan_name: 'Starter',
      monthly_amount: 999,
      status: 'pending',
      billing_cycle_days: 30,
      current_period_start: start,
      current_period_end: end,
      next_billing_date: end,
      created_by: userId,
    })
    .select('*')
    .single();
  if (insertErr) {
    throwIfMigrationMissing(insertErr);
    throw insertErr;
  }
  return created as SubscriptionRow;
}

export interface SessionTokens {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
  expiresAt: string;
  refreshExpiresAt: string;
  sessionId: string;
}

export async function createSession(
  admin: SupabaseClient,
  opts: {
    userId: string;
    email: string;
    role: ArthixRole;
    businessId: string | null;
    deviceId: string;
    deviceLabel?: string | null;
  }
): Promise<SessionTokens> {
  const now = new Date();
  const refreshExpires = new Date(
    now.getTime() + env.refreshTokenTtlDays * 86_400_000
  );

  // Single-device policy: revoke every earlier active session for this user.
  const { error: revokeErr } = await admin
    .from('app_sessions')
    .update({
      revoked_at: now.toISOString(),
      revoked_reason: 'signed_in_elsewhere',
    })
    .eq('user_id', opts.userId)
    .is('revoked_at', null);
  throwIfMigrationMissing(revokeErr);

  const refreshToken = generateOpaqueToken();
  const sessionId = crypto.randomUUID();
  const row = {
    id: sessionId,
    user_id: opts.userId,
    email: opts.email,
    role: opts.role,
    business_id: opts.businessId,
    device_id: opts.deviceId,
    device_label: opts.deviceLabel ?? null,
    refresh_token_hash: hashToken(refreshToken),
    created_at: now.toISOString(),
    last_seen_at: now.toISOString(),
    expires_at: refreshExpires.toISOString(),
  };

  let insertErr = (
    await admin.from('app_sessions').insert(row)
  ).error as { code?: string; message?: string } | null;

  // Race with a concurrent login on the unique active-session index: revoke
  // whichever session slipped in, then insert this device's session.
  if (insertErr?.code === '23505') {
    await admin
      .from('app_sessions')
      .update({ revoked_at: new Date().toISOString(), revoked_reason: 'signed_in_elsewhere' })
      .eq('user_id', opts.userId)
      .is('revoked_at', null);
    insertErr = (await admin.from('app_sessions').insert(row)).error as
      | { code?: string; message?: string }
      | null;
  }
  if (insertErr) {
    throwIfMigrationMissing(insertErr);
    throw new Error(insertErr.message ?? 'Could not create session.');
  }

  const issued: IssuedToken = signAccessToken({
    sub: opts.userId,
    email: opts.email,
    role: opts.role,
    sid: sessionId,
    biz: opts.businessId,
  });

  return {
    accessToken: issued.token,
    refreshToken,
    expiresIn: issued.expiresIn,
    expiresAt: issued.expiresAt,
    refreshExpiresAt: refreshExpires.toISOString(),
    sessionId,
  };
}

export async function revokeSession(
  admin: SupabaseClient,
  sessionId: string,
  reason: string
): Promise<void> {
  await admin
    .from('app_sessions')
    .update({ revoked_at: new Date().toISOString(), revoked_reason: reason })
    .eq('id', sessionId)
    .is('revoked_at', null);
}

export async function revokeAllSessionsForUser(
  admin: SupabaseClient,
  userId: string,
  reason: string
): Promise<void> {
  await admin
    .from('app_sessions')
    .update({ revoked_at: new Date().toISOString(), revoked_reason: reason })
    .eq('user_id', userId)
    .is('revoked_at', null);
}

/** Loads and verifies the live account state for an authenticated user. */
export async function loadLiveUserContext(
  admin: SupabaseClient,
  userId: string
): Promise<{
  profile: ProfileRow;
  business: BusinessRow;
  subscription: SubscriptionRow;
}> {
  const { profile, business } = await getProfileAndBusiness(admin, userId);
  if (!profile) {
    throw new UnauthorizedError('Account profile not found. Please complete registration.');
  }
  if (profile.approval_status === 'pending') {
    throw new AppError(403, 'Your account is awaiting Super Admin approval.', 'APPROVAL_PENDING');
  }
  if (profile.approval_status === 'rejected') {
    throw new AppError(
      403,
      profile.rejection_reason
        ? `Your registration was rejected: ${profile.rejection_reason}`
        : 'Your registration was rejected. Please contact the administrator.',
      'APPROVAL_REJECTED'
    );
  }
  if (profile.approval_status === 'deactivated' || !profile.is_active) {
    throw new AppError(
      403,
      'Your account has been blocked or deactivated. Please contact the administrator.',
      'ACCOUNT_BLOCKED'
    );
  }
  if (!business) {
    throw new ForbiddenError('No business workspace is linked to this account. Contact the administrator.');
  }
  const subscription = await ensureSubscriptionForUser(admin, userId, business.id);
  if (isCycleExpired(subscription)) {
    throw new AppError(
      403,
      'Your monthly subscription cycle has expired. Please contact the administrator to renew.',
      'SUBSCRIPTION_DUE'
    );
  }
  return { profile, business, subscription };
}

export interface AuthPayload {
  accessToken: string;
  refreshToken: string;
  expiresIn: number;
  expiresAt: string;
  refreshExpiresAt: string;
  sessionId: string;
  user: Record<string, unknown>;
  business: Record<string, unknown> | null;
  subscription: Record<string, unknown> | null;
}

export async function buildAuthPayload(
  admin: SupabaseClient,
  opts: {
    userId: string;
    role: ArthixRole;
    email: string;
    tokens: SessionTokens;
    profile?: ProfileRow | null;
    business?: BusinessRow | null;
    subscription?: SubscriptionRow | null;
  }
): Promise<AuthPayload> {
  let profile = opts.profile ?? null;
  let business = opts.business ?? null;
  let subscription = opts.subscription ?? null;

  if (opts.role === 'super_admin') {
    if (!profile) {
      const identity = await resolveAdminIdentity(admin);
      profile = identity.profile;
    }
  } else {
    if (!profile || business === undefined) {
      const loaded = await getProfileAndBusiness(admin, opts.userId);
      profile = loaded.profile;
      business = loaded.business;
      subscription = loaded.subscription;
    }
    if (!business) {
      throw new ForbiddenError('No business workspace is linked to this account. Contact the administrator.');
    }
  }

  const businessId = opts.role === 'super_admin' ? null : (business?.id ?? null);
  return {
    ...opts.tokens,
    user: serializeUser(profile, {
      role: opts.role,
      businessId,
      overrideStatus: opts.role === 'super_admin' ? 'active' : undefined,
    }),
    business: serializeBusiness(business, subscription, profile),
    subscription: serializeSubscription(subscription, business),
  };
}

/** Best-effort audit/activity insert so business actions never fail on logging. */
export async function logActivity(
  admin: SupabaseClient,
  row: {
    business_id?: string | null;
    actor_id?: string | null;
    actor_role: 'super_admin' | 'user' | 'system';
    action: string;
    entity_type: string;
    entity_id?: string | null;
    old_data?: unknown;
    new_data?: unknown;
    summary: string;
  }
): Promise<void> {
  try {
    await admin.from('activity_logs').insert({
      business_id: row.business_id ?? null,
      actor_id: row.actor_id ?? null,
      actor_role: row.actor_role,
      action: row.action,
      entity_type: row.entity_type,
      entity_id: row.entity_id ?? null,
      old_data: row.old_data ?? null,
      new_data: row.new_data ?? null,
      summary: row.summary,
      created_by: row.actor_id ?? null,
    });
  } catch (err) {
    console.warn('[ARTHIX AUDIT LOG WARNING]', err);
  }
}

export async function notifyUser(
  admin: SupabaseClient,
  row: {
    user_id: string;
    business_id?: string | null;
    type: string;
    title: string;
    message: string;
    created_by?: string | null;
  }
): Promise<void> {
  try {
    await admin.from('user_notifications').insert({
      user_id: row.user_id,
      business_id: row.business_id ?? null,
      type: row.type,
      title: row.title,
      message: row.message,
      created_by: row.created_by ?? null,
    });
  } catch (err) {
    console.warn('[ARTHIX USER NOTIFICATION WARNING]', err);
  }
}

export function isMissingRelationOrColumn(error: {
  code?: string | null;
  message?: string | null;
} | null | undefined): boolean {
  if (!error) return false;
  const code = error.code ?? '';
  const m = (error.message ?? '').toLowerCase();
  return (
    code === '42P01' ||
    code === '42703' ||
    code === 'PGRST204' ||
    code === 'PGRST205' ||
    m.includes('schema cache') ||
    m.includes('does not exist')
  );
}

export function adminExcludedEmail(): string {
  return env.adminEmail.toLowerCase();
}

export { NotFoundError };
