import { Router } from 'express';
import { z } from 'zod';
import { requireApproved, requireAuth, requireSuperAdmin } from '../../middleware/auth.js';
import { validateBody } from '../../middleware/validate.js';
import { getSupabaseAdmin } from '../../lib/supabase.js';
import {
  AppError,
  BadRequestError,
  ConflictError,
  NotFoundError,
} from '../../lib/errors.js';
import { env } from '../../config/env.js';
import {
  addDaysIst,
  dateOnly,
  ensureSubscriptionForUser,
  getProfileAndBusiness,
  isCycleExpired,
  logActivity,
  needsRenewal,
  notifyUser,
  revokeAllSessionsForUser,
  serializeBusiness,
  serializeSubscription,
  throwIfMigrationMissing,
  todayIst,
  type BusinessRow,
  type ProfileRow,
  type SubscriptionRow,
} from '../../lib/arthix.js';
import type { SupabaseClient } from '@supabase/supabase-js';

export const adminRouter = Router();

// Every admin route requires a verified backend session + super_admin role.
adminRouter.use(requireAuth, requireApproved, requireSuperAdmin);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function requireUuid(value: string, label: string): string {
  if (!UUID_RE.test(value)) throw new BadRequestError(`Invalid ${label}.`);
  return value;
}

function parseDateOnly(value: string, label: string): string {
  if (!DATE_RE.test(value) || Number.isNaN(Date.parse(`${value}T00:00:00.000Z`))) {
    throw new BadRequestError(`${label} must be a valid YYYY-MM-DD date.`);
  }
  return value;
}

function isAdminTarget(profile: Pick<ProfileRow, 'id' | 'email'>): boolean {
  if (env.adminEmail && profile.email.toLowerCase() === env.adminEmail) return true;
  return Boolean(env.adminUserId && profile.id === env.adminUserId);
}

interface AdminUserRelations {
  profile: ProfileRow;
  business: BusinessRow | null;
  subscription: SubscriptionRow | null;
}

function buildAdminUserRecord({ profile, business, subscription }: AdminUserRelations) {
  const subJson = serializeSubscription(subscription, business);
  const bizJson = serializeBusiness(business, subscription, profile);
  let status: string;
  if (profile.approval_status === 'approved') {
    status = profile.is_active ? 'active' : 'blocked';
  } else if (profile.approval_status === 'deactivated') {
    status = 'blocked';
  } else {
    status = profile.approval_status;
  }

  return {
    id: profile.id,
    fullName: profile.full_name,
    email: profile.email,
    username: profile.username ?? '',
    phone: profile.phone ?? '',
    companyName: profile.company_name || business?.company_name || '',
    gstin: profile.gstin || business?.gst_number || '',
    pan: profile.pan ?? '',
    address: profile.address || business?.address || '',
    category: profile.category || business?.category || '',
    avatarUrl: profile.avatar_url ?? '',
    role: 'user',
    status,
    approvalStatus: profile.approval_status,
    isActive: Boolean(profile.is_active),
    rejectionReason: profile.rejection_reason ?? null,
    createdAt: profile.created_at,
    approvedAt: profile.approved_at ?? null,
    deactivatedAt: profile.deactivated_at ?? null,
    lastLoginAt: profile.last_login_at ?? null,
    businessId: business?.id ?? null,
    business: bizJson,
    subscription: subJson,
    cycleExpired: subJson ? Boolean(subJson.cycleExpired) : false,
    needsRenewal: subJson ? Boolean(subJson.needsRenewal) : true,
  };
}

type AdminUserRecord = ReturnType<typeof buildAdminUserRecord>;

async function loadRelations(
  admin: SupabaseClient,
  profiles: ProfileRow[]
): Promise<Map<string, AdminUserRelations>> {
  const map = new Map<string, AdminUserRelations>();
  if (profiles.length === 0) return map;
  const ids = profiles.map((p) => p.id);

  const [bizRes, subRes] = await Promise.all([
    admin
      .from('businesses')
      .select('*')
      .in('owner_id', ids)
      .order('created_at', { ascending: true })
      .limit(1000),
    admin
      .from('user_subscriptions')
      .select('*')
      .in('user_id', ids)
      .order('created_at', { ascending: false })
      .limit(1000),
  ]);
  throwIfMigrationMissing(bizRes.error);
  throwIfMigrationMissing(subRes.error);
  if (bizRes.error) throw bizRes.error;
  if (subRes.error) throw subRes.error;

  const bizByOwner = new Map<string, BusinessRow>();
  for (const b of (bizRes.data ?? []) as BusinessRow[]) {
    if (!bizByOwner.has(b.owner_id)) bizByOwner.set(b.owner_id, b);
  }
  const subByUser = new Map<string, SubscriptionRow>();
  for (const s of (subRes.data ?? []) as SubscriptionRow[]) {
    if (!subByUser.has(s.user_id)) subByUser.set(s.user_id, s);
  }

  for (const profile of profiles) {
    map.set(profile.id, {
      profile,
      business: bizByOwner.get(profile.id) ?? null,
      subscription: subByUser.get(profile.id) ?? null,
    });
  }
  return map;
}

async function loadTargetUser(
  admin: SupabaseClient,
  userId: string
): Promise<AdminUserRelations> {
  requireUuid(userId, 'user id');
  const { data: profile, error } = await admin
    .from('profiles')
    .select('*')
    .eq('id', userId)
    .maybeSingle();
  throwIfMigrationMissing(error);
  if (error) throw error;
  if (!profile) throw new NotFoundError('User not found.');
  const p = profile as ProfileRow;
  if (isAdminTarget(p)) {
    throw new AppError(403, 'Super Admin accounts cannot be managed from this endpoint.', 'ADMIN_TARGET');
  }
  const relations = await loadRelations(admin, [p]);
  return (
    relations.get(p.id) ?? {
      profile: p,
      business: null,
      subscription: null,
    }
  );
}

function requireManagedUser(relations: AdminUserRelations): void {
  const st = relations.profile.approval_status;
  if (st !== 'approved' && st !== 'deactivated') {
    throw new ConflictError('Only approved or blocked users can be managed from Users.');
  }
}

// ---------------------------------------------------------------------------
// Overview KPIs (used for header summary / banner count)
// ---------------------------------------------------------------------------
adminRouter.get('/overview', async (_req, res, next) => {
  try {
    const admin = getSupabaseAdmin();
    const [profilesRes, subsRes] = await Promise.all([
      admin.from('profiles').select('id, email, approval_status, is_active').limit(2000),
      admin.from('user_subscriptions').select('user_id, next_billing_date, status').limit(2000),
    ]);
    throwIfMigrationMissing(profilesRes.error);
    throwIfMigrationMissing(subsRes.error);
    if (profilesRes.error) throw profilesRes.error;
    if (subsRes.error) throw subsRes.error;

    const profiles = ((profilesRes.data ?? []) as Array<Pick<ProfileRow, 'id' | 'email' | 'approval_status' | 'is_active'>>)
      .filter((p) => !(env.adminEmail && p.email.toLowerCase() === env.adminEmail));
    const subsByUser = new Map<string, Pick<SubscriptionRow, 'next_billing_date' | 'status'>>();
    for (const s of (subsRes.data ?? []) as Array<Pick<SubscriptionRow, 'user_id' | 'next_billing_date' | 'status'>>) {
      subsByUser.set(s.user_id, s);
    }

    let pendingApprovals = 0;
    let approvedUsers = 0;
    let activeUsers = 0;
    let blockedUsers = 0;
    let dueUsers = 0;
    let overdueUsers = 0;

    for (const p of profiles) {
      if (p.approval_status === 'pending') pendingApprovals++;
      if (p.approval_status === 'approved' || p.approval_status === 'deactivated') {
        approvedUsers++;
        if (p.approval_status === 'approved' && p.is_active) activeUsers++;
        else blockedUsers++;
        if (p.approval_status === 'approved') {
          const sub = subsByUser.get(p.id);
          if (!sub || needsRenewal(sub)) dueUsers++;
          if (sub && isCycleExpired(sub)) overdueUsers++;
        }
      }
    }

    res.json({
      success: true,
      data: {
        pendingApprovals,
        approvedUsers,
        activeUsers,
        blockedUsers,
        dueUsers,
        overdueUsers,
        totalUsers: profiles.length,
      },
    });
  } catch (err) {
    next(err);
  }
});

// ===========================================================================
// 1. APPROVAL REQUESTS (signup approvals + account change requests)
// ===========================================================================

adminRouter.get('/approval-requests', async (req, res, next) => {
  try {
    const admin = getSupabaseAdmin();
    const statusFilter = req.query.status ? String(req.query.status) : null;

    let signupQuery = admin
      .from('profiles')
      .select('*')
      .in('approval_status', ['pending', 'rejected'])
      .order('created_at', { ascending: false })
      .limit(500);
    if (statusFilter === 'pending' || statusFilter === 'rejected') {
      signupQuery = signupQuery.eq('approval_status', statusFilter);
    }
    const signupsRes = await signupQuery;
    throwIfMigrationMissing(signupsRes.error);
    if (signupsRes.error) throw signupsRes.error;
    const signupProfiles = ((signupsRes.data ?? []) as ProfileRow[]).filter(
      (p) => !isAdminTarget(p)
    );
    const relations = await loadRelations(admin, signupProfiles);
    const signups: AdminUserRecord[] = signupProfiles.map((p) => {
      const rel = relations.get(p.id) ?? { profile: p, business: null, subscription: null };
      return buildAdminUserRecord(rel);
    });

    const reqRes = await admin
      .from('approval_requests')
      .select('*')
      .eq('status', 'pending')
      .order('created_at', { ascending: false })
      .limit(300);
    throwIfMigrationMissing(reqRes.error);
    if (reqRes.error) throw reqRes.error;
    const rawRequests = (reqRes.data ?? []) as Array<Record<string, unknown>>;
    const userIds = Array.from(new Set(rawRequests.map((r) => String(r.user_id)))).filter(
      (id) => UUID_RE.test(id)
    );
    const profileMap = new Map<string, { full_name: string; email: string; phone: string }>();
    if (userIds.length > 0) {
      const { data: reqProfiles } = await admin
        .from('profiles')
        .select('id, full_name, email, phone')
        .in('id', userIds);
      for (const p of (reqProfiles ?? []) as Array<{
        id: string;
        full_name: string;
        email: string;
        phone: string;
      }>) {
        profileMap.set(p.id, p);
      }
    }

    const requests = rawRequests.map((r) => {
      const userId = String(r.user_id);
      const p = profileMap.get(userId);
      return {
        id: String(r.id),
        userId,
        fullName: p?.full_name ?? 'Unknown user',
        email: p?.email ?? '',
        phone: p?.phone ?? '',
        requestType: String(r.request_type),
        oldValue: r.old_value ?? null,
        requestedValue: r.requested_value ?? null,
        reason: r.reason ?? null,
        status: String(r.status ?? 'pending'),
        businessId: r.business_id ?? null,
        createdAt: r.created_at ?? null,
      };
    });

    res.json({ success: true, data: { signups, requests } });
  } catch (err) {
    next(err);
  }
});

const decisionSchema = z.object({
  reason: z.string().trim().max(300).optional(),
});

adminRouter.post(
  '/approval-requests/:userId/approve',
  validateBody(decisionSchema),
  async (req, res, next) => {
    try {
      const adminId = req.auth!.userId;
      const userId = requireUuid(req.params.userId, 'user id');
      const admin = getSupabaseAdmin();
      const rel = await loadTargetUser(admin, userId);

      if (rel.profile.approval_status === 'approved') {
        throw new ConflictError('This user is already approved.');
      }
      if (rel.profile.approval_status === 'deactivated') {
        throw new ConflictError('This user is blocked. Use Unblock in Users instead.');
      }

      const nowIso = new Date().toISOString();
      const { error: updateErr } = await admin
        .from('profiles')
        .update({
          approval_status: 'approved',
          is_active: true,
          approved_at: nowIso,
          approved_by: adminId,
          rejection_reason: null,
          deactivated_at: null,
        })
        .eq('id', userId);
      if (updateErr) throw updateErr;

      if (rel.business) {
        const sub = await ensureSubscriptionForUser(admin, userId, rel.business.id);
        const cycle = Math.min(Math.max(Number(sub.billing_cycle_days ?? 30) || 30, 1), 3650);
        const start = todayIst();
        const end = addDaysIst(cycle, start);
        const { error: subErr } = await admin
          .from('user_subscriptions')
          .update({
            current_period_start: start,
            current_period_end: end,
            next_billing_date: end,
            status: 'pending',
          })
          .eq('id', sub.id);
        if (subErr) throw subErr;
      }

      await Promise.all([
        notifyUser(admin, {
          user_id: userId,
          business_id: rel.business?.id ?? null,
          type: 'account_approved',
          title: 'Account Approved',
          message:
            'Your ARTHIX account is now active. You can sign in and access your business dashboard.',
          created_by: adminId,
        }),
        logActivity(admin, {
          business_id: rel.business?.id ?? null,
          actor_id: adminId,
          actor_role: 'super_admin',
          action: 'USER_APPROVED',
          entity_type: 'user',
          entity_id: userId,
          summary: `Super Admin approved signup for ${rel.profile.email}.`,
        }),
      ]);

      const freshRel = await loadTargetUser(admin, userId);
      res.json({ success: true, data: { user: buildAdminUserRecord(freshRel) } });
    } catch (err) {
      next(err);
    }
  }
);

adminRouter.post(
  '/approval-requests/:userId/reject',
  validateBody(decisionSchema),
  async (req, res, next) => {
    try {
      const adminId = req.auth!.userId;
      const userId = requireUuid(req.params.userId, 'user id');
      const { reason } = req.body as z.infer<typeof decisionSchema>;
      const admin = getSupabaseAdmin();
      const rel = await loadTargetUser(admin, userId);

      if (rel.profile.approval_status !== 'pending' && rel.profile.approval_status !== 'rejected') {
        throw new ConflictError('Only pending signup requests can be rejected.');
      }

      const { error: updateErr } = await admin
        .from('profiles')
        .update({
          approval_status: 'rejected',
          is_active: false,
          rejection_reason: reason ?? null,
        })
        .eq('id', userId);
      if (updateErr) throw updateErr;

      await revokeAllSessionsForUser(admin, userId, 'approval_rejected').catch(() => undefined);
      await Promise.all([
        notifyUser(admin, {
          user_id: userId,
          business_id: rel.business?.id ?? null,
          type: 'account_rejected',
          title: 'Registration Rejected',
          message: reason
            ? `Registration rejected: ${reason}`
            : 'Your registration was rejected by the Super Admin.',
          created_by: adminId,
        }),
        logActivity(admin, {
          business_id: rel.business?.id ?? null,
          actor_id: adminId,
          actor_role: 'super_admin',
          action: 'USER_REJECTED',
          entity_type: 'user',
          entity_id: userId,
          summary: `Super Admin rejected signup for ${rel.profile.email}${reason ? ` (${reason})` : ''}.`,
        }),
      ]);

      const freshRel = await loadTargetUser(admin, userId);
      res.json({ success: true, data: { user: buildAdminUserRecord(freshRel) } });
    } catch (err) {
      next(err);
    }
  }
);

const reviewRequestSchema = z.object({
  decision: z.enum(['approved', 'rejected']),
  adminNote: z.string().trim().max(300).optional(),
});

adminRouter.post(
  '/approval-requests/:requestId/review',
  validateBody(reviewRequestSchema),
  async (req, res, next) => {
    try {
      const adminId = req.auth!.userId;
      const requestId = requireUuid(req.params.requestId, 'request id');
      const { decision, adminNote } = req.body as z.infer<typeof reviewRequestSchema>;
      const admin = getSupabaseAdmin();

      const { data: reqData, error: reqErr } = await admin
        .from('approval_requests')
        .select('*')
        .eq('id', requestId)
        .maybeSingle();
      if (reqErr) throw reqErr;
      if (!reqData) throw new NotFoundError('Approval request not found.');
      const reqRow = reqData as Record<string, unknown>;
      if (reqRow.status !== 'pending') {
        throw new BadRequestError('This request has already been reviewed.');
      }

      const { error: updErr } = await admin
        .from('approval_requests')
        .update({
          status: decision,
          reviewed_by: adminId,
          reviewed_at: new Date().toISOString(),
          admin_note: adminNote ?? null,
        })
        .eq('id', requestId);
      if (updErr) throw updErr;

      const userId = String(reqRow.user_id);
      const requestType = String(reqRow.request_type);
      const businessId = (reqRow.business_id as string | null) ?? null;
      const { data: profileData } = await admin
        .from('profiles')
        .select('id, email, phone, full_name')
        .eq('id', userId)
        .maybeSingle();
      const profile = profileData as {
        id: string;
        email: string;
        phone: string;
        full_name: string;
      } | null;

      if (requestType === 'password_reset' && decision === 'approved' && profile?.email) {
        await admin.auth.resetPasswordForEmail(profile.email, {
          redirectTo: env.passwordResetRedirectUrl,
        });
      }

      if (requestType === 'phone_change' && decision === 'approved' && reqRow.requested_value) {
        const newPhone = String(reqRow.requested_value);
        await admin.from('profiles').update({ phone: newPhone }).eq('id', userId);
        if (businessId) {
          await admin.from('businesses').update({ phone: newPhone }).eq('id', businessId);
        }
      }

      const notifType = `${requestType}_${decision}`;
      const notifTitle = `${requestType === 'password_reset' ? 'Password Reset' : 'Phone Change'} ${
        decision === 'approved' ? 'Approved' : 'Rejected'
      }`;
      const notifMessage =
        decision === 'approved' && requestType === 'password_reset'
          ? 'Your password reset was approved. Check your email for the secure reset link.'
          : decision === 'approved'
          ? `Your phone number has been updated to ${reqRow.requested_value}.`
          : adminNote ?? 'Your request was rejected by the Super Admin.';

      await Promise.all([
        notifyUser(admin, {
          user_id: userId,
          business_id: businessId,
          type: notifType,
          title: notifTitle,
          message: notifMessage,
          created_by: adminId,
        }),
        logActivity(admin, {
          business_id: businessId,
          actor_id: adminId,
          actor_role: 'super_admin',
          action: `${requestType.toUpperCase()}_${decision.toUpperCase()}`,
          entity_type: 'approval_request',
          entity_id: requestId,
          old_data: { value: reqRow.old_value },
          new_data: { value: reqRow.requested_value },
          summary: `Super Admin ${decision} ${requestType} request for ${profile?.email ?? userId}.`,
        }),
      ]);

      res.json({ success: true, data: { requestId, decision } });
    } catch (err) {
      next(err);
    }
  }
);

// ===========================================================================
// 2. USERS (approved & blocked accounts; reset password / block / delete / cycle)
// ===========================================================================

adminRouter.get('/users', async (req, res, next) => {
  try {
    const admin = getSupabaseAdmin();
    const search = String(req.query.q ?? '').trim().toLowerCase();
    const { data, error } = await admin
      .from('profiles')
      .select('*')
      .in('approval_status', ['approved', 'deactivated'])
      .order('created_at', { ascending: false })
      .limit(1000);
    throwIfMigrationMissing(error);
    if (error) throw error;
    const profiles = ((data ?? []) as ProfileRow[]).filter((p) => !isAdminTarget(p));
    const relations = await loadRelations(admin, profiles);
    let records = profiles.map((p) => {
      const rel = relations.get(p.id) ?? { profile: p, business: null, subscription: null };
      return buildAdminUserRecord(rel);
    });
    if (search) {
      records = records.filter((u) =>
        [
          u.fullName,
          u.email,
          u.username,
          u.phone,
          u.companyName,
          u.gstin,
          u.category,
          u.business?.company_name,
        ]
          .filter(Boolean)
          .some((v) => String(v).toLowerCase().includes(search))
      );
    }
    res.json({ success: true, data: records });
  } catch (err) {
    next(err);
  }
});

adminRouter.get('/users/:userId', async (req, res, next) => {
  try {
    const userId = requireUuid(req.params.userId, 'user id');
    const admin = getSupabaseAdmin();
    const rel = await loadTargetUser(admin, userId);

    const { data: payments, error: payErr } = await admin
      .from('subscription_payments')
      .select('*')
      .eq('user_id', userId)
      .order('created_at', { ascending: false })
      .limit(24);
    throwIfMigrationMissing(payErr);
    if (payErr) throw payErr;

    res.json({
      success: true,
      data: {
        user: buildAdminUserRecord(rel),
        payments: payments ?? [],
      },
    });
  } catch (err) {
    next(err);
  }
});

const resetPasswordSchema = z.object({
  newPassword: z.string().min(6).max(128),
});

adminRouter.post(
  '/users/:userId/reset-password',
  validateBody(resetPasswordSchema),
  async (req, res, next) => {
    try {
      const adminId = req.auth!.userId;
      const userId = requireUuid(req.params.userId, 'user id');
      const { newPassword } = req.body as z.infer<typeof resetPasswordSchema>;
      const admin = getSupabaseAdmin();
      const rel = await loadTargetUser(admin, userId);
      requireManagedUser(rel);

      const { error: authErr } = await admin.auth.admin.updateUserById(userId, {
        password: newPassword,
      });
      if (authErr) {
        throw new BadRequestError(authErr.message ?? 'Could not reset the password.');
      }

      await revokeAllSessionsForUser(admin, userId, 'password_reset').catch(() => undefined);
      await admin
        .from('approval_requests')
        .update({
          status: 'approved',
          reviewed_by: adminId,
          reviewed_at: new Date().toISOString(),
          admin_note: 'Password reset by Super Admin.',
        })
        .eq('user_id', userId)
        .eq('request_type', 'password_reset')
        .eq('status', 'pending')
        .then(() => undefined, () => undefined);

      await Promise.all([
        notifyUser(admin, {
          user_id: userId,
          business_id: rel.business?.id ?? null,
          type: 'password_reset_approved',
          title: 'Password Reset by Administrator',
          message: 'Your password was reset by the Super Admin. Sign in with the new password.',
          created_by: adminId,
        }),
        logActivity(admin, {
          business_id: rel.business?.id ?? null,
          actor_id: adminId,
          actor_role: 'super_admin',
          action: 'USER_PASSWORD_RESET',
          entity_type: 'user',
          entity_id: userId,
          summary: `Super Admin reset password for ${rel.profile.email}. Previous sessions were revoked.`,
        }),
      ]);

      res.json({ success: true, data: { userId } });
    } catch (err) {
      next(err);
    }
  }
);

async function setUserBlocked(
  req: { auth?: { userId: string } },
  userIdRaw: string,
  blocked: boolean
): Promise<AdminUserRelations> {
  const adminId = req.auth!.userId;
  const userId = requireUuid(userIdRaw, 'user id');
  const admin = getSupabaseAdmin();
  const rel = await loadTargetUser(admin, userId);
  requireManagedUser(rel);

  if (blocked) {
    const nowIso = new Date().toISOString();
    const { error } = await admin
      .from('profiles')
      .update({
        approval_status: 'deactivated',
        is_active: false,
        deactivated_at: nowIso,
      })
      .eq('id', userId);
    if (error) throw error;
    await revokeAllSessionsForUser(admin, userId, 'account_blocked').catch(() => undefined);
    await Promise.all([
      notifyUser(admin, {
        user_id: userId,
        business_id: rel.business?.id ?? null,
        type: 'account_deactivated',
        title: 'Account Blocked',
        message:
          'Your account has been blocked by the Super Admin. Contact the administrator for assistance.',
        created_by: adminId,
      }),
      logActivity(admin, {
        business_id: rel.business?.id ?? null,
        actor_id: adminId,
        actor_role: 'super_admin',
        action: 'USER_BLOCKED',
        entity_type: 'user',
        entity_id: userId,
        summary: `Super Admin blocked ${rel.profile.email}. Active sessions were revoked.`,
      }),
    ]);
  } else {
    const { error } = await admin
      .from('profiles')
      .update({
        approval_status: 'approved',
        is_active: true,
        deactivated_at: null,
        rejection_reason: null,
      })
      .eq('id', userId);
    if (error) throw error;
    await Promise.all([
      notifyUser(admin, {
        user_id: userId,
        business_id: rel.business?.id ?? null,
        type: 'account_approved',
        title: 'Account Re-activated',
        message: 'Your account has been re-activated by the Super Admin.',
        created_by: adminId,
      }),
      logActivity(admin, {
        business_id: rel.business?.id ?? null,
        actor_id: adminId,
        actor_role: 'super_admin',
        action: 'USER_UNBLOCKED',
        entity_type: 'user',
        entity_id: userId,
        summary: `Super Admin unblocked ${rel.profile.email}.`,
      }),
    ]);
  }
  return loadTargetUser(admin, userId);
}

adminRouter.post('/users/:userId/block', async (req, res, next) => {
  try {
    const rel = await setUserBlocked(req, req.params.userId, true);
    res.json({ success: true, data: { user: buildAdminUserRecord(rel) } });
  } catch (err) {
    next(err);
  }
});

adminRouter.post('/users/:userId/unblock', async (req, res, next) => {
  try {
    const rel = await setUserBlocked(req, req.params.userId, false);
    res.json({ success: true, data: { user: buildAdminUserRecord(rel) } });
  } catch (err) {
    next(err);
  }
});

adminRouter.delete('/users/:userId', async (req, res, next) => {
  try {
    const adminId = req.auth!.userId;
    const userId = requireUuid(req.params.userId, 'user id');
    if (userId === adminId) {
      throw new AppError(403, 'You cannot delete your own admin account.', 'ADMIN_TARGET');
    }
    const admin = getSupabaseAdmin();
    const rel = await loadTargetUser(admin, userId);

    // Remove backend sessions and auth user (cascades profile, role, business
    // and subscription rows through their foreign keys).
    await admin.from('app_sessions').delete().eq('user_id', userId);
    const { error: delErr } = await admin.auth.admin.deleteUser(userId);
    if (delErr) {
      const message = delErr.message ?? 'Could not delete user.';
      if (message.toLowerCase().includes('not found')) {
        throw new NotFoundError('User not found in authentication.');
      }
      throw new BadRequestError(message);
    }

    await logActivity(admin, {
      actor_id: adminId,
      actor_role: 'super_admin',
      action: 'USER_DELETED',
      entity_type: 'user',
      entity_id: userId,
      summary: `Super Admin deleted user ${rel.profile.email} and their business data.`,
    });

    res.json({ success: true, data: { userId } });
  } catch (err) {
    next(err);
  }
});

const cycleSchema = z.object({
  monthlyFee: z.number().finite().min(0).max(100_000_000),
  billingCycleDays: z.number().int().min(1).max(3650),
  nextBillingDate: z.string().regex(DATE_RE, 'Due date must be YYYY-MM-DD.'),
});

adminRouter.put('/users/:userId/cycle', validateBody(cycleSchema), async (req, res, next) => {
  try {
    const adminId = req.auth!.userId;
    const userId = requireUuid(req.params.userId, 'user id');
    const body = req.body as z.infer<typeof cycleSchema>;
    const due = parseDateOnly(body.nextBillingDate, 'Due date');
    const admin = getSupabaseAdmin();
    const rel = await loadTargetUser(admin, userId);
    requireManagedUser(rel);

    const businessId = rel.business?.id ?? null;
    const sub = await ensureSubscriptionForUser(admin, userId, businessId);
    const today = todayIst();
    const dbStatus = due < today ? 'overdue' : due === today ? 'pending' : 'paid';
    const { error: updErr } = await admin
      .from('user_subscriptions')
      .update({
        monthly_amount: body.monthlyFee,
        billing_cycle_days: body.billingCycleDays,
        next_billing_date: due,
        current_period_start: today,
        current_period_end: due,
        status: dbStatus,
      })
      .eq('id', sub.id);
    if (updErr) throw updErr;

    await logActivity(admin, {
      business_id: businessId,
      actor_id: adminId,
      actor_role: 'super_admin',
      action: 'SUBSCRIPTION_CYCLE_UPDATED',
      entity_type: 'subscription',
      entity_id: userId,
      old_data: {
        monthly_amount: sub.monthly_amount,
        billing_cycle_days: sub.billing_cycle_days,
        next_billing_date: sub.next_billing_date,
      },
      new_data: {
        monthly_amount: body.monthlyFee,
        billing_cycle_days: body.billingCycleDays,
        next_billing_date: due,
      },
      summary: `Set ${rel.profile.email} monthly fee ₹${body.monthlyFee.toFixed(
        2
      )}, cycle ${body.billingCycleDays} days, due ${due}.`,
    });

    const freshRel = await loadTargetUser(admin, userId);
    res.json({ success: true, data: { user: buildAdminUserRecord(freshRel) } });
  } catch (err) {
    next(err);
  }
});

// ===========================================================================
// 3. DUES (monthly cycle needs renewal; expired cycle blocks user login)
// ===========================================================================

adminRouter.get('/dues', async (_req, res, next) => {
  try {
    const admin = getSupabaseAdmin();
    const { data, error } = await admin
      .from('profiles')
      .select('*')
      .eq('approval_status', 'approved')
      .order('created_at', { ascending: true })
      .limit(1000);
    throwIfMigrationMissing(error);
    if (error) throw error;
    const profiles = ((data ?? []) as ProfileRow[]).filter((p) => !isAdminTarget(p));
    const relations = await loadRelations(admin, profiles);
    const records: AdminUserRecord[] = [];
    for (const profile of profiles) {
      const rel = relations.get(profile.id) ?? {
        profile,
        business: null,
        subscription: null,
      };
      if (!rel.subscription || needsRenewal(rel.subscription)) {
        records.push(buildAdminUserRecord(rel));
      }
    }
    records.sort((a, b) => {
      const ad = a.subscription?.nextBillingDate as string | null | undefined;
      const bd = b.subscription?.nextBillingDate as string | null | undefined;
      if (!ad && !bd) return a.createdAt.localeCompare(b.createdAt);
      if (!ad) return 1;
      if (!bd) return -1;
      return ad.localeCompare(bd);
    });
    res.json({ success: true, data: records });
  } catch (err) {
    next(err);
  }
});

const renewSchema = z.object({
  amountPaid: z.number().finite().min(0).max(100_000_000).optional(),
  paymentMethod: z.string().trim().max(40).optional().default('UPI'),
  paymentReference: z.string().trim().max(100).optional(),
  notes: z.string().trim().max(400).optional(),
});

adminRouter.post('/dues/:userId/renew', validateBody(renewSchema), async (req, res, next) => {
  try {
    const adminId = req.auth!.userId;
    const userId = requireUuid(req.params.userId, 'user id');
    const body = req.body as z.infer<typeof renewSchema>;
    const admin = getSupabaseAdmin();
    const rel = await loadTargetUser(admin, userId);
    requireManagedUser(rel);

    const businessId = rel.business?.id ?? null;
    const sub = await ensureSubscriptionForUser(admin, userId, businessId);
    const expected = Number(sub.monthly_amount ?? 0);
    const paid = body.amountPaid ?? expected;
    if (!Number.isFinite(paid) || paid < 0) {
      throw new BadRequestError('Amount paid must be a non-negative number.');
    }
    const coversCycle = Math.round(paid * 100) >= Math.round(expected * 100);

    const today = todayIst();
    const cycleDays = Math.min(Math.max(Number(sub.billing_cycle_days ?? 30) || 30, 1), 3650);
    const end = addDaysIst(cycleDays, today);
    const dueOld = dateOnly(sub.next_billing_date);

    const newDue = coversCycle ? end : dueOld;
    const periodStart = coversCycle ? today : dateOnly(sub.current_period_start) ?? today;
    const periodEnd = coversCycle ? end : dateOnly(sub.current_period_end) ?? (dueOld ?? today);
    const paymentEnd = coversCycle
      ? end
      : dueOld && dueOld >= today
      ? dueOld
      : today;
    let newDbStatus: 'pending' | 'paid' | 'partial' | 'overdue';
    if (coversCycle) {
      newDbStatus = 'paid';
    } else if (dueOld && dueOld < today) {
      newDbStatus = 'overdue';
    } else if (paid > 0) {
      newDbStatus = 'partial';
    } else {
      newDbStatus = 'pending';
    }

    const { error: subErr } = await admin
      .from('user_subscriptions')
      .update({
        current_period_start: periodStart,
        current_period_end: periodEnd,
        next_billing_date: newDue,
        status: newDbStatus,
      })
      .eq('id', sub.id);
    if (subErr) throw subErr;

    const paymentStatus = coversCycle ? 'paid' : paid > 0 ? 'partial' : 'pending';
    const { error: payErr } = await admin.from('subscription_payments').insert({
      subscription_id: sub.id,
      user_id: userId,
      business_id: businessId,
      billing_month: today.slice(0, 7),
      billing_start_date: today,
      billing_end_date: paymentEnd,
      expected_amount: expected,
      amount_paid: paid,
      payment_status: paymentStatus,
      payment_date: paid > 0 ? today : null,
      payment_method: body.paymentMethod || 'UPI',
      payment_reference: body.paymentReference || null,
      notes: body.notes ?? null,
      recorded_by: adminId,
      created_by: adminId,
    });
    if (payErr) throw payErr;

    await logActivity(admin, {
      business_id: businessId,
      actor_id: adminId,
      actor_role: 'super_admin',
      action: coversCycle ? 'SUBSCRIPTION_RENEWED' : 'SUBSCRIPTION_PAYMENT_RECORDED',
      entity_type: 'subscription',
      entity_id: userId,
      old_data: { next_billing_date: dueOld, status: sub.status },
      new_data: {
        amount_paid: paid,
        expected_amount: expected,
        next_billing_date: newDue,
        status: newDbStatus,
      },
      summary: coversCycle
        ? `Renewed subscription for ${rel.profile.email}: collected ₹${paid.toFixed(
            2
          )}, new due ${newDue}.`
        : `Recorded ${paymentStatus} payment ₹${paid.toFixed(2)} (expected ₹${expected.toFixed(
            2
          )}) for ${rel.profile.email}; cycle not extended.`,
    });

    if (coversCycle) {
      await notifyUser(admin, {
        user_id: userId,
        business_id: businessId,
        type: 'system',
        title: 'Subscription Renewed',
        message: `Your monthly subscription is active until ${newDue}.`,
        created_by: adminId,
      });
    }

    const freshRel = await loadTargetUser(admin, userId);
    res.json({
      success: true,
      data: {
        user: buildAdminUserRecord(freshRel),
        renewed: coversCycle,
        nextBillingDate: newDue,
        amountPaid: paid,
        expectedAmount: expected,
      },
    });
  } catch (err) {
    next(err);
  }
});
