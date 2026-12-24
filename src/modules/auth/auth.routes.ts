import { Router } from 'express';
import { z } from 'zod';
import { validateBody } from '../../middleware/validate.js';
import { requireAuth } from '../../middleware/auth.js';
import { getSupabaseAdmin, getSupabaseAuthClient } from '../../lib/supabase.js';
import { AppError, BadRequestError, ConflictError, UnauthorizedError } from '../../lib/errors.js';
import { env } from '../../config/env.js';
import {
  addDaysIst,
  buildAuthPayload,
  createSession,
  ensureSubscriptionForUser,
  getProfileAndBusiness,
  loadLiveUserContext,
  resolveAdminIdentity,
  revokeSession,
  serializeBusiness,
  serializeSubscription,
  serializeUser,
  throwIfMigrationMissing,
  todayIst,
  type SessionRow,
} from '../../lib/arthix.js';
import {
  BUSINESS_CATEGORIES,
  generateOpaqueToken,
  hashToken,
  signAccessToken,
  timingSafeEqualText,
  verifyAccessToken,
} from '../../lib/jwt.js';
import { verifyGoogleIdToken } from '../../lib/google.js';

export const authRouter = Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function invalidCredentials(): AppError {
  return new AppError(401, 'Invalid email or password.', 'INVALID_CREDENTIALS');
}

function sessionRevokedError(session: Pick<SessionRow, 'revoked_reason'>): AppError {
  if (session.revoked_reason === 'signed_in_elsewhere') {
    return new AppError(
      401,
      'Your account was signed in on another device. Please sign in again here.',
      'SESSION_REPLACED'
    );
  }
  if (session.revoked_reason === 'password_reset') {
    return new AppError(
      401,
      'Your password was reset by the administrator. Please sign in again.',
      'SESSION_REVOKED'
    );
  }
  return new AppError(401, 'Your session has ended. Please sign in again.', 'SESSION_REVOKED');
}

const deviceSchema = z.object({
  deviceId: z.string().trim().min(1).max(200),
  deviceLabel: z.string().trim().max(200).optional(),
});

// ---------------------------------------------------------------------------
// POST /api/auth/login — backend-issued session (single active device/user)
// ---------------------------------------------------------------------------
const loginSchema = deviceSchema.extend({
  email: z.string().trim().toLowerCase().email(),
  password: z.string().min(1).max(256),
});

authRouter.post('/login', validateBody(loginSchema), async (req, res, next) => {
  try {
    const body = req.body as z.infer<typeof loginSchema>;
    const admin = getSupabaseAdmin();

    // 1. Super Admin: credentials verified strictly from backend/.env.
    if (env.adminEmail && body.email === env.adminEmail) {
      if (!env.adminPassword || !timingSafeEqualText(body.password, env.adminPassword)) {
        throw invalidCredentials();
      }
      const identity = await resolveAdminIdentity(admin);
      if (!identity.id || !UUID_RE.test(identity.id)) {
        throw new AppError(
          500,
          'ADMIN_USER_ID must be configured as a valid UUID in backend/.env for admin sessions.',
          'ADMIN_CONFIG_ERROR'
        );
      }
      const tokens = await createSession(admin, {
        userId: identity.id,
        email: env.adminEmail,
        role: 'super_admin',
        businessId: null,
        deviceId: body.deviceId,
        deviceLabel: body.deviceLabel,
      });
      if (identity.profile) {
        await admin
          .from('profiles')
          .update({ last_login_at: new Date().toISOString() })
          .eq('id', identity.id);
      }
      await admin
        .from('activity_logs')
        .insert({
          actor_id: identity.id,
          actor_role: 'super_admin',
          action: 'ADMIN_LOGGED_IN',
          entity_type: 'session',
          entity_id: tokens.sessionId,
          summary: 'Super Admin signed in from a device.',
          created_by: identity.id,
        })
        .then(() => undefined, () => undefined);

      const payload = await buildAuthPayload(admin, {
        userId: identity.id,
        role: 'super_admin',
        email: env.adminEmail,
        tokens,
        profile: identity.profile,
        business: null,
        subscription: null,
      });
      res.json({ success: true, data: payload });
      return;
    }

    // 2. Normal user: first verify the entered email exists in the database,
    //    then verify password against Supabase Auth, and gate access on live
    //    approval / active / subscription-cycle state.
    const { data: existingProfile, error: lookupErr } = await admin
      .from('profiles')
      .select('id, email, approval_status, is_active')
      .eq('email', body.email)
      .maybeSingle();
    throwIfMigrationMissing(lookupErr);
    if (!existingProfile) {
      throw new AppError(
        404,
        'No account found with this email address. Please sign up first.',
        'USER_NOT_FOUND'
      );
    }

    const authClient = getSupabaseAuthClient();
    const { data: signIn, error: signInErr } = await authClient.auth.signInWithPassword({
      email: body.email,
      password: body.password,
    });
    if (signInErr || !signIn.user) {
      throw invalidCredentials();
    }

    const live = await loadLiveUserContext(admin, signIn.user.id);
    const tokens = await createSession(admin, {
      userId: signIn.user.id,
      email: live.profile.email,
      role: 'user',
      businessId: live.business.id,
      deviceId: body.deviceId,
      deviceLabel: body.deviceLabel,
    });
    await admin
      .from('profiles')
      .update({ last_login_at: new Date().toISOString() })
      .eq('id', signIn.user.id)
      .then(() => undefined, () => undefined);

    const payload = await buildAuthPayload(admin, {
      userId: signIn.user.id,
      role: 'user',
      email: live.profile.email,
      tokens,
      profile: live.profile,
      business: live.business,
      subscription: live.subscription,
    });
    res.json({ success: true, data: payload });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/google — passwordless Google Sign-In for existing accounts
// ---------------------------------------------------------------------------
// The Google ID token is verified directly with Google; the client's claimed
// identity is never trusted. Existing ARTHIX accounts still pass through the
// same approval, active-status, monthly-cycle and single-device gates as a
// password login. Self-service registration stays explicit (Create Account).
const googleLoginSchema = deviceSchema.extend({
  idToken: z.string().trim().min(20).max(8192),
  email: z.string().trim().toLowerCase().email().optional(),
});

authRouter.post('/google', validateBody(googleLoginSchema), async (req, res, next) => {
  try {
    const body = req.body as z.infer<typeof googleLoginSchema>;
    const admin = getSupabaseAdmin();

    let identity;
    try {
      identity = await verifyGoogleIdToken(body.idToken, {
        expectedEmail: body.email,
      });
    } catch (err) {
      if (err instanceof AppError) {
        console.warn(`[auth/google] token rejected: ${err.code}`);
      }
      throw err;
    }

    const email = identity.email;

    // Super Admin sessions are strictly env-credential based.
    if (env.adminEmail && email === env.adminEmail) {
      throw new AppError(
        403,
        'Administrator accounts must sign in with email and password.',
        'GOOGLE_ADMIN_NOT_ALLOWED'
      );
    }

    const { data: existingProfile, error: profileErr } = await admin
      .from('profiles')
      .select('id, email')
      .eq('email', email)
      .maybeSingle();
    throwIfMigrationMissing(profileErr);
    if (profileErr) throw profileErr;
    if (!existingProfile) {
      throw new AppError(
        404,
        'No ARTHIX account exists for this Google email. Please create an account first.',
        'GOOGLE_ACCOUNT_NOT_FOUND'
      );
    }

    const { data: roleRow, error: roleErr } = await admin
      .from('user_roles')
      .select('role')
      .eq('user_id', existingProfile.id)
      .maybeSingle();
    throwIfMigrationMissing(roleErr);
    if (roleErr) throw roleErr;
    if (roleRow?.role === 'super_admin') {
      throw new AppError(
        403,
        'Administrator accounts must sign in with email and password.',
        'GOOGLE_ADMIN_NOT_ALLOWED'
      );
    }

    const userId = existingProfile.id as string;
    const live = await loadLiveUserContext(admin, userId);
    const tokens = await createSession(admin, {
      userId,
      email: live.profile.email,
      role: 'user',
      businessId: live.business.id,
      deviceId: body.deviceId,
      deviceLabel: body.deviceLabel,
    });

    await admin
      .from('profiles')
      .update({ last_login_at: new Date().toISOString() })
      .eq('id', userId)
      .then(() => undefined, () => undefined);

    await admin
      .from('activity_logs')
      .insert({
        business_id: live.business.id,
        actor_id: userId,
        actor_role: 'user',
        action: 'USER_GOOGLE_LOGIN',
        entity_type: 'session',
        entity_id: tokens.sessionId,
        summary: `Signed in with Google (${live.profile.email}).`,
        created_by: userId,
      })
      .then(() => undefined, () => undefined);

    const payload = await buildAuthPayload(admin, {
      userId,
      role: 'user',
      email: live.profile.email,
      tokens,
      profile: live.profile,
      business: live.business,
      subscription: live.subscription,
    });
    res.json({ success: true, data: payload });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/refresh — rotates refresh token and issues a fresh access JWT
// ---------------------------------------------------------------------------
const refreshSchema = z.object({
  refreshToken: z.string().trim().min(16).max(400),
  deviceId: z.string().trim().max(200).optional(),
});

authRouter.post('/refresh', validateBody(refreshSchema), async (req, res, next) => {
  try {
    const body = req.body as z.infer<typeof refreshSchema>;
    const admin = getSupabaseAdmin();
    const tokenHash = hashToken(body.refreshToken);
    const { data: sessionData, error: sessionErr } = await admin
      .from('app_sessions')
      .select('*')
      .eq('refresh_token_hash', tokenHash)
      .maybeSingle();
    throwIfMigrationMissing(sessionErr);
    if (sessionErr) throw sessionErr;
    const session = (sessionData as SessionRow | null) ?? null;
    if (!session) {
      throw new AppError(401, 'Session not found. Please sign in again.', 'SESSION_REVOKED');
    }
    if (session.revoked_at) throw sessionRevokedError(session);
    if (new Date(session.expires_at).getTime() <= Date.now()) {
      throw new AppError(401, 'Session expired. Please sign in again.', 'SESSION_EXPIRED');
    }
    if (body.deviceId && session.device_id && body.deviceId !== session.device_id) {
      throw new AppError(
        401,
        'This session is bound to another device. Please sign in again.',
        'SESSION_REPLACED'
      );
    }

    const nowIso = new Date().toISOString();
    const newRefreshToken = generateOpaqueToken();
    const newRefreshExpiry = new Date(
      Date.now() + env.refreshTokenTtlDays * 86_400_000
    ).toISOString();

    let profile;
    let business = null;
    let subscription = null;
    let userEmail: string;
    let userRole: 'super_admin' | 'user' = session.role;
    let adminId: string | null = null;

    if (session.role === 'super_admin') {
      if (!env.adminEmail || session.email.toLowerCase() !== env.adminEmail) {
        await revokeSession(admin, session.id, 'admin_config_changed');
        throw new AppError(401, 'Administrator session is no longer valid.', 'SESSION_REVOKED');
      }
      const identity = await resolveAdminIdentity(admin);
      if (!identity.id || identity.id !== session.user_id) {
        await revokeSession(admin, session.id, 'admin_config_changed');
        throw new AppError(401, 'Administrator session is no longer valid.', 'SESSION_REVOKED');
      }
      profile = identity.profile;
      userEmail = env.adminEmail;
      adminId = identity.id;
    } else {
      try {
        const live = await loadLiveUserContext(admin, session.user_id);
        profile = live.profile;
        business = live.business;
        subscription = live.subscription;
      } catch (err) {
        await revokeSession(admin, session.id, 'account_gate_failed');
        throw err;
      }
      const { data: roleRow } = await admin
        .from('user_roles')
        .select('role')
        .eq('user_id', session.user_id)
        .maybeSingle();
      userRole = roleRow?.role === 'super_admin' ? 'super_admin' : 'user';
      if (userRole !== 'user') {
        await revokeSession(admin, session.id, 'role_changed');
        throw new AppError(401, 'Your account role changed. Please sign in again.', 'SESSION_REVOKED');
      }
      userEmail = profile.email;
    }

    const { data: updated, error: updateErr } = await admin
      .from('app_sessions')
      .update({
        refresh_token_hash: hashToken(newRefreshToken),
        last_refreshed_at: nowIso,
        last_seen_at: nowIso,
        expires_at: newRefreshExpiry,
        business_id: business?.id ?? null,
      })
      .eq('id', session.id)
      .is('revoked_at', null)
      .select('id')
      .maybeSingle();
    throwIfMigrationMissing(updateErr);
    if (updateErr) throw updateErr;
    if (!updated) {
      throw new AppError(401, 'Your session has ended. Please sign in again.', 'SESSION_REVOKED');
    }

    const issued = signAccessToken({
      sub: session.user_id,
      email: userEmail,
      role: userRole,
      sid: session.id,
      biz: business?.id ?? null,
    });

    const payload = await buildAuthPayload(admin, {
      userId: session.user_id,
      role: userRole,
      email: userEmail,
      tokens: {
        accessToken: issued.token,
        refreshToken: newRefreshToken,
        expiresIn: issued.expiresIn,
        expiresAt: issued.expiresAt,
        refreshExpiresAt: newRefreshExpiry,
        sessionId: session.id,
      },
      profile,
      business,
      subscription,
    });
    res.json({ success: true, data: payload });
    void adminId;
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/logout — revokes the current session
// ---------------------------------------------------------------------------
const logoutSchema = z.object({
  refreshToken: z.string().trim().max(400).optional(),
});

authRouter.post('/logout', validateBody(logoutSchema), async (req, res, next) => {
  try {
    const admin = getSupabaseAdmin();
    const body = req.body as z.infer<typeof logoutSchema>;
    const now = new Date().toISOString();

    if (body.refreshToken && body.refreshToken.length >= 16) {
      const { error } = await admin
        .from('app_sessions')
        .update({ revoked_at: now, revoked_reason: 'logout' })
        .eq('refresh_token_hash', hashToken(body.refreshToken))
        .is('revoked_at', null);
      throwIfMigrationMissing(error);
      if (error) throw error;
    } else {
      const header = req.headers.authorization;
      if (header?.startsWith('Bearer ')) {
        const payload = verifyAccessToken(header.slice('Bearer '.length).trim());
        if (payload) {
          const { error } = await admin
            .from('app_sessions')
            .update({ revoked_at: now, revoked_reason: 'logout' })
            .eq('id', payload.sid)
            .is('revoked_at', null);
          throwIfMigrationMissing(error);
          if (error) throw error;
        }
      }
    }
    res.json({ success: true, message: 'Signed out.' });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/register — public signup, always pending approval
// ---------------------------------------------------------------------------
const registerSchema = z.object({
  fullName: z.string().trim().min(2).max(120),
  username: z
    .string()
    .trim()
    .min(3)
    .max(40)
    .regex(/^[A-Za-z0-9_.]+$/, 'Username may contain letters, numbers, underscore or dot only.'),
  email: z.string().trim().toLowerCase().email(),
  phone: z.string().trim().min(10).max(20),
  password: z.string().min(6).max(128),
  companyName: z.string().trim().min(2).max(150),
  category: z.string().trim().refine(
    (v) => (BUSINESS_CATEGORIES as readonly string[]).includes(v),
    'Invalid business category.'
  ),
  gstNumber: z
    .string()
    .trim()
    .toUpperCase()
    .refine((v) => v === '' || /^[0-9A-Z]{15}$/.test(v), 'GSTIN must be 15 alphanumeric characters.'),
  pan: z
    .string()
    .trim()
    .toUpperCase()
    .refine((v) => v === '' || /^[A-Z0-9]{10}$/.test(v), 'PAN must be 10 alphanumeric characters.')
    .optional()
    .default(''),
  address: z.string().trim().min(3).max(300),
  city: z.string().trim().max(100).optional().default(''),
  state: z.string().trim().max(100).optional().default(''),
  pinCode: z.string().trim().max(12).optional().default(''),
  country: z.string().trim().min(2).max(80).optional().default('India'),
  website: z.string().trim().url().optional().or(z.literal('')),
  description: z.string().trim().max(500).optional().or(z.literal('')),
  startDate: z.string().regex(DATE_RE).optional(),
});

authRouter.post('/register', validateBody(registerSchema), async (req, res, next) => {
  try {
    const body = req.body as z.infer<typeof registerSchema>;
    const admin = getSupabaseAdmin();

    if (env.adminEmail && body.email === env.adminEmail) {
      throw new ConflictError('An account with this email address already exists.');
    }

    const { data: existingEmail, error: emailErr } = await admin
      .from('profiles')
      .select('id')
      .eq('email', body.email)
      .maybeSingle();
    throwIfMigrationMissing(emailErr);
    if (emailErr) throw emailErr;
    if (existingEmail) {
      throw new ConflictError('An account with this email address already exists.');
    }

    const { data: existingPhone, error: phoneErr } = await admin
      .from('profiles')
      .select('id')
      .eq('phone', body.phone)
      .maybeSingle();
    throwIfMigrationMissing(phoneErr);
    if (phoneErr) throw phoneErr;
    if (existingPhone) {
      throw new ConflictError('An account with this phone number already exists.');
    }

    if (body.gstNumber) {
      const { data: existingGst, error: gstErr } = await admin
        .from('profiles')
        .select('id')
        .eq('gstin', body.gstNumber)
        .maybeSingle();
      throwIfMigrationMissing(gstErr);
      if (gstErr) throw gstErr;
      if (existingGst) {
        throw new ConflictError('An account with this GST number already exists.');
      }
    }

    const { data: existingUsername, error: unameErr } = await admin
      .from('profiles')
      .select('id')
      .eq('username', body.username)
      .maybeSingle();
    throwIfMigrationMissing(unameErr);
    if (unameErr) throw unameErr;
    if (existingUsername) {
      throw new ConflictError('This username is already taken.');
    }

    const { data: created, error: authErr } = await admin.auth.admin.createUser({
      email: body.email,
      password: body.password,
      email_confirm: true,
      user_metadata: {
        full_name: body.fullName,
        company_name: body.companyName,
        username: body.username,
      },
    });
    if (authErr || !created.user) {
      if (
        authErr?.message?.toLowerCase().includes('already') ||
        authErr?.message?.toLowerCase().includes('registered')
      ) {
        throw new ConflictError('An account with this email address already exists.');
      }
      throw new BadRequestError(authErr?.message ?? 'Could not create account.');
    }

    const userId = created.user.id;
    try {
      const { error: profErr } = await admin.from('profiles').insert({
        id: userId,
        full_name: body.fullName,
        email: body.email,
        phone: body.phone,
        username: body.username,
        company_name: body.companyName,
        gstin: body.gstNumber,
        pan: body.pan,
        category: body.category,
        address: body.address,
        approval_status: 'pending',
        is_active: false,
        auth_provider: 'email',
        created_by: userId,
      });
      if (profErr) {
        throwIfMigrationMissing(profErr);
        if (profErr.code === '23505') {
          throw new ConflictError('This email or username is already in use.');
        }
        throw profErr;
      }

      const { error: roleErr } = await admin.from('user_roles').insert({
        user_id: userId,
        role: 'user',
        created_by: userId,
      });
      if (roleErr) throw roleErr;

      const { data: biz, error: bizErr } = await admin
        .from('businesses')
        .insert({
          owner_id: userId,
          company_name: body.companyName,
          owner_name: body.fullName,
          email: body.email,
          phone: body.phone,
          category: body.category,
          gst_number: body.gstNumber,
          address: body.address,
          city: body.city,
          state: body.state,
          pin_code: body.pinCode,
          country: body.country,
          website: body.website || null,
          description: body.description || null,
          start_date: body.startDate ?? todayIst(),
          created_by: userId,
        })
        .select('id')
        .single();
      if (bizErr) {
        if (bizErr.code === '23505') {
          throw new ConflictError('A business with this GST number already exists.');
        }
        throw bizErr;
      }

      const start = todayIst();
      const end = addDaysIst(30, start);
      const setupResults = await Promise.all([
        admin.from('bank_accounts').insert({
          business_id: biz.id,
          name: 'Primary Cash',
          account_type: 'cash',
          opening_balance: 0,
          current_balance: 0,
          is_default: true,
          created_by: userId,
        }),
        admin.from('business_settings').insert({
          business_id: biz.id,
          created_by: userId,
        }),
        admin.from('user_subscriptions').insert({
          user_id: userId,
          business_id: biz.id,
          plan_name: 'Starter',
          monthly_amount: 999,
          status: 'pending',
          billing_cycle_days: 30,
          current_period_start: start,
          current_period_end: end,
          next_billing_date: end,
          created_by: userId,
        }),
        admin.from('admin_notifications').insert({
          type: 'new_registration',
          title: 'New User Registration',
          message: `${body.fullName} (${body.companyName}) registered and is awaiting approval.`,
          related_user_id: userId,
          related_business_id: biz.id,
          created_by: userId,
        }),
        admin.from('activity_logs').insert({
          business_id: biz.id,
          actor_id: userId,
          actor_role: 'user',
          action: 'USER_REGISTERED',
          entity_type: 'user',
          entity_id: userId,
          summary: `New registration submitted by ${body.email} for ${body.companyName} (pending approval).`,
          created_by: userId,
        }),
      ]);
      for (const result of setupResults) {
        if (result.error) {
          throw result.error;
        }
      }

      res.status(201).json({
        success: true,
        message:
          'Registration submitted successfully. Your account is awaiting Super Admin approval.',
        data: { userId, approvalStatus: 'pending' },
      });
    } catch (dbErr) {
      await admin.auth.admin.deleteUser(userId).catch(() => undefined);
      throw dbErr;
    }
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// GET /api/auth/me — live authenticated user, workspace & subscription state
// ---------------------------------------------------------------------------
authRouter.get('/me', requireAuth, async (req, res, next) => {
  try {
    const auth = req.auth!;
    const admin = getSupabaseAdmin();
    let profile = auth.profile ?? null;
    let business = auth.business ?? null;
    let subscription = auth.subscription ?? null;

    if (auth.role === 'super_admin' && !profile) {
      const identity = await resolveAdminIdentity(admin);
      profile = identity.profile;
    }

    res.json({
      success: true,
      data: {
        userId: auth.userId,
        role: auth.role,
        approvalStatus: auth.approvalStatus,
        isActive: auth.isActive,
        sessionId: auth.sessionId,
        profile,
        business: serializeBusiness(business, subscription, profile),
        user: serializeUser(profile, {
          role: auth.role,
          businessId: business?.id ?? null,
          overrideStatus: auth.role === 'super_admin' ? 'active' : undefined,
        }),
        subscription: serializeSubscription(subscription, business),
      },
    });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// PUT /api/auth/profile — self-service profile edit (email & GST immutable)
// ---------------------------------------------------------------------------
const profileUpdateSchema = z.object({
  fullName: z.string().trim().min(2).max(120),
  companyName: z.string().trim().max(150).optional().default(''),
  address: z.string().trim().max(300).optional().default(''),
  category: z.string().trim().max(100).optional().default(''),
});

authRouter.put('/profile', requireAuth, validateBody(profileUpdateSchema), async (req, res, next) => {
  try {
    const auth = req.auth!;
    const body = req.body as z.infer<typeof profileUpdateSchema>;
    const admin = getSupabaseAdmin();

    if (
      body.category &&
      !(BUSINESS_CATEGORIES as readonly string[]).includes(body.category)
    ) {
      throw new BadRequestError('Invalid business category.', {
        category: ['Invalid business category.'],
      });
    }

    if (auth.role === 'super_admin') {
      if (auth.profile) {
        const { error } = await admin
          .from('profiles')
          .update({ full_name: body.fullName })
          .eq('id', auth.userId);
        if (error) throw error;
      }
      const identity = await resolveAdminIdentity(admin);
      res.json({
        success: true,
        data: {
          user: serializeUser(identity.profile, {
            role: 'super_admin',
            overrideStatus: 'active',
          }),
          business: null,
          subscription: null,
        },
      });
      return;
    }

    const business = auth.business;
    if (!business) {
      throw new AppError(403, 'No business workspace is linked to this account.', 'NO_BUSINESS');
    }

    const { error: profErr } = await admin
      .from('profiles')
      .update({
        full_name: body.fullName,
        company_name: body.companyName,
        address: body.address,
        category: body.category || (auth.profile?.category ?? ''),
      })
      .eq('id', auth.userId);
    if (profErr) {
      throwIfMigrationMissing(profErr);
      throw profErr;
    }

    const businessUpdates: Record<string, unknown> = {
      company_name: body.companyName || business.company_name,
      owner_name: body.fullName,
    };
    if (body.address) businessUpdates.address = body.address;
    if (body.category) businessUpdates.category = body.category;

    const { error: bizErr } = await admin
      .from('businesses')
      .update(businessUpdates)
      .eq('id', business.id)
      .eq('owner_id', auth.userId);
    if (bizErr) throw bizErr;

    await admin
      .from('activity_logs')
      .insert({
        business_id: business.id,
        actor_id: auth.userId,
        actor_role: 'user',
        action: 'PROFILE_UPDATED',
        entity_type: 'user',
        entity_id: auth.userId,
        summary: `Updated own profile (${body.fullName}).`,
        created_by: auth.userId,
      })
      .then(() => undefined, () => undefined);

    const live = await getProfileAndBusiness(admin, auth.userId);
    res.json({
      success: true,
      data: {
        user: serializeUser(live.profile, {
          role: 'user',
          businessId: live.business?.id ?? null,
        }),
        business: serializeBusiness(live.business, live.subscription, live.profile),
        subscription: serializeSubscription(live.subscription, live.business),
      },
    });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Forgot Password — creates a pending request for Super Admin approval
// ---------------------------------------------------------------------------
const forgotSchema = z.object({
  email: z.string().trim().toLowerCase().email(),
  reason: z.string().trim().max(300).optional(),
});

authRouter.post('/request-password-reset', validateBody(forgotSchema), async (req, res, next) => {
  try {
    const { email, reason } = req.body as z.infer<typeof forgotSchema>;
    const admin = getSupabaseAdmin();
    const { data: profile } = await admin
      .from('profiles')
      .select('id, full_name, email')
      .eq('email', email)
      .maybeSingle();

    // Return identical generic message to avoid email enumeration.
    if (profile) {
      const { data: biz } = await admin
        .from('businesses')
        .select('id')
        .eq('owner_id', profile.id)
        .limit(1)
        .maybeSingle();

      // Idempotent: a pending request is not duplicated on repeated clicks.
      const { data: existingRequest } = await admin
        .from('approval_requests')
        .select('id')
        .eq('user_id', profile.id)
        .eq('request_type', 'password_reset')
        .eq('status', 'pending')
        .limit(1)
        .maybeSingle();
      if (existingRequest) {
        res.json({
          success: true,
          message:
            'If that email is registered, a password reset request has been sent to the Super Admin for approval.',
        });
        return;
      }

      const { data: reqRow } = await admin
        .from('approval_requests')
        .insert({
          user_id: profile.id,
          business_id: biz?.id ?? null,
          request_type: 'password_reset',
          old_value: null,
          requested_value: email,
          reason: reason ?? 'Requested via Forgot Password screen.',
          status: 'pending',
          created_by: profile.id,
        })
        .select('id')
        .single();

      await Promise.all([
        admin.from('admin_notifications').insert({
          type: 'password_reset_request',
          title: 'Password Reset Request',
          message: `${profile.full_name} (${email}) requested a password reset.`,
          related_user_id: profile.id,
          related_business_id: biz?.id ?? null,
          related_request_id: reqRow?.id ?? null,
        }),
        admin.from('activity_logs').insert({
          business_id: biz?.id ?? null,
          actor_id: profile.id,
          actor_role: 'user',
          action: 'PASSWORD_RESET_REQUESTED',
          entity_type: 'approval_request',
          entity_id: reqRow?.id ?? null,
          summary: `Password reset requested by ${email}.`,
        }),
      ]);
    }

    res.json({
      success: true,
      message:
        'If that email is registered, a password reset request has been sent to the Super Admin for approval.',
    });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Phone Change Request (authenticated user)
// ---------------------------------------------------------------------------
const phoneChangeSchema = z.object({
  newPhone: z.string().trim().min(10).max(20),
  reason: z.string().trim().max(300).optional(),
});

authRouter.post(
  '/request-phone-change',
  requireAuth,
  validateBody(phoneChangeSchema),
  async (req, res, next) => {
    try {
      const auth = req.auth!;
      const { newPhone, reason } = req.body as z.infer<typeof phoneChangeSchema>;
      const admin = getSupabaseAdmin();
      const profile = auth.profile ?? null;

      const { data: reqRow, error } = await admin
        .from('approval_requests')
        .insert({
          user_id: auth.userId,
          business_id: auth.businessId,
          request_type: 'phone_change',
          old_value: profile?.phone ?? '',
          requested_value: newPhone,
          reason: reason ?? 'Requested phone number update.',
          status: 'pending',
          created_by: auth.userId,
        })
        .select('*')
        .single();
      if (error) throw error;

      await Promise.all([
        admin.from('admin_notifications').insert({
          type: 'phone_change_request',
          title: 'Phone Change Request',
          message: `${profile?.full_name ?? auth.email} requested changing phone to ${newPhone}.`,
          related_user_id: auth.userId,
          related_business_id: auth.businessId,
          related_request_id: reqRow.id,
        }),
        admin.from('activity_logs').insert({
          business_id: auth.businessId,
          actor_id: auth.userId,
          actor_role: 'user',
          action: 'PHONE_CHANGE_REQUESTED',
          entity_type: 'approval_request',
          entity_id: reqRow.id,
          summary: `Phone change requested from "${profile?.phone ?? ''}" to "${newPhone}".`,
        }),
      ]);

      res.status(201).json({ success: true, data: reqRow });
    } catch (err) {
      next(err);
    }
  }
);

// ---------------------------------------------------------------------------
// POST /api/auth/profile/avatar — store user profile picture in DB
// ---------------------------------------------------------------------------
const avatarSchema = z.object({
  avatarUrl: z
    .string()
    .max(1_500_000, 'Profile picture is too large (max ~1 MB).')
    .refine(
      (v) =>
        v === '' ||
        /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(v) ||
        /^https:\/\/.+/.test(v),
      'Invalid image format. Upload a PNG, JPEG, or WEBP image.'
    ),
});

authRouter.post(
  '/profile/avatar',
  requireAuth,
  validateBody(avatarSchema),
  async (req, res, next) => {
    try {
      const auth = req.auth!;
      const { avatarUrl } = req.body as z.infer<typeof avatarSchema>;
      const admin = getSupabaseAdmin();

      const { data: updated, error } = await admin
        .from('profiles')
        .update({ avatar_url: avatarUrl })
        .eq('id', auth.userId)
        .select('*')
        .single();
      throwIfMigrationMissing(error);
      if (error) throw error;

      const { business, subscription } = await getProfileAndBusiness(admin, auth.userId);
      res.json({
        success: true,
        data: {
          user: serializeUser(updated, {
            role: auth.role,
            businessId: auth.businessId,
          }),
          business: serializeBusiness(business, subscription, updated),
          subscription: serializeSubscription(subscription, business),
        },
      });
    } catch (err) {
      next(err);
    }
  }
);

// Ensure unused helpers don't trigger TS unused warnings in some configs.
void ensureSubscriptionForUser;
void UnauthorizedError;
