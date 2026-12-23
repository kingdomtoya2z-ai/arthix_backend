import { Router } from 'express';
import { z } from 'zod';
import { validateBody } from '../../middleware/validate.js';
import { requireAuth } from '../../middleware/auth.js';
import { getSupabaseAdmin } from '../../lib/supabase.js';
import { BadRequestError, ConflictError } from '../../lib/errors.js';

export const authRouter = Router();

const BUSINESS_CATEGORIES = [
  'Retail',
  'Wholesale',
  'Manufacturing',
  'Trading',
  'Services',
  'E-commerce',
  'Construction',
  'Food & Beverage',
  'Other',
] as const;

const registerSchema = z.object({
  fullName: z.string().trim().min(2).max(120),
  email: z.string().trim().toLowerCase().email(),
  phone: z.string().trim().min(10).max(20),
  password: z.string().min(6).max(128),
  companyName: z.string().trim().min(2).max(150),
  category: z.enum(BUSINESS_CATEGORIES),
  gstNumber: z
    .string()
    .trim()
    .toUpperCase()
    .refine((v) => v === '' || /^[0-9A-Z]{15}$/.test(v), 'GST number must be 15 alphanumeric characters'),
  address: z.string().trim().min(3).max(300),
  city: z.string().trim().min(2).max(100),
  state: z.string().trim().min(2).max(100),
  pinCode: z.string().trim().min(4).max(12),
  country: z.string().trim().min(2).max(80).default('India'),
  website: z.string().trim().url().optional().or(z.literal('')),
  description: z.string().trim().max(500).optional().or(z.literal('')),
  startDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
});

// Public Registration — ALWAYS creates a pending 'user' account. NEVER auto-approves.
authRouter.post('/register', validateBody(registerSchema), async (req, res, next) => {
  try {
    const body = req.body as z.infer<typeof registerSchema>;
    const admin = getSupabaseAdmin();

    // Check duplicate email in profiles first
    const { data: existing } = await admin
      .from('profiles')
      .select('id')
      .eq('email', body.email)
      .maybeSingle();
    if (existing) {
      throw new ConflictError('An account with this email address already exists.');
    }

    // Create auth user (email confirmed false or true depending on Supabase project setting)
    const { data: created, error: authErr } = await admin.auth.admin.createUser({
      email: body.email,
      password: body.password,
      email_confirm: true,
      user_metadata: {
        full_name: body.fullName,
        company_name: body.companyName,
      },
    });
    if (authErr || !created.user) {
      if (authErr?.message?.toLowerCase().includes('already')) {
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
        approval_status: 'pending',
        is_active: false,
        auth_provider: 'email',
        created_by: userId,
      });
      if (profErr) throw profErr;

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
          start_date: body.startDate ?? new Date().toISOString().slice(0, 10),
          created_by: userId,
        })
        .select('id')
        .single();
      if (bizErr) throw bizErr;

      await Promise.all([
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

      res.status(201).json({
        success: true,
        message: 'Registration Submitted Successfully! Your account is waiting for SuperAdmin approval.',
        data: { userId, approvalStatus: 'pending' },
      });
    } catch (dbErr) {
      // Roll back orphaned auth user on DB failure
      await admin.auth.admin.deleteUser(userId).catch(() => undefined);
      throw dbErr;
    }
  } catch (err) {
    next(err);
  }
});

// Returns live authenticated profile, role, status & business (works for pending users too so UI can gate properly)
authRouter.get('/me', requireAuth, async (req, res, next) => {
  try {
    const auth = req.auth!;
    const admin = getSupabaseAdmin();
    const [{ data: profile }, { data: business }] = await Promise.all([
      admin.from('profiles').select('*').eq('id', auth.userId).single(),
      auth.businessId
        ? admin.from('businesses').select('*').eq('id', auth.businessId).maybeSingle()
        : Promise.resolve({ data: null }),
    ]);

    res.json({
      success: true,
      data: {
        userId: auth.userId,
        role: auth.role,
        approvalStatus: auth.approvalStatus,
        isActive: auth.isActive,
        profile,
        business,
      },
    });
  } catch (err) {
    next(err);
  }
});

// Forgot Password — creates a PENDING request for SuperAdmin approval (NEVER sends link immediately)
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

    // Return identical generic message to avoid email enumeration
    if (profile) {
      const { data: biz } = await admin
        .from('businesses')
        .select('id')
        .eq('owner_id', profile.id)
        .limit(1)
        .maybeSingle();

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
      message: 'If that email is registered, a password reset request has been sent to SuperAdmin for approval.',
    });
  } catch (err) {
    next(err);
  }
});

// Phone Change Request (authenticated user)
const phoneChangeSchema = z.object({
  newPhone: z.string().trim().min(10).max(20),
  reason: z.string().trim().max(300).optional(),
});

authRouter.post('/request-phone-change', requireAuth, validateBody(phoneChangeSchema), async (req, res, next) => {
  try {
    const auth = req.auth!;
    const { newPhone, reason } = req.body as z.infer<typeof phoneChangeSchema>;
    const admin = getSupabaseAdmin();
    const { data: profile } = await admin
      .from('profiles')
      .select('phone, full_name')
      .eq('id', auth.userId)
      .single();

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
});
