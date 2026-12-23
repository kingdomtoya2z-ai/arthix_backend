import { Router } from 'express';
import { z } from 'zod';
import { requireApproved, requireAuth, requireSuperAdmin } from '../../middleware/auth.js';
import { validateBody } from '../../middleware/validate.js';
import { getSupabaseAdmin } from '../../lib/supabase.js';
import { BadRequestError, ForbiddenError, NotFoundError } from '../../lib/errors.js';
import { env } from '../../config/env.js';

export const adminRouter = Router();

// Every admin route requires verified JWT + approved active status + super_admin role
adminRouter.use(requireAuth, requireApproved, requireSuperAdmin);

// 1. Overview KPIs
adminRouter.get('/overview', async (_req, res, next) => {
  try {
    const admin = getSupabaseAdmin();
    const [
      { data: profiles },
      { count: businessCount },
      { data: requests },
      { data: payments },
      { count: unreadNotifications },
    ] = await Promise.all([
      admin.from('profiles').select('id, approval_status, is_active'),
      admin.from('businesses').select('id', { count: 'exact', head: true }),
      admin.from('approval_requests').select('request_type, status').eq('status', 'pending'),
      admin.from('subscription_payments').select('amount_paid, payment_status, billing_month'),
      admin.from('admin_notifications').select('id', { count: 'exact', head: true }).eq('is_read', false),
    ]);

    const all = profiles ?? [];
    const totalUsers = all.length;
    const pendingApprovals = all.filter((u) => u.approval_status === 'pending').length;
    const activeUsers = all.filter((u) => u.approval_status === 'approved' && u.is_active).length;
    const deactivatedUsers = all.filter((u) => u.approval_status === 'deactivated' || !u.is_active).length;
    const pendingPasswordRequests = (requests ?? []).filter((r) => r.request_type === 'password_reset').length;
    const pendingPhoneRequests = (requests ?? []).filter((r) => r.request_type === 'phone_change').length;
    const monthlyRevenue = (payments ?? [])
      .filter((p) => p.payment_status === 'paid' || p.payment_status === 'partial')
      .reduce((sum, p) => sum + Number(p.amount_paid ?? 0), 0);
    const pendingPayments = (payments ?? []).filter((p) => p.payment_status === 'pending').length;
    const overduePayments = (payments ?? []).filter((p) => p.payment_status === 'overdue').length;

    res.json({
      success: true,
      data: {
        totalUsers,
        pendingApprovals,
        activeUsers,
        deactivatedUsers,
        totalBusinesses: businessCount ?? 0,
        pendingPasswordRequests,
        pendingPhoneRequests,
        monthlyRevenue: Number(monthlyRevenue.toFixed(2)),
        pendingPayments,
        overduePayments,
        unreadNotifications: unreadNotifications ?? 0,
      },
    });
  } catch (err) {
    next(err);
  }
});

// 2. New Users (pending / rejected) & Current Users (approved / deactivated)
adminRouter.get('/users', async (req, res, next) => {
  try {
    const scope = String(req.query.scope ?? 'all');
    const admin = getSupabaseAdmin();
    let query = admin
      .from('profiles')
      .select(`
        *,
        businesses(*),
        user_roles(role),
        user_subscriptions(*)
      `)
      .order('created_at', { ascending: false });

    if (scope === 'new') {
      query = query.in('approval_status', ['pending', 'rejected']);
    } else if (scope === 'current') {
      query = query.in('approval_status', ['approved', 'deactivated']);
    }

    const { data, error } = await query;
    if (error) throw error;
    res.json({ success: true, data: data ?? [] });
  } catch (err) {
    next(err);
  }
});

// 3. Approve / Reject / Activate / Deactivate user
const userActionSchema = z.object({
  reason: z.string().trim().max(300).optional(),
});

adminRouter.post('/users/:userId/:action', validateBody(userActionSchema), async (req, res, next) => {
  try {
    const adminId = req.auth!.userId;
    const { userId, action } = req.params;
    const { reason } = req.body as z.infer<typeof userActionSchema>;
    if (!['approve', 'reject', 'activate', 'deactivate'].includes(action)) {
      throw new BadRequestError(`Unsupported action: ${action}`);
    }
    if (userId === adminId && (action === 'deactivate' || action === 'reject')) {
      throw new ForbiddenError('SuperAdmin cannot deactivate or reject their own account.');
    }

    const admin = getSupabaseAdmin();
    const { data: target } = await admin.from('profiles').select('id, email, full_name').eq('id', userId).maybeSingle();
    if (!target) throw new NotFoundError('User not found.');

    const updates: Record<string, unknown> = {};
    let notifType = 'system';
    let notifTitle = '';
    let notifMessage = '';

    if (action === 'approve' || action === 'activate') {
      updates.approval_status = 'approved';
      updates.is_active = true;
      updates.approved_at = new Date().toISOString();
      updates.approved_by = adminId;
      notifType = 'account_approved';
      notifTitle = 'Account Approved';
      notifMessage = 'Your ARTHIX account is now active. You can sign in and access your business dashboard.';
    } else if (action === 'reject') {
      updates.approval_status = 'rejected';
      updates.is_active = false;
      updates.rejection_reason = reason ?? null;
      notifType = 'account_rejected';
      notifTitle = 'Registration Rejected';
      notifMessage = reason ? `Registration rejected: ${reason}` : 'Your registration was rejected by SuperAdmin.';
    } else {
      updates.approval_status = 'deactivated';
      updates.is_active = false;
      updates.deactivated_at = new Date().toISOString();
      notifType = 'account_deactivated';
      notifTitle = 'Account Deactivated';
      notifMessage = 'Your account has been deactivated. Your business data is preserved safely.';
    }

    const { error } = await admin.from('profiles').update(updates).eq('id', userId);
    if (error) throw error;

    await Promise.all([
      admin.from('user_notifications').insert({
        user_id: userId,
        type: notifType,
        title: notifTitle,
        message: notifMessage,
        created_by: adminId,
      }),
      admin.from('activity_logs').insert({
        actor_id: adminId,
        actor_role: 'super_admin',
        action: `USER_${action.toUpperCase()}D`,
        entity_type: 'user',
        entity_id: userId,
        summary: `SuperAdmin performed "${action}" on ${target.email}${reason ? ` (${reason})` : ''}.`,
        created_by: adminId,
      }),
    ]);

    res.json({ success: true, data: { userId, action } });
  } catch (err) {
    next(err);
  }
});

// 4. Approval Requests (Password Reset & Phone Change)
adminRouter.get('/approval-requests', async (req, res, next) => {
  try {
    const status = req.query.status ? String(req.query.status) : null;
    const admin = getSupabaseAdmin();
    let query = admin
      .from('approval_requests')
      .select('*, profiles:user_id(full_name, email, phone)')
      .order('created_at', { ascending: false });
    if (status) query = query.eq('status', status);
    const { data, error } = await query;
    if (error) throw error;
    res.json({ success: true, data: data ?? [] });
  } catch (err) {
    next(err);
  }
});

const reviewRequestSchema = z.object({
  decision: z.enum(['approved', 'rejected']),
  adminNote: z.string().trim().max(300).optional(),
});

adminRouter.post('/approval-requests/:requestId/review', validateBody(reviewRequestSchema), async (req, res, next) => {
  try {
    const adminId = req.auth!.userId;
    const { requestId } = req.params;
    const { decision, adminNote } = req.body as z.infer<typeof reviewRequestSchema>;
    const admin = getSupabaseAdmin();

    const { data: reqRow } = await admin
      .from('approval_requests')
      .select('*, profiles:user_id(id, email, phone, full_name)')
      .eq('id', requestId)
      .maybeSingle();
    if (!reqRow) throw new NotFoundError('Approval request not found.');
    if (reqRow.status !== 'pending') {
      throw new BadRequestError('This request has already been reviewed.');
    }

    await admin
      .from('approval_requests')
      .update({
        status: decision,
        reviewed_by: adminId,
        reviewed_at: new Date().toISOString(),
        admin_note: adminNote ?? null,
      })
      .eq('id', requestId);

    const profile = reqRow.profiles as { id: string; email: string; phone: string; full_name: string } | null;

    if (reqRow.request_type === 'password_reset' && decision === 'approved' && profile?.email) {
      // Secure password reset link via Supabase Auth — admin NEVER sees any password!
      await admin.auth.resetPasswordForEmail(profile.email, {
        redirectTo: env.passwordResetRedirectUrl,
      });
    }

    if (reqRow.request_type === 'phone_change' && decision === 'approved' && reqRow.requested_value) {
      await admin.from('profiles').update({ phone: reqRow.requested_value }).eq('id', reqRow.user_id);
      if (reqRow.business_id) {
        await admin.from('businesses').update({ phone: reqRow.requested_value }).eq('id', reqRow.business_id);
      }
    }

    const notifType = `${reqRow.request_type}_${decision}`;
    await Promise.all([
      admin.from('user_notifications').insert({
        user_id: reqRow.user_id,
        business_id: reqRow.business_id,
        type: notifType,
        title: `${reqRow.request_type === 'password_reset' ? 'Password Reset' : 'Phone Change'} ${decision === 'approved' ? 'Approved' : 'Rejected'}`,
        message:
          decision === 'approved' && reqRow.request_type === 'password_reset'
            ? 'Your password reset was approved. Check your email for the secure reset link.'
            : decision === 'approved'
              ? `Your phone number has been updated to ${reqRow.requested_value}.`
              : adminNote ?? 'Your request was rejected by SuperAdmin.',
        created_by: adminId,
      }),
      admin.from('activity_logs').insert({
        business_id: reqRow.business_id,
        actor_id: adminId,
        actor_role: 'super_admin',
        action: `${reqRow.request_type.toUpperCase()}_${decision.toUpperCase()}`,
        entity_type: 'approval_request',
        entity_id: requestId,
        old_data: { value: reqRow.old_value },
        new_data: { value: reqRow.requested_value },
        summary: `SuperAdmin ${decision} ${reqRow.request_type} request for ${profile?.email ?? reqRow.user_id}.`,
        created_by: adminId,
      }),
    ]);

    res.json({ success: true, data: { requestId, decision } });
  } catch (err) {
    next(err);
  }
});

// 5. Manual Subscription & Payment Management (separate from account active status!)
const recordSubPaymentSchema = z.object({
  userId: z.string().uuid(),
  billingMonth: z.string().regex(/^\d{4}-\d{2}$/),
  billingStartDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  billingEndDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  expectedAmount: z.number().nonnegative(),
  amountPaid: z.number().nonnegative(),
  paymentStatus: z.enum(['pending', 'partial', 'paid', 'overdue']),
  paymentDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
  paymentMethod: z.string().trim().max(40).default('UPI'),
  paymentReference: z.string().trim().max(100).optional(),
  notes: z.string().trim().max(400).optional(),
});

adminRouter.get('/subscriptions/payments', async (_req, res, next) => {
  try {
    const admin = getSupabaseAdmin();
    const { data, error } = await admin
      .from('subscription_payments')
      .select('*, profiles:user_id(full_name, email), businesses:business_id(company_name)')
      .order('billing_start_date', { ascending: false });
    if (error) throw error;
    res.json({ success: true, data: data ?? [] });
  } catch (err) {
    next(err);
  }
});

adminRouter.post('/subscriptions/payments', validateBody(recordSubPaymentSchema), async (req, res, next) => {
  try {
    const adminId = req.auth!.userId;
    const body = req.body as z.infer<typeof recordSubPaymentSchema>;
    const admin = getSupabaseAdmin();

    const { data: sub } = await admin
      .from('user_subscriptions')
      .select('id, business_id')
      .eq('user_id', body.userId)
      .maybeSingle();
    if (!sub) throw new NotFoundError('Subscription record not found for user.');

    const { data: payment, error } = await admin
      .from('subscription_payments')
      .insert({
        subscription_id: sub.id,
        user_id: body.userId,
        business_id: sub.business_id,
        billing_month: body.billingMonth,
        billing_start_date: body.billingStartDate,
        billing_end_date: body.billingEndDate,
        expected_amount: body.expectedAmount,
        amount_paid: body.amountPaid,
        payment_status: body.paymentStatus,
        payment_date: body.paymentDate ?? null,
        payment_method: body.paymentMethod,
        payment_reference: body.paymentReference ?? null,
        notes: body.notes ?? null,
        recorded_by: adminId,
        created_by: adminId,
      })
      .select('*')
      .single();
    if (error) throw error;

    await admin
      .from('user_subscriptions')
      .update({
        status: body.paymentStatus,
        current_period_start: body.billingStartDate,
        current_period_end: body.billingEndDate,
        next_billing_date: body.paymentStatus === 'paid' ? body.billingEndDate : undefined,
      })
      .eq('id', sub.id);

    await admin.from('activity_logs').insert({
      business_id: sub.business_id,
      actor_id: adminId,
      actor_role: 'super_admin',
      action: 'SUBSCRIPTION_PAYMENT_RECORDED',
      entity_type: 'subscription_payment',
      entity_id: payment.id,
      summary: `Recorded ${body.paymentStatus} subscription payment ₹${body.amountPaid} for ${body.billingMonth}.`,
      created_by: adminId,
    });

    res.status(201).json({ success: true, data: payment });
  } catch (err) {
    next(err);
  }
});

// 6. Admin Notifications & Activity Logs
adminRouter.get('/notifications', async (_req, res, next) => {
  try {
    const admin = getSupabaseAdmin();
    const { data, error } = await admin
      .from('admin_notifications')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(100);
    if (error) throw error;
    res.json({ success: true, data: data ?? [] });
  } catch (err) {
    next(err);
  }
});

adminRouter.post('/notifications/:id/read', async (req, res, next) => {
  try {
    const admin = getSupabaseAdmin();
    await admin
      .from('admin_notifications')
      .update({ is_read: true, read_at: new Date().toISOString() })
      .eq('id', req.params.id);
    res.json({ success: true });
  } catch (err) {
    next(err);
  }
});

adminRouter.post('/notifications/read-all', async (_req, res, next) => {
  try {
    const admin = getSupabaseAdmin();
    await admin
      .from('admin_notifications')
      .update({ is_read: true, read_at: new Date().toISOString() })
      .eq('is_read', false);
    res.json({ success: true });
  } catch (err) {
    next(err);
  }
});

adminRouter.get('/activity-logs', async (_req, res, next) => {
  try {
    const admin = getSupabaseAdmin();
    const { data, error } = await admin
      .from('activity_logs')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(200);
    if (error) throw error;
    res.json({ success: true, data: data ?? [] });
  } catch (err) {
    next(err);
  }
});
