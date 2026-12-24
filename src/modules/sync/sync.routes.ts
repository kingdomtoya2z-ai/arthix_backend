import crypto from 'node:crypto';
import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import type { SupabaseClient } from '@supabase/supabase-js';
import { requireAuth } from '../../middleware/auth.js';
import { getSupabaseAdmin } from '../../lib/supabase.js';
import { throwIfMigrationMissing } from '../../lib/arthix.js';

export const syncRouter = Router();

// Every sync probe requires a verified live session (which also enforces
// approval, active-account and subscription-cycle gates).
syncRouter.use(requireAuth);

// Polling is keyed per authenticated user rather than per IP so two devices
// sharing a NAT (e.g. owner + admin phones) never consume each other's budget.
// 3600 probes / 15 min allows a 5-second poll (2700) with headroom.
const syncLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 3600,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => `sync:${req.auth?.userId ?? 'anonymous'}`,
});

type RowFilter = (query: any) => any;

/**
 * Produces a compact fingerprint for one table scoped to the caller's tenant:
 * the exact row count catches inserts/deletes, and the newest `updated_at`
 * catches edits (all ARTHIX tables have an updated_at trigger). Only one row
 * is transferred, keeping 5-second polling cheap.
 */
async function tableVersion(
  admin: SupabaseClient,
  table: string,
  applyFilter?: RowFilter
): Promise<string> {
  let query = admin
    .from(table)
    .select('updated_at', { count: 'exact' })
    .order('updated_at', { ascending: false })
    .limit(1);
  if (applyFilter) query = applyFilter(query);
  const { data, count, error } = await query;
  throwIfMigrationMissing(error);
  if (error) throw error;
  const rows = (data ?? []) as Array<{ updated_at?: string | null }>;
  const latest = rows[0]?.updated_at ?? '';
  return `${table}:${count ?? 0}:${latest}`;
}

/**
 * Lightweight cross-party revision endpoint polled by the Flutter app.
 *
 * - Super Admin revision tracks governance data shown in the admin console
 *   (signups, approvals, users, subscriptions/dues, payments).
 * - User revision tracks the caller's own profile, workspace details,
 *   subscription cycle, subscription payments, approval requests and ERP
 *   snapshot so admin-side changes are picked up without restarting the app.
 */
syncRouter.get('/revision', syncLimiter, async (req, res, next) => {
  try {
    const auth = req.auth!;
    const admin = getSupabaseAdmin();
    let revision: string;

    if (auth.role === 'super_admin') {
      const parts = await Promise.all([
        tableVersion(admin, 'profiles'),
        tableVersion(admin, 'businesses'),
        tableVersion(admin, 'approval_requests'),
        tableVersion(admin, 'user_subscriptions'),
        tableVersion(admin, 'subscription_payments'),
      ]);
      revision = `admin:${crypto
        .createHash('sha256')
        .update(parts.join('|'))
        .digest('hex')
        .slice(0, 32)}`;
    } else {
      const userId = auth.userId;
      const businessId = auth.businessId;
      const parts = await Promise.all([
        tableVersion(admin, 'profiles', (q) => q.eq('id', userId)),
        tableVersion(admin, 'businesses', (q) => q.eq('owner_id', userId)),
        tableVersion(admin, 'user_subscriptions', (q) => q.eq('user_id', userId)),
        tableVersion(admin, 'subscription_payments', (q) =>
          businessId
            ? q.or(`user_id.eq.${userId},business_id.eq.${businessId}`)
            : q.eq('user_id', userId)
        ),
        tableVersion(admin, 'approval_requests', (q) => q.eq('user_id', userId)),
        businessId
          ? tableVersion(admin, 'business_snapshots', (q) => q.eq('business_id', businessId))
          : Promise.resolve('business_snapshots:none'),
      ]);
      revision = `user:${crypto
        .createHash('sha256')
        .update(parts.join('|'))
        .digest('hex')
        .slice(0, 32)}`;
    }

    res.json({
      success: true,
      data: {
        scope: auth.role === 'super_admin' ? 'admin' : 'user',
        revision,
        businessId: auth.businessId,
        serverTime: new Date().toISOString(),
      },
    });
  } catch (err) {
    next(err);
  }
});
