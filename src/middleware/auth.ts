import type { Request, Response, NextFunction } from 'express';
import { env } from '../config/env.js';
import { AppError, ForbiddenError, UnauthorizedError } from '../lib/errors.js';
import { verifyAccessToken } from '../lib/jwt.js';
import { getSupabaseAdmin } from '../lib/supabase.js';
import {
  loadLiveUserContext,
  resolveAdminIdentity,
  throwIfMigrationMissing,
  type BusinessRow,
  type ProfileRow,
  type SessionRow,
  type SubscriptionRow,
} from '../lib/arthix.js';

export type ArthixRole = 'super_admin' | 'user';
export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'deactivated';

export interface AuthContext {
  userId: string;
  email: string;
  role: ArthixRole;
  approvalStatus: ApprovalStatus;
  isActive: boolean;
  businessId: string | null;
  sessionId: string;
  accessToken: string;
  profile?: ProfileRow | null;
  business?: BusinessRow | null;
  subscription?: SubscriptionRow | null;
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}

function extractBearer(req: Request): string {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    throw new UnauthorizedError('Missing Bearer access token.');
  }
  const token = header.slice('Bearer '.length).trim();
  if (!token) throw new UnauthorizedError('Empty Bearer access token.');
  return token;
}

function sessionEndedError(session: SessionRow): AppError {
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
  return new AppError(
    401,
    'Your session has ended. Please sign in again.',
    'SESSION_REVOKED'
  );
}

/**
 * Verifies the backend-issued access JWT AND its live session row in
 * `app_sessions`, then loads live profile/approval/business/subscription state.
 * Enforces single-device login and blocks pending, rejected, deactivated and
 * expired-subscription accounts even if their token is still cryptographically
 * valid. Role/status claims are NEVER trusted from the client body.
 */
export async function requireAuth(req: Request, _res: Response, next: NextFunction): Promise<void> {
  try {
    const token = extractBearer(req);
    const payload = verifyAccessToken(token);
    if (!payload) {
      throw new AppError(401, 'Invalid or expired access token.', 'TOKEN_EXPIRED');
    }

    const admin = getSupabaseAdmin();
    const { data: sessionData, error: sessionErr } = await admin
      .from('app_sessions')
      .select('*')
      .eq('id', payload.sid)
      .maybeSingle();
    throwIfMigrationMissing(sessionErr);
    if (sessionErr) throw sessionErr;
    const session = (sessionData as SessionRow | null) ?? null;
    if (!session) {
      throw new AppError(401, 'Session not found. Please sign in again.', 'SESSION_REVOKED');
    }
    if (session.revoked_at) throw sessionEndedError(session);
    if (new Date(session.expires_at).getTime() <= Date.now()) {
      throw new AppError(401, 'Session expired. Please sign in again.', 'SESSION_EXPIRED');
    }
    if (session.user_id !== payload.sub || session.role !== payload.role) {
      throw new AppError(401, 'Invalid session token.', 'SESSION_INVALID');
    }

    const deviceHeader = String(req.headers['x-device-id'] ?? '').trim();
    if (deviceHeader && session.device_id && deviceHeader !== session.device_id) {
      throw new AppError(
        401,
        'This session is bound to another device. Please sign in again.',
        'SESSION_REPLACED'
      );
    }

    if (session.role === 'super_admin') {
      if (!env.adminEmail || session.email.toLowerCase() !== env.adminEmail) {
        throw new AppError(401, 'Administrator session is no longer valid.', 'SESSION_REVOKED');
      }
      const identity = await resolveAdminIdentity(admin);
      req.auth = {
        userId: session.user_id,
        email: session.email,
        role: 'super_admin',
        approvalStatus: 'approved',
        isActive: true,
        businessId: null,
        sessionId: session.id,
        accessToken: token,
        profile: identity.profile,
        business: null,
        subscription: null,
      };
    } else {
      const live = await loadLiveUserContext(admin, session.user_id);
      req.auth = {
        userId: session.user_id,
        email: live.profile.email,
        role: 'user',
        approvalStatus: 'approved',
        isActive: true,
        businessId: live.business.id,
        sessionId: session.id,
        accessToken: token,
        profile: live.profile,
        business: live.business,
        subscription: live.subscription,
      };
    }

    // Best-effort last-seen tracking; never blocks the request. Throttled so
    // short-interval sync polls don't write to app_sessions every few seconds.
    const lastSeenAt = Date.parse(session.last_seen_at ?? '');
    if (!Number.isFinite(lastSeenAt) || Date.now() - lastSeenAt > 60_000) {
      void admin
        .from('app_sessions')
        .update({ last_seen_at: new Date().toISOString() })
        .eq('id', session.id)
        .then(() => undefined, () => undefined);
    }

    next();
  } catch (err) {
    next(err);
  }
}

/**
 * Requires the user to be approved AND active. State is already checked live
 * in requireAuth; this remains a defensive guard for route composition.
 */
export function requireApproved(req: Request, _res: Response, next: NextFunction): void {
  const auth = req.auth;
  if (!auth) return next(new UnauthorizedError());
  if (auth.approvalStatus === 'pending') {
    return next(new AppError(403, 'Your account is awaiting Super Admin approval.', 'APPROVAL_PENDING'));
  }
  if (auth.approvalStatus === 'rejected') {
    return next(new AppError(403, 'Your account registration was rejected.', 'APPROVAL_REJECTED'));
  }
  if (auth.approvalStatus === 'deactivated' || !auth.isActive) {
    return next(
      new AppError(
        403,
        'Your account has been blocked or deactivated. Please contact the administrator.',
        'ACCOUNT_BLOCKED'
      )
    );
  }
  next();
}

export function requireSuperAdmin(req: Request, _res: Response, next: NextFunction): void {
  const auth = req.auth;
  if (!auth) return next(new UnauthorizedError());
  if (auth.role !== 'super_admin') {
    return next(new ForbiddenError('SuperAdmin access required.'));
  }
  next();
}
