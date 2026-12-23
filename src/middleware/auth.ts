import type { Request, Response, NextFunction } from 'express';
import { ForbiddenError, UnauthorizedError } from '../lib/errors.js';
import { getSupabaseAdmin, getSupabaseAuthClient } from '../lib/supabase.js';

export type ArthixRole = 'super_admin' | 'user';
export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'deactivated';

export interface AuthContext {
  userId: string;
  email: string;
  role: ArthixRole;
  approvalStatus: ApprovalStatus;
  isActive: boolean;
  businessId: string | null;
  accessToken: string;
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

/**
 * Verifies the Supabase JWT and loads the live profile, role & approval status.
 * NEVER trusts role/status claims sent from the client body.
 */
export async function requireAuth(req: Request, _res: Response, next: NextFunction): Promise<void> {
  try {
    const token = extractBearer(req);
    const authClient = getSupabaseAuthClient();
    const { data, error } = await authClient.auth.getUser(token);
    if (error || !data.user) {
      throw new UnauthorizedError('Invalid or expired session token.');
    }

    const admin = getSupabaseAdmin();
    const [{ data: profile }, { data: roleRow }, { data: business }] = await Promise.all([
      admin.from('profiles').select('id, email, approval_status, is_active').eq('id', data.user.id).maybeSingle(),
      admin.from('user_roles').select('role').eq('user_id', data.user.id).maybeSingle(),
      admin.from('businesses').select('id').eq('owner_id', data.user.id).limit(1).maybeSingle(),
    ]);

    if (!profile) {
      throw new UnauthorizedError('Account profile not found. Please complete registration.');
    }

    const role: ArthixRole = roleRow?.role === 'super_admin' ? 'super_admin' : 'user';
    req.auth = {
      userId: data.user.id,
      email: profile.email,
      role,
      approvalStatus: profile.approval_status as ApprovalStatus,
      isActive: Boolean(profile.is_active),
      businessId: business?.id ?? null,
      accessToken: token,
    };
    next();
  } catch (err) {
    next(err);
  }
}

/**
 * Requires the user to be approved AND active.
 * Immediately blocks pending, rejected, and deactivated accounts — even with valid JWTs!
 */
export function requireApproved(req: Request, _res: Response, next: NextFunction): void {
  const auth = req.auth;
  if (!auth) return next(new UnauthorizedError());
  if (auth.approvalStatus === 'pending') {
    return next(new ForbiddenError('Your account is awaiting SuperAdmin approval.'));
  }
  if (auth.approvalStatus === 'rejected') {
    return next(new ForbiddenError('Your account registration was rejected.'));
  }
  if (auth.approvalStatus === 'deactivated' || !auth.isActive) {
    return next(new ForbiddenError('Your account has been deactivated. Please contact the administrator.'));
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
