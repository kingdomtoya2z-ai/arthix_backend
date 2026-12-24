import WebSocket from 'ws';
import {
  createClient,
  type SupabaseClient,
  type SupabaseClientOptions,
} from '@supabase/supabase-js';
import { env } from '../config/env.js';

let _adminClient: SupabaseClient | null = null;

// The backend only uses Supabase Auth/Postgres/Storage, never Realtime. The
// SDK still constructs a RealtimeClient eagerly, and newer versions throw when
// the runtime has no global WebSocket (Node < 22 on some deployments). Supplying
// `ws` explicitly keeps production working on every supported Node version.
type RealtimeOptions = NonNullable<SupabaseClientOptions<'public'>['realtime']>;
const realtimeOptions: RealtimeOptions = {
  transport: WebSocket as unknown as RealtimeOptions['transport'],
};

/**
 * Server-side Supabase client using the service_role key.
 * NEVER expose this key or client directly to Flutter.
 */
export function getSupabaseAdmin(): SupabaseClient {
  if (!env.supabaseUrl || !env.supabaseServiceRoleKey) {
    throw new Error(
      'SUPABASE_SERVICE_ROLE_KEY is required on the server for privileged operations. Set it in backend/.env.'
    );
  }
  if (!_adminClient) {
    _adminClient = createClient(env.supabaseUrl, env.supabaseServiceRoleKey, {
      auth: { autoRefreshToken: false, persistSession: false },
      realtime: realtimeOptions,
    });
  }
  return _adminClient;
}

/**
 * Public anon client for verifying user JWTs safely.
 */
export function getSupabaseAuthClient(): SupabaseClient {
  if (!env.supabaseUrl || !env.supabaseAnonKey) {
    throw new Error('Missing SUPABASE_URL or SUPABASE_ANON_KEY in backend/.env.');
  }
  return createClient(env.supabaseUrl, env.supabaseAnonKey, {
    auth: { autoRefreshToken: false, persistSession: false },
    realtime: realtimeOptions,
  });
}

/**
 * Scoped client executing with the caller's JWT (RLS enforced).
 */
export function getSupabaseUserClient(accessToken: string): SupabaseClient {
  return createClient(env.supabaseUrl, env.supabaseAnonKey, {
    global: { headers: { Authorization: `Bearer ${accessToken}` } },
    auth: { autoRefreshToken: false, persistSession: false },
    realtime: realtimeOptions,
  });
}
