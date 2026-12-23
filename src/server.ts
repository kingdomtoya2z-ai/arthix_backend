import { env } from './config/env.js';
import { createApp } from './app.js';

const app = createApp();

app.listen(env.port, () => {
  console.log(`ARTHIX API running on http://localhost:${env.port} (${env.nodeEnv})`);
  if (!env.supabaseServiceRoleKey) {
    console.warn(
      '[ARTHIX WARNING] SUPABASE_SERVICE_ROLE_KEY is empty in backend/.env. ' +
      'Admin and atomic RPC routes require it locally.'
    );
  }
});
