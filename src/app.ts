import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { env, hasServiceRoleKey } from './config/env.js';
import { authRouter } from './modules/auth/auth.routes.js';
import { adminRouter } from './modules/admin/admin.routes.js';
import { businessRouter } from './modules/business/business.routes.js';
import { errorHandler } from './middleware/errorHandler.js';

export function createApp() {
  const app = express();

  // Railway terminates TLS at its edge proxy and forwards the client IP in
  // X-Forwarded-For. Trust that single hop so express-rate-limit keys on the
  // real client IP and does not raise ERR_ERL_UNEXPECTED_X_FORWARDED_FOR.
  app.set('trust proxy', 1);

  app.use(helmet());
  app.use(
    cors({
      origin: env.allowedOrigins.length > 0 ? env.allowedOrigins : true,
      credentials: true,
    })
  );
  app.use(express.json({ limit: '2mb' }));

  const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 300,
    standardHeaders: true,
    legacyHeaders: false,
  });
  app.use('/api', limiter);

  app.get('/health', (_req, res) => {
    res.json({
      success: true,
      service: 'arthix-backend',
      supabaseConfigured: Boolean(env.supabaseUrl && env.supabaseAnonKey),
      serviceRoleConfigured: hasServiceRoleKey,
      googleSignInConfigured: Boolean(env.googleWebClientId),
      timestamp: new Date().toISOString(),
    });
  });

  app.use('/api/auth', authRouter);
  app.use('/api/admin', adminRouter);
  app.use('/api/business', businessRouter);

  app.use((_req, res) => {
    res.status(404).json({
      success: false,
      error: { code: 'NOT_FOUND', message: 'Endpoint not found.' },
    });
  });

  app.use(errorHandler);
  return app;
}
