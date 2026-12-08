import express from 'express';
import cors from 'cors';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import { config } from './config/index.js';
import { prisma } from './lib/prisma.js';
import authRouter from './modules/auth/auth.controller.js';
import superadminRouter from './modules/superadmin/tenants.controller.js';
import legalParamsRouter from './modules/superadmin/legal-parameters.controller.js';
import sunatRouter from './modules/sunat/sunat.controller.js';
import tenantRouter from './modules/tenant/tenant.controller.js';

const app = express();
app.set('trust proxy', 1);

if (process.env.NODE_ENV === 'production' || process.env.VERCEL === '1') {
  if (!process.env.JWT_SECRET) {
    console.warn('[SECURITY] JWT_SECRET no definido en variables de entorno; usando clave de respaldo.');
  }
  if (!process.env.RECAPTCHA_SECRET_KEY) {
    console.warn('[SECURITY] RECAPTCHA_SECRET_KEY no definido en variables de entorno.');
  }
  if (!process.env.CORS_ORIGIN) {
    console.warn('[SECURITY] CORS_ORIGIN vacío en producción; se permiten orígenes arbitrarios.');
  }
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Directorio del frontend compilado con Angular 19
const angularDistDir = fs.existsSync(path.resolve(__dirname, '../../frontend/dist/frontend/browser'))
  ? path.resolve(__dirname, '../../frontend/dist/frontend/browser')
  : path.resolve(process.cwd(), 'frontend/dist/frontend/browser');

// Middlewares globales: CORS configurable por entorno (CORS_ORIGIN="https://app.pages.dev,https://rrhh.piorico.pe")
const allowedOrigins = (process.env.CORS_ORIGIN || '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin)) {
        callback(null, true);
        return;
      }
      callback(new Error(`Origen no autorizado por CORS: ${origin}`));
    },
    credentials: true,
  })
);
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));

// Servir Angular 19 compilado directamente
if (fs.existsSync(angularDistDir)) {
  app.use(express.static(angularDistDir));
}

// Endpoint de Salud (incluye verificación ligera a Neon PostgreSQL)
app.get('/health', async (_req, res) => {
  let dbStatus = 'ok';
  try {
    await prisma.$queryRaw`SELECT 1`;
  } catch {
    dbStatus = 'error';
  }
  res.status(dbStatus === 'ok' ? 200 : 503).json({
    status: dbStatus === 'ok' ? 'OK' : 'DEGRADED',
    database: dbStatus,
    timestamp: new Date().toISOString(),
    service: 'Pío Rico - Sistema de Recursos Humanos, Planillas y Asistencia',
    frameworkFrontend: 'Angular (Standalone + Signals)',
    market: 'PE - SUNAT / MTPE / AFPnet',
  });
});

// Registro de Rutas API
app.use('/api/v1/auth', authRouter);
app.use('/api/v1/superadmin', superadminRouter);
app.use('/api/v1/legal-parameters', legalParamsRouter);
app.use('/api/v1/sunat', sunatRouter);
app.use('/api/v1/tenant', tenantRouter);

// Fallback SPA para Angular Router
app.get('*', (_req, res) => {
  const indexHtml = path.join(angularDistDir, 'index.html');
  if (fs.existsSync(indexHtml)) {
    res.sendFile(indexHtml);
  } else {
    res.status(200).send('Pío Rico RRHH Backend activo. Ejecuta "npm run build" en frontend para compilar Angular.');
  }
});

process.on('uncaughtException', (err) => {
  console.error('[CRITICAL] Uncaught exception:', err);
});
process.on('unhandledRejection', (reason, promise) => {
  console.error('[CRITICAL] Unhandled rejection at:', promise, 'reason:', reason);
});

if (process.env.VERCEL !== '1') {
  app.listen(config.port, '0.0.0.0', () => {
    console.log(`=======================================================`);
    console.log(`🚀 PÍO RICO - Recursos Humanos, Planillas & Asistencia`);
    console.log(`🌐 Acceso Web: http://localhost:${config.port}`);
    console.log(`🇵🇪 Cumplimiento: T-Registro, PLAME, AFPnet, D.L. 728, D.S. 007-2002-TR`);
    console.log(`=======================================================`);
  });
}

export default app;
