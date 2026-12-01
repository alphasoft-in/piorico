import { Router, Request, Response, NextFunction } from 'express';
import { SunatService } from './sunat.service.js';

const router = Router();

// Rate-limiter en memoria para proteger cuota externa de SUNAT/RENIEC en producción (30 req/min por IP)
const sunatRateWindow = new Map<string, { count: number; resetAt: number }>();
function sunatRateLimit(req: Request, res: Response, next: NextFunction): void {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const entry = sunatRateWindow.get(ip);
  if (!entry || now > entry.resetAt) {
    sunatRateWindow.set(ip, { count: 1, resetAt: now + 60_000 });
    next();
    return;
  }
  if (entry.count >= 30) {
    res.status(429).json({
      success: false,
      message: 'Demasiadas consultas SUNAT/RENIEC desde esta IP. Intenta nuevamente en 1 minuto.',
    });
    return;
  }
  entry.count++;
  next();
}

router.use(sunatRateLimit);

/**
 * GET /api/v1/sunat/ruc/:ruc
 * Consulta de RUC con auto-guardado en base de datos local
 * No requiere token estricto para permitir auto-completado ágil en onboarding y registro
 */
router.get('/ruc/:ruc', async (req: Request, res: Response): Promise<void> => {
  const { ruc } = req.params;

  try {
    const data = await SunatService.lookupRuc(ruc);

    res.json({
      success: true,
      message: data.source === 'LOCAL_DATABASE' 
        ? 'Datos obtenidos instantáneamente desde base de datos local' 
        : 'Datos consultados en vivo desde SUNAT y almacenados en base de datos local',
      data,
    });
  } catch (error: any) {
    res.status(400).json({
      success: false,
      message: error.message || 'Error al procesar la consulta de RUC.',
    });
  }
});

/**
 * GET /api/v1/sunat/dni/:dni
 * Consulta de DNI con auto-completado para T-Registro
 */
router.get('/dni/:dni', async (req: Request, res: Response): Promise<void> => {
  const { dni } = req.params;
  const force = req.query.force === 'true' || req.query.forceReniec === 'true';

  try {
    const data = await SunatService.lookupDni(dni, force);

    res.json({
      success: true,
      message: data.source === 'LOCAL_DATABASE'
        ? 'Datos obtenidos desde la base de datos local'
        : 'Datos consultados en vivo desde RENIEC',
      data,
    });
  } catch (error: any) {
    res.status(400).json({
      success: false,
      message: error.message || 'Error al procesar la consulta de DNI.',
    });
  }
});

/**
 * GET /api/v1/sunat/cache
 * Permite explorar y consultar las empresas registradas en nuestra propia API/BD local
 */
router.get('/cache', async (req: Request, res: Response): Promise<void> => {
  const q = req.query.q as string | undefined;

  try {
    const data = await SunatService.getLocalDatabase(q);

    res.json({
      success: true,
      message: 'Empresas registradas en la API local de SUNAT',
      data,
    });
  } catch (error: any) {
    res.status(500).json({
      success: false,
      message: 'Error al consultar el catálogo local.',
    });
  }
});

export default router;
