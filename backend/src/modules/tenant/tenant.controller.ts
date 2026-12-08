import { Router, Request, Response, NextFunction } from 'express';
import bcrypt from 'bcrypt';
import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { prisma } from '../../lib/prisma.js';
import { config } from '../../config/index.js';
import { AuthRequest, authenticate, requireRoles } from '../../middleware/auth.js';
import { SunatService } from '../sunat/sunat.service.js';
import { SettlementService } from './settlement.service.js';
import { BenefitsService } from './benefits.service.js';
import { notificationService } from './notification.service.js';
import {
  getRbacMatrix,
  saveRbacMatrixToDb,
  resetRbacMatrixInDb,
  getUserModulePermission,
  requireModuleAccess,
  getEffectiveTenantSettings,
  saveTenantOperationalSettings,
  ensureKioskDeviceSecret,
  getPensionRatesDecimalMap,
  resolveLunchRules,
  TenantOperationalSettings,
} from '../../lib/system-config.js';
import {
  ensureAndGetShifts,
  getEmployeeScheduleForDate,
  getLimaDateInfo,
  parseHHMMToMinutes,
  syncAttendanceRecordsForScheduleChange,
  saveShiftSplitMeta,
  assignEmployeeShiftInDb,
  ensureAndGetWarehouse,
  computeStockStatus,
  getDailyControlWithWarehouse,
  getAllControlRecordsFromDb,
  VALID_REST_DAYS,
} from '../../lib/operations-db.js';
import { createAuditMiddleware, queryAuditLogs } from '../../lib/audit-trail.js';
import { createIpRateLimiter } from '../../lib/rate-limit.js';

const router = Router();
const kioskActivateRateLimiter = createIpRateLimiter({
  keyPrefix: 'kiosk_activate',
  windowMs: 5 * 60_000,
  maxRequests: 30,
  message: 'Demasiados intentos de activación Kiosko desde esta IP. Espera unos minutos.',
});

// ==========================================
// 0. RESOLVEDOR PÚBLICO DE DOMINIOS DE EMPRESA
// ==========================================
// GET /api/v1/tenant/resolve/:identifier (Resuelve por subdominio ej. 'alphasoft', dominio personalizado ej. 'planillas.alphasoft.pe' o RUC)
router.get('/resolve/:identifier', async (req: Request, res: Response): Promise<void> => {
  try {
    const { identifier } = req.params;
    const clean = identifier.trim().toLowerCase();

    const rows: any[] = await prisma.$queryRawUnsafe(
      `SELECT id, ruc, "businessName", "tradeName", plan, status, "subdomain", "customDomain", "domainStatus", "maxEmployees" 
       FROM "Tenant" 
       WHERE LOWER(COALESCE("subdomain", '')) = $1 
          OR LOWER(COALESCE("customDomain", '')) = $1 
          OR ruc = $1
       LIMIT 1`,
      clean
    );

    if (!rows || rows.length === 0) {
      res.status(404).json({ success: false, message: `No se encontró ninguna empresa asociada a "${identifier}".` });
      return;
    }

    const t = rows[0];
    res.json({
      success: true,
      data: {
        id: t.id,
        ruc: t.ruc,
        businessName: t.businessName,
        tradeName: t.tradeName,
        plan: t.plan,
        status: t.status,
        subdomain: t.subdomain,
        customDomain: t.customDomain,
        domainStatus: t.domainStatus || 'ACTIVE',
        saasDomain: t.subdomain ? `${t.subdomain}.payroll.pe` : null,
      },
    });
  } catch (error: any) {
    console.error('Error al resolver empresa por dominio:', error);
    res.status(500).json({ success: false, message: 'Error interno al resolver empresa por dominio.' });
  }
});

// POST /api/v1/tenant/kiosk/activate-code - Canjea un código corto de QR (/kiosko?k=XXXXXXXXXX) por el token JWT de terminal
router.post('/kiosk/activate-code', kioskActivateRateLimiter, async (req: Request, res: Response): Promise<void> => {
  try {
    const code = String(req.body?.code || '').trim().toUpperCase();
    if (!code || code.length < 6) {
      res.status(400).json({ success: false, code: 'KIOSK_LINK_EXPIRED', message: 'Código de activación Kiosko inválido.' });
      return;
    }

    const deviceId = String(req.headers['x-kiosk-device-id'] || '').trim();
    const fingerprintHash = String(req.headers['x-kiosk-device-fingerprint'] || '').trim();
    const legacyFingerprintHash = String(req.headers['x-kiosk-device-fingerprint-legacy'] || '').trim();
    const rawDetectedModel = String(req.headers['x-kiosk-device-model'] || '').trim().slice(0, 80);
    const detectedModel = rawDetectedModel && rawDetectedModel !== 'K' ? rawDetectedModel : '';

    const rows = await prisma.legalParameter.findMany({
      where: { category: 'SYSTEM_SETTINGS', parameterKey: { startsWith: 'TENANT_SETTINGS_' } },
    });

    const nowMs = Date.now();
    for (const r of rows) {
      const tenantId = r.parameterKey.replace('TENANT_SETTINGS_', '');
      if (!r.stringValue) continue;
      let parsed: any = null;
      try {
        parsed = JSON.parse(r.stringValue);
      } catch {
        continue;
      }
      if (!parsed || !parsed.kioskDeviceSecret) continue;

      const pendingList = Array.isArray(parsed.kioskPendingEnrollments) ? parsed.kioskPendingEnrollments : [];
      const pendingMatch = pendingList.find((p: any) => String(p.shortCode || '').toUpperCase() === code);
      if (pendingMatch) {
        if (new Date(pendingMatch.expiresAt).getTime() < nowMs) {
          res.status(403).json({
            success: false,
            code: 'KIOSK_LINK_EXPIRED',
            message: 'Este código QR expiró. Genere un nuevo enlace en Asistencia → Vincular Tablet / Móvil.',
          });
          return;
        }
        const kioskToken = jwt.sign(
          {
            type: 'KIOSK_TERMINAL',
            role: 'KIOSK_TERMINAL',
            tenantId,
            secret: parsed.kioskDeviceSecret,
            nonce: pendingMatch.nonce,
          },
          config.jwtSecret,
          { expiresIn: '365d' }
        );
        res.json({ success: true, data: { tenantId, kioskToken, mode: 'NEW_DEVICE' } });
        return;
      }

      const devicesList = Array.isArray(parsed.kioskAuthorizedDevices) ? parsed.kioskAuthorizedDevices : [];
      const devMatch = devicesList.find((d: any) => String(d.reconnectCode || '').toUpperCase() === code);
      if (devMatch) {
        if (devMatch.status !== 'ACTIVE') {
          res.status(403).json({
            success: false,
            code: 'KIOSK_DEVICE_REVOKED',
            message: `El equipo ${devMatch.id} fue revocado por Administración.`,
          });
          return;
        }
        const fpMatches =
          (!!fingerprintHash && devMatch.fingerprintHash === fingerprintHash) ||
          (!!legacyFingerprintHash && devMatch.fingerprintHash === legacyFingerprintHash);
        const idMatches = !!deviceId && devMatch.deviceId === deviceId;
        const modelMatches =
          !devMatch.detectedModel ||
          !detectedModel ||
          String(devMatch.detectedModel).toUpperCase() === detectedModel.toUpperCase();
        if ((!idMatches && !fpMatches) || !modelMatches) {
          res.status(403).json({
            success: false,
            code: !modelMatches ? 'KIOSK_HARDWARE_MISMATCH' : 'KIOSK_FINGERPRINT_MISMATCH',
            message: `Este QR pertenece exclusivamente al equipo ${devMatch.id} (${devMatch.name}).`,
          });
          return;
        }
        const kioskToken = jwt.sign(
          {
            type: 'KIOSK_TERMINAL',
            role: 'KIOSK_TERMINAL',
            tenantId,
            secret: parsed.kioskDeviceSecret,
            nonce: devMatch.nonce,
            boundDeviceId: devMatch.deviceId,
          },
          config.jwtSecret,
          { expiresIn: '365d' }
        );
        res.json({ success: true, data: { tenantId, kioskToken, mode: 'RECONNECT', resolvedDeviceId: devMatch.deviceId } });
        return;
      }
    }

    res.status(404).json({
      success: false,
      code: 'KIOSK_LINK_EXPIRED',
      message: 'Este enlace o código QR ya fue utilizado o expiró. Genere uno nuevo desde RRHH.',
    });
  } catch (error: any) {
    console.error('Error al activar código corto Kiosko:', error);
    res.status(500).json({ success: false, message: 'Error interno al validar código QR de Kiosko.' });
  }
});

// POST /api/v1/tenant/kiosk/auto-reconnect - Reconexión automática de terminal YA registrada tras Desbloquear → Conectar en RRHH
router.post('/kiosk/auto-reconnect', async (req: Request, res: Response): Promise<void> => {
  try {
    const deviceId = String(req.headers['x-kiosk-device-id'] || '').trim();
    const fingerprintHash = String(req.headers['x-kiosk-device-fingerprint'] || '').trim();
    const legacyFingerprintHash = String(req.headers['x-kiosk-device-fingerprint-legacy'] || '').trim();
    const platformLabel = String(req.headers['x-kiosk-device-platform'] || '').trim().slice(0, 80);
    const rawDetectedModel = String(req.headers['x-kiosk-device-model'] || '').trim().slice(0, 80);
    const detectedModel = rawDetectedModel && rawDetectedModel !== 'K' ? rawDetectedModel : '';
    const hintTenantId = String(req.body?.tenantId || '').trim();

    if (!deviceId || deviceId.length < 12 || !fingerprintHash || fingerprintHash.length < 12) {
      res.status(403).json({
        success: false,
        code: 'KIOSK_INVALID_DEVICE_HEADERS',
        message: 'Identificador de dispositivo no válido.',
      });
      return;
    }

    const whereClause = hintTenantId
      ? { category: 'SYSTEM_SETTINGS', parameterKey: `TENANT_SETTINGS_${hintTenantId}` }
      : { category: 'SYSTEM_SETTINGS', parameterKey: { startsWith: 'TENANT_SETTINGS_' } };

    let rows = await prisma.legalParameter.findMany({ where: whereClause });
    if (hintTenantId && rows.length === 0) {
      rows = await prisma.legalParameter.findMany({
        where: { category: 'SYSTEM_SETTINGS', parameterKey: { startsWith: 'TENANT_SETTINGS_' } },
      });
    }

    for (const r of rows) {
      const tenantId = r.parameterKey.replace('TENANT_SETTINGS_', '');
      if (!r.stringValue) continue;
      let parsed: any = null;
      try {
        parsed = JSON.parse(r.stringValue);
      } catch {
        continue;
      }
      if (!parsed || !parsed.kioskDeviceSecret) continue;

      const devices: any[] = Array.isArray(parsed.kioskAuthorizedDevices) ? [...parsed.kioskAuthorizedDevices] : [];
      const fpMatches = (d: any): boolean =>
        d.fingerprintHash === fingerprintHash ||
        (!!legacyFingerprintHash && d.fingerprintHash === legacyFingerprintHash);
      const modelMatches = (d: any): boolean => {
        if (!d.detectedModel || !detectedModel) return true;
        return String(d.detectedModel).toUpperCase() === detectedModel.toUpperCase();
      };

      let matched = devices.find((d) => d.deviceId === deviceId);
      if (!matched) {
        // Si cambió de navegador/PWA (nuevo deviceId), permitir reconexión solo si Administración está buscando activamente ese hardware exacto (huella + modelo)
        const searchCandidates = devices.filter(
          (d) =>
            d.status === 'ACTIVE' &&
            d.isConnected === true &&
            !!d.disconnectedAt &&
            fpMatches(d) &&
            !!d.detectedModel &&
            !!detectedModel &&
            String(d.detectedModel).toUpperCase() === detectedModel.toUpperCase()
        );
        if (searchCandidates.length === 1) {
          matched = searchCandidates[0];
          matched.deviceId = deviceId;
        }
      }
      if (!matched) continue;

      if (!fpMatches(matched)) {
        res.status(403).json({
          success: false,
          code: 'KIOSK_FINGERPRINT_MISMATCH',
          message: 'La huella física de este equipo no coincide con la terminal autorizada.',
        });
        return;
      }

      if (!modelMatches(matched)) {
        res.status(403).json({
          success: false,
          code: 'KIOSK_HARDWARE_MISMATCH',
          message: 'El modelo de hardware no coincide con la terminal autorizada.',
        });
        return;
      }

      if (matched.status !== 'ACTIVE') {
        res.status(403).json({
          success: false,
          code: 'KIOSK_DEVICE_REVOKED',
          message: `El dispositivo "${matched.name}" está bloqueado por Administración.`,
        });
        return;
      }

      if (matched.isConnected !== true) {
        res.status(403).json({
          success: false,
          code: 'KIOSK_DEVICE_DISCONNECTED',
          message: `La terminal "${matched.name}" está desconectada. Pulsa Conectar en RRHH para reanudar sin QR.`,
        });
        return;
      }

      if (!matched.nonce) matched.nonce = crypto.randomBytes(12).toString('hex');
      if (detectedModel && !matched.detectedModel) {
        matched.detectedModel = detectedModel;
        if (!matched.deviceModel) matched.deviceModel = detectedModel;
      }
      if (platformLabel) matched.platformLabel = platformLabel;
      matched.lastSeenAt = new Date().toISOString();
      delete matched.disconnectedAt;

      await saveTenantOperationalSettings(tenantId, { kioskAuthorizedDevices: devices }).catch(() => {});

      const kioskToken = jwt.sign(
        {
          type: 'KIOSK_TERMINAL',
          role: 'KIOSK_TERMINAL',
          tenantId,
          secret: parsed.kioskDeviceSecret,
          nonce: matched.nonce,
          boundDeviceId: matched.deviceId,
        },
        config.jwtSecret,
        { expiresIn: '365d' }
      );

      res.json({
        success: true,
        data: {
          tenantId,
          kioskToken,
          resolvedDeviceId: matched.deviceId,
        },
      });
      return;
    }

    res.status(404).json({
      success: false,
      code: 'KIOSK_DEVICE_NOT_FOUND',
      message: 'Este equipo aún no está registrado. Solicite un Enlace Único en RRHH.',
    });
  } catch (error: any) {
    console.error('Error al reconectar terminal Kiosko automáticamente:', error);
    res.status(500).json({ success: false, message: 'Error interno al verificar reconexión automática.' });
  }
});

router.use(authenticate);

// Cortafuegos estricto: un token KIOSK_TERMINAL solo puede validar la terminal, cargar datos operativos del kiosko, desbloquear PIN y marcar asistencia
router.use((req: AuthRequest, res: Response, next: NextFunction): void => {
  if (req.user?.role === 'KIOSK_TERMINAL') {
    const allowedKioskPaths = ['/kiosk/verify', '/kiosk/live-data', '/kiosk/unlock', '/kiosk/employees/enroll', '/attendance/punch'];
    if (!allowedKioskPaths.includes(req.path)) {
      res.status(403).json({
        success: false,
        message: 'Acceso restringido: esta terminal solo está autorizada para marcaciones en modo Kiosko.',
      });
      return;
    }
  }
  next();
});

// Auditoría automática universal para todas las modificaciones (POST / PUT / PATCH / DELETE)
router.use(createAuditMiddleware((req) => getTenantId(req)));

// Variable global con el ID por defecto de Pío Rico
let defaultPioRicoTenantId: string = 'piorico-rrhh-id';

// Inicializar empresa Pío Rico al arrancar en modo standalone
prisma.tenant.findFirst({
  where: {
    OR: [
      { businessName: { contains: 'PIO RICO', mode: 'insensitive' } },
      { ruc: '20100000001' }
    ]
  }
}).then(async (existing) => {
  if (existing) {
    defaultPioRicoTenantId = existing.id;
  } else {
    const firstAny = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
    if (firstAny) {
      defaultPioRicoTenantId = firstAny.id;
    } else {
      const created = await prisma.tenant.create({
        data: {
          id: 'piorico-rrhh-id',
          ruc: '20100000001',
          businessName: 'PÍO RICO S.A.C.',
          tradeName: 'Pío Rico',
          plan: 'ENTERPRISE',
          status: 'ACTIVE',
          maxEmployees: 100,
          address: 'Av. Nicolás de Piérola 450, Lima',
          contactEmail: 'rrhh@piorico.pe',
        }
      });
      defaultPioRicoTenantId = created.id;
    }
  }
}).catch(() => { });

// Middleware para extraer el tenantId activo con aislamiento estricto multi-tenant
function getTenantId(req: AuthRequest): string {
  // Usuarios de una empresa inquilina NO pueden suplantar otro tenant vía header X-Tenant-Id
  if (req.user && req.user.role !== 'SUPER_ADMIN') {
    if (req.user.tenantId) return req.user.tenantId;
    return defaultPioRicoTenantId;
  }

  const headerTenantId = req.headers['x-tenant-id'] as string;
  if (headerTenantId === 'piorico' || headerTenantId === 'piorico-rrhh-id') {
    return defaultPioRicoTenantId;
  }
  if (headerTenantId && headerTenantId !== 'default' && headerTenantId !== 'null' && headerTenantId !== 'undefined') {
    return headerTenantId;
  }
  if (req.user?.tenantId) return req.user.tenantId;
  return defaultPioRicoTenantId;
}

// ==========================================
// 0.1 MATRIZ DE ROLES Y PERMISOS (RBAC DINÁMICO)
// ==========================================
router.get('/rbac', async (_req: AuthRequest, res: Response): Promise<void> => {
  try {
    const matrix = await getRbacMatrix();
    res.json({ success: true, data: matrix });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al consultar matriz RBAC.' });
  }
});

router.put('/rbac', requireModuleAccess('settings', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { matrix } = req.body;
    if (!Array.isArray(matrix) || matrix.length === 0) {
      res.status(400).json({ success: false, message: 'Matriz de permisos inválida.' });
      return;
    }
    const saved = await saveRbacMatrixToDb(matrix);
    await prisma.auditLog.create({
      data: {
        tenantId: getTenantId(req),
        userId: req.user?.id,
        userEmail: req.user?.email || 'system',
        userRole: req.user?.role || 'SYSTEM',
        action: 'RBAC_MATRIX_UPDATE',
        resource: 'RBAC',
        details: JSON.stringify(saved.map((r) => ({ id: r.id, permissions: r.permissions }))),
      },
    }).catch(() => {});
    res.json({ success: true, message: 'Matriz de roles y permisos guardada en base de datos.', data: saved });
  } catch (error: any) {
    console.error('Error guardando matriz RBAC:', error);
    res.status(500).json({ success: false, message: 'Error al guardar matriz RBAC.' });
  }
});

router.post('/rbac/reset', requireModuleAccess('settings', 'TOTAL'), async (_req: AuthRequest, res: Response): Promise<void> => {
  try {
    const restored = await resetRbacMatrixInDb();
    res.json({ success: true, message: 'Matriz RBAC restablecida a los valores oficiales.', data: restored });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al restablecer matriz RBAC.' });
  }
});

// ==========================================
// 1. DASHBOARD DE EMPRESA INQUILINA (CRUCE INTEGRAL)
// ==========================================
router.get('/dashboard', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere especificar la empresa (X-Tenant-Id).' });
      return;
    }

    const [tenant, settings] = await Promise.all([
      prisma.tenant.findUnique({
        where: { id: tenantId },
        include: {
          _count: { select: { employees: true } },
        },
      }),
      getEffectiveTenantSettings(tenantId),
    ]);

    if (!tenant) {
      res.status(404).json({ success: false, message: 'Empresa no encontrada.' });
      return;
    }

    const todayStart = new Date();
    todayStart.setHours(0, 0, 0, 0);

    const [
      activeEmployees,
      onLeaveEmployees,
      latestPeriod,
      attendancesToday,
      pendingAdvancesAgg,
      pendingValesAgg,
      warehouseItems,
    ] = await Promise.all([
      prisma.employee.count({ where: { tenantId, status: 'ACTIVE' } }),
      prisma.employee.count({ where: { tenantId, status: { in: ['ON_LEAVE', 'SUSPENDED'] } } }),
      prisma.payrollPeriod.findFirst({
        where: { tenantId },
        orderBy: { periodCode: 'desc' },
      }),
      prisma.attendanceRecord.count({
        where: {
          tenantId,
          date: { gte: todayStart },
          status: { in: ['PRESENT', 'LATE'] },
        },
      }),
      prisma.salaryAdvance.aggregate({
        where: { tenantId, status: 'PENDING' },
        _count: { id: true },
        _sum: { amount: true },
      }),
      prisma.vale.aggregate({
        where: { tenantId, status: 'PENDING' },
        _count: { id: true },
        _sum: { amount: true },
      }),
      prisma.warehouseItem.findMany({
        where: { tenantId, isActive: true },
        select: { currentStock: true, minimumStock: true },
      }),
    ]);

    const criticalWarehouseCount = warehouseItems.filter((w) => w.currentStock <= w.minimumStock).length;

    // Calcular costo estimado usando parámetros legales vigentes en Configuración + Beneficios Sociales (CTS, Grati, Vacaciones)
    const [employees, benefitRuns, vacSummary] = await Promise.all([
      prisma.employee.findMany({
        where: { tenantId, status: 'ACTIVE' },
        select: { basicSalary: true, hasFamilyAllowance: true },
      }),
      BenefitsService.getStoredBenefitRuns(tenantId).catch(() => []),
      BenefitsService.computeVacationsSummary(tenantId, settings).catch(() => ({ kardex: [], records: [] })),
    ]);

    const totalBasicSalary = employees.reduce((sum, e) => sum + e.basicSalary, 0);
    const totalFamilyAllowance = employees.reduce((sum, e) => sum + (e.hasFamilyAllowance ? settings.asigFam : 0), 0);
    const estimatedGrossPayroll = Math.round((totalBasicSalary + totalFamilyAllowance) * 100) / 100;
    const estimatedEssaludEmployer = Math.round(estimatedGrossPayroll * (settings.essaludPct / 100) * 100) / 100;
    const latestCtsRun = benefitRuns.find((r) => r.type === 'CTS') || null;
    const latestGratiRun = benefitRuns.find((r) => r.type === 'GRATIFICATION') || null;
    const vacationAvailableDays = Math.round(vacSummary.kardex.reduce((s, r) => s + r.availableDays, 0) * 100) / 100;
    const vacationTripleRiskCount = vacSummary.kardex.filter((r) => r.tripleRisk).length;

    res.json({
      success: true,
      data: {
        tenant: {
          id: tenant.id,
          ruc: tenant.ruc,
          businessName: tenant.businessName,
          tradeName: tenant.tradeName,
          address: tenant.address,
          ubigeo: tenant.ubigeo,
          contactEmail: tenant.contactEmail,
          contactPhone: tenant.contactPhone,
          plan: tenant.plan,
          maxEmployees: tenant.maxEmployees,
        },
        metrics: {
          totalEmployees: tenant._count.employees,
          activeEmployees,
          onLeaveEmployees,
          quotaUsedPercentage: Math.min(100, Math.round((activeEmployees / tenant.maxEmployees) * 100)),
          quotaRemaining: Math.max(0, tenant.maxEmployees - activeEmployees),
          estimatedMonthlyPayroll: estimatedGrossPayroll,
          estimatedEssalud: estimatedEssaludEmployer,
          estimatedTotalLaborCost: Math.round((estimatedGrossPayroll + estimatedEssaludEmployer) * 100) / 100,
          attendancesToday,
          pendingAdvancesCount: pendingAdvancesAgg._count.id || 0,
          pendingAdvancesAmount: Math.round((pendingAdvancesAgg._sum.amount || 0) * 100) / 100,
          pendingValesCount: pendingValesAgg._count.id || 0,
          pendingValesAmount: Math.round((pendingValesAgg._sum.amount || 0) * 100) / 100,
          criticalWarehouseCount,
          vacationAvailableDays,
          vacationTripleRiskCount,
          latestCtsRun: latestCtsRun ? {
            periodCode: latestCtsRun.periodCode,
            totalNetToPay: latestCtsRun.totals.totalNetToPay,
            eligibleEmployees: latestCtsRun.totals.eligibleEmployees,
          } : null,
          latestGratificationRun: latestGratiRun ? {
            periodCode: latestGratiRun.periodCode,
            totalNetToPay: latestGratiRun.totals.totalNetToPay,
            eligibleEmployees: latestGratiRun.totals.eligibleEmployees,
          } : null,
          latestPeriod: latestPeriod ? {
            code: latestPeriod.periodCode,
            status: latestPeriod.status,
            totalNet: latestPeriod.totalNetSalary,
          } : null,
        },
      },
    });
  } catch (error: any) {
    console.error('Error al consultar dashboard del tenant:', error);
    res.status(500).json({ success: false, message: 'Error al consultar métricas de la empresa.' });
  }
});

// ==========================================
// 2. GESTIÓN DE COLABORADORES (T-REGISTRO)
function mapEmployeeWithBiometric(emp: any) {
  if (!emp) return emp;
  const { biometric, ...rest } = emp;
  const hasBio = Boolean(biometric?.isActive && biometric?.faceDescriptor);
  return {
    ...rest,
    photoUrl: hasBio ? biometric.faceDescriptor : undefined,
    biometricEnrolled: hasBio,
    biometricEnrolledAt: hasBio && biometric?.deviceSyncDate ? biometric.deviceSyncDate.toISOString() : undefined,
  };
}

// ==========================================
router.get('/employees', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const level = await getUserModulePermission(req.user!.role, 'directory');
    // Un colaborador con rol EMPLOYEE o sin acceso completo solo ve su propio legajo si existe
    if (level === 'NONE' && req.user!.role === 'EMPLOYEE') {
      if (!req.user!.employeeId) {
        res.json({ success: true, data: [] });
        return;
      }
      const own = await prisma.employee.findMany({
        where: { tenantId, id: req.user!.employeeId },
        include: {
          biometric: {
            select: { faceDescriptor: true, isActive: true, deviceSyncDate: true },
          },
        },
      });
      res.json({ success: true, data: own.map(mapEmployeeWithBiometric) });
      return;
    }
    if (level === 'NONE') {
      res.status(403).json({ success: false, message: 'Sin permisos para visualizar el directorio de colaboradores.' });
      return;
    }

    const { search, status } = req.query;
    const where: any = { tenantId };
    if (level === 'OWN' && req.user!.employeeId) {
      where.id = req.user!.employeeId;
    }

    if (status && typeof status === 'string' && status !== 'ALL') {
      where.status = status;
    }

    if (search && typeof search === 'string') {
      where.OR = [
        { fullName: { contains: search, mode: 'insensitive' } },
        { documentNumber: { contains: search } },
        { position: { contains: search, mode: 'insensitive' } },
      ];
    }

    const employees = await prisma.employee.findMany({
      where,
      include: {
        biometric: {
          select: {
            faceDescriptor: true,
            isActive: true,
            deviceSyncDate: true,
          },
        },
      },
      orderBy: { fullName: 'asc' },
    });

    res.json({
      success: true,
      data: employees.map(mapEmployeeWithBiometric),
    });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al listar colaboradores.' });
  }
});

function normalizeEmployeeDocType(raw?: string | null): '01' | '04' | '07' {
  const val = String(raw || '').trim().toUpperCase();
  if (val === '04' || val === 'CE' || val === 'CARNET_EXTRANJERIA' || val === 'CARNE_EXTRANJERIA') return '04';
  if (val === '07' || val === 'PASAPORTE' || val === 'PAS' || val === 'PASSPORT') return '07';
  return '01';
}

const createEmployeeSchema = z.object({
  documentType: z.string().default('01').transform((v) => normalizeEmployeeDocType(v)),
  documentNumber: z
    .string()
    .trim()
    .transform((v) => v.toUpperCase())
    .refine((v) => v.length >= 6 && v.length <= 20, 'El documento debe tener entre 6 y 20 caracteres'),
  firstName: z.string().trim().min(2, 'Nombres requeridos (mínimo 2 letras)'),
  paternalSurname: z.string().trim().min(2, 'Apellido paterno requerido'),
  maternalSurname: z.preprocess(
    (v) => (typeof v === 'string' ? v.trim() : ''),
    z.string().refine((v) => v.length === 0 || v.length >= 2, 'El apellido materno debe tener al menos 2 letras si se especifica').default('')
  ),
  birthDate: z.string().optional().nullable(),
  gender: z.string().optional().nullable(),
  address: z.string().optional().nullable(),
  ubigeo: z.string().optional().nullable(),
  email: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().email('Email inválido').optional().nullable()),
  phone: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  hasFamilyAllowance: z.boolean().default(false),
  regime: z.string().default('DL_728'),
  position: z.string().min(2, 'El cargo o puesto es requerido'),
  department: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  contractType: z.string().default('01'),
  hireDate: z.string().optional(),
  basicSalary: z.coerce.number().min(1230, 'El sueldo básico debe ser al menos la RMV (S/ 1,230)'),
  fixedBonus: z.coerce.number().min(0).default(0),
  fixedCommission: z.coerce.number().min(0).default(0),
  mobilityAllowance: z.coerce.number().min(0).default(0),
  agrarianDailyBenefits: z.boolean().default(true),
  pensionSystem: z.string().default('ONP'),
  cuspp: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  afpCommissionType: z.string().default('MIXTA'),
  healthSystem: z.string().default('ESSALUD'),
  hasLifeInsurance: z.boolean().default(true),
  hasSctr: z.boolean().default(false),
  bankName: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  bankAccountNumber: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  bankCci: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  ctsBankName: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  ctsAccountNumber: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  ctsCci: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
}).superRefine((data, ctx) => {
  if (data.documentType === '01' && !/^\d{8}$/.test(data.documentNumber)) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['documentNumber'],
      message: `DNI inválido (${data.documentNumber.length} caracteres): el DNI peruano debe tener exactamente 8 dígitos numéricos.`,
    });
  } else if (data.documentType !== '01' && !/^[A-Z0-9-]{6,20}$/.test(data.documentNumber)) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['documentNumber'],
      message: 'El Carné de Extranjería / Pasaporte debe tener entre 6 y 20 caracteres alfanuméricos.',
    });
  }
});

router.post('/employees', requireModuleAccess('directory', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    // En Pío Rico standalone no hay límite de colaboradores
    const tenant = await prisma.tenant.findUnique({
      where: { id: tenantId },
      include: { _count: { select: { employees: true } } },
    });

    if (!tenant) {
      res.status(404).json({ success: false, message: 'Empresa no encontrada.' });
      return;
    }

    const parse = createEmployeeSchema.safeParse(req.body);
    if (!parse.success) {
      const errorMap: Record<string, string> = {};
      parse.error.errors.forEach(err => {
        const field = err.path.join('.') || 'general';
        errorMap[field] = err.message;
      });
      const firstErrorMessage = parse.error.errors[0]?.message || 'Datos incompletos';
      res.status(400).json({
        success: false,
        errors: errorMap,
        message: firstErrorMessage
      });
      return;
    }

    const d = parse.data;

    // Validar límite máximo de colaboradores permitidos (100)
    const existingEmployee = await prisma.employee.findUnique({
      where: {
        tenantId_documentNumber: {
          tenantId,
          documentNumber: d.documentNumber,
        },
      },
    });

    if (!existingEmployee && tenant.maxEmployees && tenant._count.employees >= tenant.maxEmployees) {
      res.status(400).json({
        success: false,
        message: `Límite de colaboradores alcanzado (máximo permitido: ${tenant.maxEmployees} colaboradores).`,
      });
      return;
    }

    const surnameParts = [d.paternalSurname, d.maternalSurname].filter(
      (s) => s && s.trim() !== '' && s !== '-' && s !== 'General'
    );
    const fullName =
      surnameParts.length > 0
        ? `${surnameParts.join(' ')}, ${d.firstName}`.toUpperCase()
        : d.firstName.toUpperCase();

    const employee = await prisma.employee.upsert({
      where: {
        tenantId_documentNumber: {
          tenantId,
          documentNumber: d.documentNumber,
        },
      },
      create: {
        tenantId,
        documentType: d.documentType,
        documentNumber: d.documentNumber,
        firstName: d.firstName,
        paternalSurname: d.paternalSurname,
        maternalSurname: d.maternalSurname,
        fullName,
        birthDate: d.birthDate ? new Date(d.birthDate) : null,
        gender: d.gender || 'M',
        address: d.address || null,
        ubigeo: d.ubigeo || null,
        email: d.email || null,
        phone: d.phone || null,
        hasFamilyAllowance: d.hasFamilyAllowance,
        regime: d.regime,
        position: d.position,
        department: d.department || 'Operaciones',
        contractType: d.contractType,
        hireDate: d.hireDate ? new Date(d.hireDate) : new Date(),
        basicSalary: d.basicSalary,
        fixedBonus: d.fixedBonus,
        fixedCommission: d.fixedCommission,
        mobilityAllowance: d.mobilityAllowance,
        agrarianDailyBenefits: d.agrarianDailyBenefits,
        status: 'ACTIVE',
        pensionSystem: d.pensionSystem,
        cuspp: d.cuspp || null,
        afpCommissionType: d.afpCommissionType,
        healthSystem: d.healthSystem,
        hasLifeInsurance: d.hasLifeInsurance,
        hasSctr: d.hasSctr,
        bankName: d.bankName || 'BCP',
        bankAccountNumber: d.bankAccountNumber || null,
        bankCci: d.bankCci || null,
        ctsBankName: d.ctsBankName || d.bankName || 'BCP',
        ctsAccountNumber: d.ctsAccountNumber || null,
        ctsCci: d.ctsCci || null,
      },
      update: {
        firstName: d.firstName,
        paternalSurname: d.paternalSurname,
        maternalSurname: d.maternalSurname,
        fullName,
        hasFamilyAllowance: d.hasFamilyAllowance,
        regime: d.regime,
        position: d.position,
        department: d.department || 'Operaciones',
        basicSalary: d.basicSalary,
        fixedBonus: d.fixedBonus,
        fixedCommission: d.fixedCommission,
        mobilityAllowance: d.mobilityAllowance,
        agrarianDailyBenefits: d.agrarianDailyBenefits,
        pensionSystem: d.pensionSystem,
        cuspp: d.cuspp || null,
        afpCommissionType: d.afpCommissionType,
        healthSystem: d.healthSystem,
        hasLifeInsurance: d.hasLifeInsurance,
        hasSctr: d.hasSctr,
        bankName: d.bankName || 'BCP',
        bankAccountNumber: d.bankAccountNumber || null,
        bankCci: d.bankCci || null,
        ctsBankName: d.ctsBankName || d.bankName || 'BCP',
        ctsAccountNumber: d.ctsAccountNumber || null,
        ctsCci: d.ctsCci || null,
      },
    });

    res.status(201).json({
      success: true,
      message: `Colaborador ${employee.fullName} registrado correctamente.`,
      data: employee,
    });
  } catch (error: any) {
    console.error('Error al registrar colaborador:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al guardar colaborador.' });
  }
});

const updateEmployeeSchema = z.object({
  documentType: z.string().transform((v) => normalizeEmployeeDocType(v)).optional(),
  documentNumber: z
    .string()
    .trim()
    .transform((v) => v.toUpperCase())
    .refine((v) => v.length >= 4 && v.length <= 20, 'El documento debe tener entre 4 y 20 caracteres')
    .optional(),
  firstName: z.string().trim().min(2, 'Nombres requeridos (mínimo 2 letras)').optional(),
  paternalSurname: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? '' : v), z.string().optional()),
  maternalSurname: z.preprocess(
    (v) => (typeof v === 'string' ? v.trim() : ''),
    z.string().refine((v) => v.length === 0 || v.length >= 2, 'El apellido materno debe tener al menos 2 letras si se especifica').optional()
  ),
  birthDate: z.string().optional().nullable(),
  gender: z.string().optional().nullable(),
  address: z.string().optional().nullable(),
  ubigeo: z.string().optional().nullable(),
  email: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().email('Email inválido').optional().nullable()),
  phone: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  hasFamilyAllowance: z.boolean().optional(),
  regime: z.string().optional(),
  position: z.string().min(2, 'El cargo o puesto es requerido').optional(),
  department: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  contractType: z.string().optional(),
  hireDate: z.string().optional().nullable(),
  basicSalary: z.coerce.number().min(1230, 'El sueldo básico debe ser al menos la RMV (S/ 1,230)').optional(),
  fixedBonus: z.coerce.number().min(0).optional(),
  fixedCommission: z.coerce.number().min(0).optional(),
  mobilityAllowance: z.coerce.number().min(0).optional(),
  agrarianDailyBenefits: z.boolean().optional(),
  status: z.string().optional(),
  pensionSystem: z.string().optional(),
  cuspp: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  afpCommissionType: z.string().optional(),
  healthSystem: z.string().optional(),
  hasLifeInsurance: z.boolean().optional(),
  hasSctr: z.boolean().optional(),
  bankName: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  bankAccountNumber: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  bankCci: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  ctsBankName: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  ctsAccountNumber: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
  ctsCci: z.preprocess(v => (typeof v === 'string' && v.trim() === '' ? null : v), z.string().optional().nullable()),
});

// PUT /api/v1/tenant/employees/:id (Editar colaborador)
router.put('/employees/:id', requireModuleAccess('directory', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { id } = req.params;
    const existing = await prisma.employee.findFirst({
      where: { id, tenantId },
    });

    if (!existing) {
      res.status(404).json({ success: false, message: 'Colaborador no encontrado.' });
      return;
    }

    const parse = updateEmployeeSchema.safeParse(req.body);
    if (!parse.success) {
      const errorMap: Record<string, string> = {};
      parse.error.errors.forEach(err => {
        const field = err.path.join('.') || 'general';
        errorMap[field] = err.message;
      });
      res.status(400).json({
        success: false,
        errors: errorMap,
        message: parse.error.errors[0]?.message || 'Datos incompletos'
      });
      return;
    }

    const d = parse.data;

    const effectiveDocType = normalizeEmployeeDocType(d.documentType ?? existing.documentType);
    const effectiveDocNumber = String(d.documentNumber ?? existing.documentNumber).trim().toUpperCase();
    if (effectiveDocType === '01' && !/^\d{8}$/.test(effectiveDocNumber)) {
      res.status(400).json({
        success: false,
        errors: { documentNumber: `DNI inválido (${effectiveDocNumber.length} caracteres): el DNI peruano debe tener exactamente 8 dígitos numéricos.` },
        message: `DNI inválido (${effectiveDocNumber.length} caracteres): el DNI peruano debe tener exactamente 8 dígitos numéricos.`,
      });
      return;
    }
    if (effectiveDocType !== '01' && !/^[A-Z0-9-]{6,20}$/.test(effectiveDocNumber)) {
      res.status(400).json({
        success: false,
        errors: { documentNumber: 'El Carné de Extranjería / Pasaporte debe tener entre 6 y 20 caracteres alfanuméricos.' },
        message: 'El Carné de Extranjería / Pasaporte debe tener entre 6 y 20 caracteres alfanuméricos.',
      });
      return;
    }

    // Si cambió el documentNumber, verificar colisión
    if (d.documentNumber && d.documentNumber !== existing.documentNumber) {
      const conflict = await prisma.employee.findUnique({
        where: {
          tenantId_documentNumber: {
            tenantId,
            documentNumber: d.documentNumber,
          },
        },
      });
      if (conflict && conflict.id !== id) {
        res.status(400).json({
          success: false,
          message: `Ya existe otro colaborador registrado con el documento ${d.documentNumber}.`,
        });
        return;
      }
    }

    const firstName = d.firstName ?? existing.firstName;
    const paternalSurname = d.paternalSurname !== undefined ? d.paternalSurname : (existing.paternalSurname || '');
    const maternalSurname = d.maternalSurname !== undefined ? d.maternalSurname : (existing.maternalSurname || '');
    
    const surnameParts = [paternalSurname, maternalSurname].filter(s => s && s.trim() !== '' && s !== '-' && s !== 'General');
    const fullName = surnameParts.length > 0 
      ? `${surnameParts.join(' ')}, ${firstName}`.toUpperCase()
      : firstName.toUpperCase();

    const updated = await prisma.employee.update({
      where: { id },
      data: {
        documentType: d.documentType ?? existing.documentType,
        documentNumber: d.documentNumber ?? existing.documentNumber,
        firstName,
        paternalSurname,
        maternalSurname,
        fullName,
        birthDate: d.birthDate ? new Date(d.birthDate) : (d.birthDate === null ? null : existing.birthDate),
        gender: d.gender ?? existing.gender,
        address: d.address !== undefined ? d.address : existing.address,
        ubigeo: d.ubigeo !== undefined ? d.ubigeo : existing.ubigeo,
        email: d.email !== undefined ? d.email : existing.email,
        phone: d.phone !== undefined ? d.phone : existing.phone,
        hasFamilyAllowance: d.hasFamilyAllowance ?? existing.hasFamilyAllowance,
        regime: d.regime ?? existing.regime,
        position: d.position ?? existing.position,
        department: d.department !== undefined ? d.department : existing.department,
        contractType: d.contractType ?? existing.contractType,
        hireDate: d.hireDate ? new Date(d.hireDate) : existing.hireDate,
        basicSalary: d.basicSalary ?? existing.basicSalary,
        fixedBonus: d.fixedBonus ?? (existing as any).fixedBonus ?? 0,
        fixedCommission: d.fixedCommission ?? (existing as any).fixedCommission ?? 0,
        mobilityAllowance: d.mobilityAllowance ?? (existing as any).mobilityAllowance ?? 0,
        agrarianDailyBenefits: d.agrarianDailyBenefits ?? (existing as any).agrarianDailyBenefits ?? true,
        status: d.status ?? existing.status,
        pensionSystem: d.pensionSystem ?? existing.pensionSystem,
        cuspp: d.cuspp !== undefined ? d.cuspp : existing.cuspp,
        afpCommissionType: d.afpCommissionType ?? existing.afpCommissionType,
        healthSystem: d.healthSystem ?? existing.healthSystem,
        hasLifeInsurance: d.hasLifeInsurance ?? existing.hasLifeInsurance,
        hasSctr: d.hasSctr ?? (existing as any).hasSctr ?? false,
        bankName: d.bankName !== undefined ? d.bankName : existing.bankName,
        bankAccountNumber: d.bankAccountNumber !== undefined ? d.bankAccountNumber : existing.bankAccountNumber,
        bankCci: d.bankCci !== undefined ? d.bankCci : existing.bankCci,
        ctsBankName: d.ctsBankName !== undefined ? d.ctsBankName : (existing as any).ctsBankName,
        ctsAccountNumber: d.ctsAccountNumber !== undefined ? d.ctsAccountNumber : (existing as any).ctsAccountNumber,
        ctsCci: d.ctsCci !== undefined ? d.ctsCci : (existing as any).ctsCci,
      },
      include: {
        biometric: {
          select: {
            faceDescriptor: true,
            isActive: true,
            deviceSyncDate: true,
          },
        },
      },
    });

    res.json({
      success: true,
      message: `Colaborador ${updated.fullName} actualizado correctamente.`,
      data: mapEmployeeWithBiometric(updated),
    });
  } catch (error: any) {
    console.error('Error al actualizar colaborador:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al actualizar colaborador.' });
  }
});

// PUT /api/v1/tenant/employees/:id/biometric (Guardar o actualizar foto facial en PostgreSQL)
router.put('/employees/:id/biometric', requireModuleAccess('directory', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { id } = req.params;
    const rawPhoto = typeof req.body?.photoDataUrl === 'string' ? req.body.photoDataUrl.trim() : '';
    if (!rawPhoto || (!rawPhoto.startsWith('data:image/') && !rawPhoto.startsWith('http'))) {
      res.status(400).json({ success: false, message: 'Debe proporcionar una fotografía facial válida (data:image).' });
      return;
    }
    if (rawPhoto.length > 3_500_000) {
      res.status(400).json({ success: false, message: 'La fotografía excede el tamaño máximo permitido (3.5 MB).' });
      return;
    }

    const employee = await prisma.employee.findFirst({
      where: { id, tenantId },
      select: { id: true, fullName: true, documentNumber: true },
    });
    if (!employee) {
      res.status(404).json({ success: false, message: 'Colaborador no encontrado.' });
      return;
    }

    const now = new Date();
    await prisma.employeeBiometric.upsert({
      where: { employeeId: employee.id },
      update: {
        faceDescriptor: rawPhoto,
        deviceSyncDate: now,
        isActive: true,
      },
      create: {
        employeeId: employee.id,
        faceDescriptor: rawPhoto,
        deviceSyncDate: now,
        isActive: true,
      },
    });

    res.json({
      success: true,
      message: `Perfil biométrico facial de ${employee.fullName} guardado en PostgreSQL.`,
      data: {
        employeeId: employee.id,
        photoUrl: rawPhoto,
        biometricEnrolled: true,
        biometricEnrolledAt: now.toISOString(),
      },
    });
  } catch (error: any) {
    console.error('Error al guardar biometría de colaborador:', error);
    res.status(500).json({ success: false, message: 'No se pudo guardar la fotografía biométrica en el servidor.' });
  }
});

// DELETE /api/v1/tenant/employees/:id/biometric (Eliminar perfil biométrico en PostgreSQL)
router.delete('/employees/:id/biometric', requireModuleAccess('directory', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { id } = req.params;
    const employee = await prisma.employee.findFirst({
      where: { id, tenantId },
      select: { id: true, fullName: true },
    });
    if (!employee) {
      res.status(404).json({ success: false, message: 'Colaborador no encontrado.' });
      return;
    }

    await prisma.employeeBiometric.deleteMany({
      where: { employeeId: employee.id },
    });

    res.json({
      success: true,
      message: `Perfil biométrico de ${employee.fullName} eliminado del servidor.`,
      data: { employeeId: employee.id, biometricEnrolled: false },
    });
  } catch (error: any) {
    console.error('Error al eliminar biometría de colaborador:', error);
    res.status(500).json({ success: false, message: 'No se pudo eliminar el perfil biométrico.' });
  }
});

// POST /api/v1/tenant/employees/:id/terminate (Dar de baja / Cese laboral T-Registro con cruce automático de adelantos y vales)
router.post('/employees/:id/terminate', requireModuleAccess('directory', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { id } = req.params;
    const { terminationDate, terminationReason, notes, pendingDaysWorked, applyPendingDeductions = true } = req.body;

    const existing = await prisma.employee.findFirst({
      where: { id, tenantId },
    });

    if (!existing) {
      res.status(404).json({ success: false, message: 'Colaborador no encontrado.' });
      return;
    }

    const tDate = terminationDate ? new Date(`${String(terminationDate).slice(0, 10)}T00:00:00.000Z`) : new Date();
    const tDateIso = tDate.toISOString().slice(0, 10);
    const tReason = terminationReason || '01 - Renuncia Voluntaria';

    const updated = await prisma.employee.update({
      where: { id },
      data: {
        status: 'TERMINATED',
        terminationDate: tDate,
        terminationReason: notes ? `${tReason} - ${notes}` : tReason,
      },
    });

    // Desactivar cuenta de usuario vinculada para revocar acceso de inmediato
    await prisma.user.updateMany({
      where: {
        tenantId,
        OR: [
          { employeeId: id },
          ...(existing.email ? [{ email: existing.email.toLowerCase() }] : []),
        ],
      },
      data: { isActive: false },
    }).catch(() => {});

    const [tenant, settings, pendingAdv, pendingVal] = await Promise.all([
      prisma.tenant.findUnique({ where: { id: tenantId } }),
      getEffectiveTenantSettings(tenantId),
      prisma.salaryAdvance.findMany({ where: { tenantId, employeeId: id, status: 'PENDING' } }),
      prisma.vale.findMany({
        where: { tenantId, employeeId: id, status: 'PENDING', hasEmployee: true, isDeductibleFromLiquidation: true },
      }),
    ]);

    const deductionItems: { concept: string; amount: number }[] = [];
    if (applyPendingDeductions) {
      for (const a of pendingAdv) {
        deductionItems.push({ concept: `Adelanto ${a.code}: ${a.reason}`, amount: a.amount });
      }
      for (const v of pendingVal) {
        deductionItems.push({ concept: `Vale ${v.code}: ${v.reason}`, amount: v.amount });
      }
    }

    // Calcular y guardar liquidación oficial de beneficios sociales (Finiquito) cruzada con asistencia y vacaciones
    let settlement: any = null;
    try {
      const crossData = await BenefitsService.getEmployeeSettlementCrossData(tenantId, id, tDateIso);
      settlement = SettlementService.calculateSettlement({
        tenant: {
          id: tenantId,
          businessName: tenant?.businessName || 'PÍO RICO S.A.C.',
          ruc: tenant?.ruc || '20100000001',
          address: (tenant as any)?.address || 'Domicilio Fiscal Registrado en T-Registro SUNAT',
        },
        employee: updated,
        terminationDate: tDateIso,
        terminationReason: tReason,
        notes: notes ? String(notes).trim() : undefined,
        pendingDaysWorked: pendingDaysWorked !== undefined ? Number(pendingDaysWorked) : undefined,
        deductionItems,
        rmv: settings.rmv,
        familyAllowanceAmount: settings.asigFam,
        onpRate: settings.onpPct / 100,
        absentDaysInCtsSemester: crossData.absentDaysInCtsSemester,
        absentDaysInGratiSemester: crossData.absentDaysInGratiSemester,
        vacationsTakenDays: crossData.vacationsTakenDays,
      });
      await SettlementService.saveSettlement(settlement);

      // Cruce real en PostgreSQL: amortizar adelantos y vales descontados en esta liquidación
      if (applyPendingDeductions && (pendingAdv.length > 0 || pendingVal.length > 0)) {
        if (pendingAdv.length > 0) {
          await prisma.salaryAdvance.updateMany({
            where: { id: { in: pendingAdv.map((a) => a.id) }, tenantId },
            data: { status: 'DEDUCTED', notes: `Descontado en Liquidación de Cese (${tDateIso})` },
          });
        }
        if (pendingVal.length > 0) {
          await prisma.vale.updateMany({
            where: { id: { in: pendingVal.map((v) => v.id) }, tenantId },
            data: { status: 'DEDUCTED', notes: `Descontado en Liquidación de Cese (${tDateIso})` },
          });
        }
      }
    } catch (settleErr) {
      console.warn('Advertencia al generar liquidación automática:', settleErr);
    }

    res.json({
      success: true,
      message: `Colaborador ${updated.fullName} dado de baja exitosamente. Liquidación de Beneficios Sociales generada.`,
      data: updated,
      settlement,
    });
  } catch (error: any) {
    console.error('Error al dar de baja colaborador:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al procesar la baja del colaborador.' });
  }
});

// GET /api/v1/tenant/employees/:id/settlement (Obtener o calcular en tiempo real Liquidación de Beneficios Sociales)
router.get('/employees/:id/settlement', requireModuleAccess('payroll', 'READ'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { id } = req.params;
    const {
      terminationDate,
      terminationReason,
      notes,
      pendingDaysWorked,
      otherDeductionsAmount,
      otherDeductionsReason,
      recalculate,
    } = req.query;

    const [emp, tenant, settings, pendingAdv, pendingVal] = await Promise.all([
      prisma.employee.findFirst({ where: { id, tenantId } }),
      prisma.tenant.findUnique({ where: { id: tenantId } }),
      getEffectiveTenantSettings(tenantId),
      prisma.salaryAdvance.findMany({ where: { tenantId, employeeId: id, status: 'PENDING' } }),
      prisma.vale.findMany({
        where: { tenantId, employeeId: id, status: 'PENDING', hasEmployee: true, isDeductibleFromLiquidation: true },
      }),
    ]);

    if (!emp) {
      res.status(404).json({ success: false, message: 'Colaborador no encontrado.' });
      return;
    }

    const tDate = terminationDate
      ? String(terminationDate)
      : (emp.terminationDate ? new Date(emp.terminationDate).toISOString().slice(0, 10) : new Date().toISOString().slice(0, 10));

    const tReason = terminationReason
      ? String(terminationReason)
      : (emp.terminationReason || '01 - Renuncia Voluntaria');

    const deductionItems: { concept: string; amount: number }[] = [];
    if (otherDeductionsAmount === undefined && (pendingAdv.length > 0 || pendingVal.length > 0)) {
      for (const a of pendingAdv) {
        deductionItems.push({ concept: `Adelanto ${a.code}: ${a.reason}`, amount: a.amount });
      }
      for (const v of pendingVal) {
        deductionItems.push({ concept: `Vale ${v.code}: ${v.reason}`, amount: v.amount });
      }
    }

    const crossData = await BenefitsService.getEmployeeSettlementCrossData(tenantId, id, tDate);
    const settlement = await SettlementService.getOrCalculate(
      tenantId,
      id,
      emp,
      {
        id: tenantId,
        businessName: tenant?.businessName || 'PÍO RICO S.A.C.',
        ruc: tenant?.ruc || '20100000001',
        address: (tenant as any)?.address,
      },
      {
        terminationDate: tDate,
        terminationReason: tReason,
        notes: notes ? String(notes) : undefined,
        pendingDaysWorked: pendingDaysWorked !== undefined ? Number(pendingDaysWorked) : undefined,
        otherDeductionsAmount: otherDeductionsAmount !== undefined ? Number(otherDeductionsAmount) : undefined,
        otherDeductionsReason: otherDeductionsReason ? String(otherDeductionsReason) : undefined,
        deductionItems,
        rmv: settings.rmv,
        familyAllowanceAmount: settings.asigFam,
        onpRate: settings.onpPct / 100,
        absentDaysInCtsSemester: crossData.absentDaysInCtsSemester,
        absentDaysInGratiSemester: crossData.absentDaysInGratiSemester,
        vacationsTakenDays: crossData.vacationsTakenDays,
        recalculate: recalculate === 'true',
      }
    );

    res.json({
      success: true,
      data: settlement,
    });
  } catch (error: any) {
    console.error('Error al obtener liquidación de colaborador:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al calcular liquidación.' });
  }
});

// POST /api/v1/tenant/employees/:id/settlement (Guardar y consolidar Liquidación Oficial)
router.post('/employees/:id/settlement', requireModuleAccess('payroll', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { id } = req.params;
    const {
      terminationDate,
      terminationReason,
      notes,
      pendingDaysWorked,
      otherDeductionsAmount,
      otherDeductionsReason,
    } = req.body;

    const [emp, tenant, settings, pendingAdv, pendingVal] = await Promise.all([
      prisma.employee.findFirst({ where: { id, tenantId } }),
      prisma.tenant.findUnique({ where: { id: tenantId } }),
      getEffectiveTenantSettings(tenantId),
      prisma.salaryAdvance.findMany({ where: { tenantId, employeeId: id, status: 'PENDING' } }),
      prisma.vale.findMany({
        where: { tenantId, employeeId: id, status: 'PENDING', hasEmployee: true, isDeductibleFromLiquidation: true },
      }),
    ]);

    if (!emp) {
      res.status(404).json({ success: false, message: 'Colaborador no encontrado.' });
      return;
    }

    const tDate = terminationDate
      ? String(terminationDate)
      : (emp.terminationDate ? new Date(emp.terminationDate).toISOString().slice(0, 10) : new Date().toISOString().slice(0, 10));

    const tReason = terminationReason
      ? String(terminationReason)
      : (emp.terminationReason || '01 - Renuncia Voluntaria');

    const deductionItems: { concept: string; amount: number }[] = [];
    if (!otherDeductionsAmount && (pendingAdv.length > 0 || pendingVal.length > 0)) {
      for (const a of pendingAdv) {
        deductionItems.push({ concept: `Adelanto ${a.code}: ${a.reason}`, amount: a.amount });
      }
      for (const v of pendingVal) {
        deductionItems.push({ concept: `Vale ${v.code}: ${v.reason}`, amount: v.amount });
      }
    }

    const crossData = await BenefitsService.getEmployeeSettlementCrossData(tenantId, id, tDate);
    const settlement = SettlementService.calculateSettlement({
      tenant: {
        id: tenantId,
        businessName: tenant?.businessName || 'PÍO RICO S.A.C.',
        ruc: tenant?.ruc || '20100000001',
        address: (tenant as any)?.address,
      },
      employee: emp,
      terminationDate: tDate,
      terminationReason: tReason,
      notes: notes ? String(notes) : undefined,
      pendingDaysWorked: pendingDaysWorked !== undefined ? Number(pendingDaysWorked) : undefined,
      otherDeductionsAmount: otherDeductionsAmount ? Number(otherDeductionsAmount) : undefined,
      otherDeductionsReason: otherDeductionsReason ? String(otherDeductionsReason) : undefined,
      deductionItems,
      rmv: settings.rmv,
      familyAllowanceAmount: settings.asigFam,
      onpRate: settings.onpPct / 100,
      absentDaysInCtsSemester: crossData.absentDaysInCtsSemester,
      absentDaysInGratiSemester: crossData.absentDaysInGratiSemester,
      vacationsTakenDays: crossData.vacationsTakenDays,
    });

    await SettlementService.saveSettlement(settlement);

    if (emp.status === 'TERMINATED' && !otherDeductionsAmount && (pendingAdv.length > 0 || pendingVal.length > 0)) {
      if (pendingAdv.length > 0) {
        await prisma.salaryAdvance.updateMany({
          where: { id: { in: pendingAdv.map((a) => a.id) }, tenantId },
          data: { status: 'DEDUCTED', notes: `Descontado en Liquidación de Cese (${tDate})` },
        });
      }
      if (pendingVal.length > 0) {
        await prisma.vale.updateMany({
          where: { id: { in: pendingVal.map((v) => v.id) }, tenantId },
          data: { status: 'DEDUCTED', notes: `Descontado en Liquidación de Cese (${tDate})` },
        });
      }
    }

    res.json({
      success: true,
      message: 'Liquidación de Beneficios Sociales guardada exitosamente.',
      data: settlement,
    });
  } catch (error: any) {
    console.error('Error al guardar liquidación:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al guardar liquidación.' });
  }
});

// GET /api/v1/tenant/settlements (Listar todas las liquidaciones generadas del tenant)
router.get('/settlements', requireModuleAccess('payroll', 'READ'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const list = await SettlementService.listSettlements(tenantId);
    res.json({
      success: true,
      data: list,
    });
  } catch (error: any) {
    console.error('Error al listar liquidaciones:', error);
    res.status(500).json({ success: false, message: 'Error al listar liquidaciones.' });
  }
});

// POST /api/v1/tenant/employees/:id/reactivate (Reincorporar colaborador cesado)
router.post('/employees/:id/reactivate', requireModuleAccess('directory', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { id } = req.params;
    const existing = await prisma.employee.findFirst({
      where: { id, tenantId },
    });

    if (!existing) {
      res.status(404).json({ success: false, message: 'Colaborador no encontrado.' });
      return;
    }

    const updated = await prisma.employee.update({
      where: { id },
      data: {
        status: 'ACTIVE',
        terminationDate: null,
        terminationReason: null,
      },
    });

    // Reactivar cuenta de usuario asociada si existiese
    await prisma.user.updateMany({
      where: {
        tenantId,
        OR: [
          { employeeId: id },
          ...(existing.email ? [{ email: existing.email.toLowerCase() }] : []),
        ],
      },
      data: { isActive: true },
    }).catch(() => {});

    res.json({
      success: true,
      message: `Colaborador ${updated.fullName} reactivado exitosamente como colaborador ACTIVO.`,
      data: updated,
    });
  } catch (error: any) {
    console.error('Error al reactivar colaborador:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al reactivar colaborador.' });
  }
});

// ==========================================
// 3. MOTOR DE PLANILLAS & LIQUIDACIÓN MENSUAL
// ==========================================
router.get('/payroll/periods', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const [payrollLvl, payslipsLvl] = await Promise.all([
      getUserModulePermission(req.user!.role, 'payroll'),
      getUserModulePermission(req.user!.role, 'payslips'),
    ]);
    if (payrollLvl === 'NONE' && payslipsLvl === 'NONE') {
      res.status(403).json({ success: false, message: 'Sin permisos para consultar periodos de planilla.' });
      return;
    }

    const periods = await prisma.payrollPeriod.findMany({
      where: { tenantId },
      include: {
        _count: { select: { details: true } },
      },
      orderBy: { periodCode: 'desc' },
    });

    res.json({ success: true, data: periods });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al listar periodos de planilla.' });
  }
});

// Helpers compartidos para aportes del empleador (EsSalud / EPS / Agrario / SCTR / Vida Ley) y Renta 5ta Art. 40 LIR
function computeEmployerContributions(params: {
  emp: any;
  settings: TenantOperationalSettings;
  computableBase: number;
  minHealthBase: number;
  isAgrarian: boolean;
}) {
  const { emp, settings, computableBase, minHealthBase, isAgrarian } = params;
  const essaludGeneralRate = (Number(settings.essaludPct) || 9.0) / 100;
  const essaludAgrarioRate = (Number(settings.essaludAgrarioPct) || 6.0) / 100;
  const epsCreditRate = (Number(settings.epsCreditPct) ?? 2.25) / 100;
  const sctrRate = (Number(settings.sctrPct) ?? 1.23) / 100;
  const vidaLeyRate = (Number(settings.vidaLeyPct) ?? 0.7) / 100;

  const healthBase = Math.max(computableBase, minHealthBase);
  const baseHealthRate = isAgrarian ? essaludAgrarioRate : essaludGeneralRate;
  const isEps = String(emp.healthSystem || 'ESSALUD').toUpperCase() === 'EPS';
  const appliedEpsRate = isEps ? Math.min(baseHealthRate, epsCreditRate) : 0;

  const essaludContribution = Math.round(healthBase * Math.max(0, baseHealthRate - appliedEpsRate) * 100) / 100;
  const epsContribution = Math.round(healthBase * appliedEpsRate * 100) / 100;
  const sctrContribution = emp.hasSctr ? Math.round(computableBase * sctrRate * 100) / 100 : 0;
  const vidaLeyContribution = emp.hasLifeInsurance !== false ? Math.round(computableBase * vidaLeyRate * 100) / 100 : 0;

  return { essaludContribution, epsContribution, sctrContribution, vidaLeyContribution };
}

function computeProgressiveTax5thAnnual(taxableBase: number, uit: number): number {
  if (taxableBase <= 0) return 0;
  const brackets = [
    { limit: 5 * uit, rate: 0.08 },
    { limit: 15 * uit, rate: 0.14 },
    { limit: 15 * uit, rate: 0.17 },
    { limit: 10 * uit, rate: 0.20 },
    { limit: Infinity, rate: 0.30 },
  ];
  let tax = 0;
  let remaining = taxableBase;
  for (const b of brackets) {
    if (remaining <= 0) break;
    const chunk = Math.min(remaining, b.limit);
    tax += chunk * b.rate;
    remaining -= chunk;
  }
  return Math.round(tax * 100) / 100;
}

function computeTax5thCategoryMonthly(params: {
  emp: any;
  year: number;
  month: number;
  monthlyHabitual: number;
  uit: number;
  isQuincenal: boolean;
  priorMonthsData: Map<number, { computable: number; taxWithheld: number }>;
}): number {
  const { emp, year, month, monthlyHabitual, uit, isQuincenal, priorMonthsData } = params;
  const empRegime = String(emp.regime || 'DL_728').toUpperCase();
  const isMicro = empRegime === 'REMYPE_MICRO';
  const isSmall = empRegime === 'REMYPE_PEQUENA' || empRegime === 'REMYPE';
  const isAgrarian = empRegime === 'AGRARIO_LEY_31110' || empRegime.includes('AGRAR');
  const hire = emp.hireDate ? new Date(emp.hireDate) : new Date(Date.UTC(year, 0, 1));

  let accumulatedIncome = 0;
  let accumulatedTax = 0;
  for (let m = 1; m < month; m++) {
    const rec = priorMonthsData.get(m);
    if (rec) {
      accumulatedIncome += rec.computable;
      accumulatedTax += rec.taxWithheld;
    } else {
      const mEnd = new Date(Date.UTC(year, m, 0, 23, 59, 59));
      if (hire.getTime() <= mEnd.getTime()) {
        accumulatedIncome += monthlyHabitual;
        if (m === 7) {
          accumulatedIncome += isMicro ? 0 : (isSmall ? monthlyHabitual * 0.5 : (isAgrarian && emp.agrarianDailyBenefits !== false ? 0 : monthlyHabitual));
        }
      }
    }
  }

  const remainingMonthsIncludingCurrent = Math.max(1, 12 - month + 1);
  let remainingGratisFactor = 0;
  if (!isMicro) {
    const factorPerGrati = isSmall ? 0.5 : 1.0;
    if (isAgrarian && emp.agrarianDailyBenefits !== false) {
      // Ley 31110: gratificación (16.66%) incluida diariamente afecta a Renta 5ta
      remainingGratisFactor = (remainingMonthsIncludingCurrent / 6) * 1.0;
    } else {
      if (month <= 7) remainingGratisFactor += factorPerGrati;
      if (month <= 12) remainingGratisFactor += factorPerGrati;
    }
  }

  const annualProjected = accumulatedIncome + (monthlyHabitual * remainingMonthsIncludingCurrent) + (monthlyHabitual * remainingGratisFactor);
  const deduction7UIT = 7 * uit;
  if (annualProjected <= deduction7UIT) return 0;

  const annualTax = computeProgressiveTax5thAnnual(annualProjected - deduction7UIT, uit);
  const taxRemaining = Math.max(0, annualTax - accumulatedTax);
  // Art. 40 inc. e) Reglamento LIR: divisor oficial según mes de cálculo
  const divisor = month <= 3 ? 12 : (month === 4 ? 9 : (month <= 7 ? 8 : (month === 8 ? 5 : (month <= 11 ? 4 : 1))));
  const monthlyTax = taxRemaining / divisor;
  return isQuincenal
    ? Math.round((monthlyTax / 2) * 100) / 100
    : Math.round(monthlyTax * 100) / 100;
}

// POST /api/v1/tenant/payroll/calculate (Cálculo Legal de Planilla del Periodo - Cruzado con Configuración, Asistencia, Adelantos y Vales)
router.post('/payroll/calculate', requireModuleAccess('payroll', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { periodCode = '2026-11' } = req.body;
    const cleanPeriod = String(periodCode).trim();
    const isQ1 = cleanPeriod.endsWith('-Q1');
    const isQ2 = cleanPeriod.endsWith('-Q2');
    const isQuincenal = isQ1 || isQ2;
    const daysWorked = isQuincenal ? 15 : 30;

    // Extraer año y mes base (ej. "2026-11-Q1" -> 2026, 11)
    const basePeriod = cleanPeriod.replace(/-Q[12]$/, '');
    const [yearStr, monthStr] = basePeriod.split('-');
    const year = parseInt(yearStr, 10) || 2026;
    const month = parseInt(monthStr, 10) || 11;

    // Cargar Parámetros Legales y Reglas Operativas desde Configuración + BD LegalParameter
    const settings = await getEffectiveTenantSettings(tenantId);
    const RMV = Number(settings.rmv) || 1230.0;
    const ASIGNACION_FAMILIAR_VALOR = Number(settings.asigFam) || Math.round(RMV * 0.10 * 100) / 100;
    const UIT_2026 = Number(settings.uit) || 5500.0;
    const AGRARIAN_BETA_RATE = (Number(settings.agrarianBetaPct) ?? 30.0) / 100;
    const WORKING_DAYS_MONTH = Number(settings.workingDays) || 30;
    const DAILY_HOURS = Math.max(1, (Number(settings.weeklyHours) || 48) / 6);
    const DEDUCT_LATE = settings.deductLateFromPayroll !== false;
    const AUTO_OVERTIME = settings.autoOvertime !== false;

    // Tasas previsionales parametrizadas desde Configuración (ONP + 4 AFPs)
    const PENSION_RATES = getPensionRatesDecimalMap(settings);

    // Consultar histórico previo del mismo año para cálculo real Art. 40 Regl. LIR (Renta 5ta Categoría)
    const priorYearPeriods = await prisma.payrollPeriod.findMany({
      where: { tenantId, year, month: { lt: month } },
      include: {
        details: {
          select: {
            employeeId: true,
            grossSalary: true,
            nonRemunerativeTotal: true,
            incomeTax5thCategory: true,
          },
        },
      },
    });
    const priorByEmployee = new Map<string, Map<number, { computable: number; taxWithheld: number }>>();
    for (const pp of priorYearPeriods) {
      for (const pd of pp.details) {
        if (!priorByEmployee.has(pd.employeeId)) {
          priorByEmployee.set(pd.employeeId, new Map());
        }
        const mMap = priorByEmployee.get(pd.employeeId)!;
        const prev = mMap.get(pp.month) || { computable: 0, taxWithheld: 0 };
        const computable = Math.max(0, (pd.grossSalary || 0) - ((pd as any).nonRemunerativeTotal || 0));
        mMap.set(pp.month, {
          computable: Math.round((prev.computable + computable) * 100) / 100,
          taxWithheld: Math.round((prev.taxWithheld + (pd.incomeTax5thCategory || 0)) * 100) / 100,
        });
      }
    }

    // Obtener colaboradores activos
    const employees = await prisma.employee.findMany({
      where: { tenantId, status: 'ACTIVE' },
    });

    if (employees.length === 0) {
      res.status(400).json({ success: false, message: 'No hay colaboradores activos para procesar la planilla.' });
      return;
    }

    // Crear o recuperar periodo
    const period = await prisma.payrollPeriod.upsert({
      where: {
        tenantId_periodCode: { tenantId, periodCode: cleanPeriod },
      },
      create: {
        tenantId,
        periodCode: cleanPeriod,
        year,
        month,
        status: 'CALCULATED',
      },
      update: {
        status: 'CALCULATED',
      },
    });

    // Restablecer adelantos y vales previamente amortizados en ESTE periodo antes de recalcular (evita pérdida en recálculos)
    await (prisma as any).salaryAdvance.updateMany({
      where: { tenantId, deductedInPeriodId: period.id, status: 'DEDUCTED' },
      data: { status: 'PENDING', deductedInPeriodId: null, payrollDetailId: null },
    }).catch(() => {});
    await (prisma as any).vale.updateMany({
      where: { tenantId, deductedInPeriodId: period.id, status: 'DEDUCTED' },
      data: { status: 'PENDING', deductedInPeriodId: null, payrollDetailId: null },
    }).catch(() => {});

    // Limpiar cálculos previos de este periodo
    await prisma.payrollDetail.deleteMany({
      where: { payrollPeriodId: period.id },
    });

    // Consultar marcaciones diarias del periodo para cálculo legal preciso (Soporte quincenal Q1: 01-15, Q2: 16-fin de mes, o Mes Completo)
    const periodStart = isQ2
      ? new Date(Date.UTC(year, month - 1, 16, 0, 0, 0, 0))
      : new Date(Date.UTC(year, month - 1, 1, 0, 0, 0, 0));
    const periodEnd = isQ1
      ? new Date(Date.UTC(year, month - 1, 15, 23, 59, 59, 999))
      : new Date(Date.UTC(year, month, 0, 23, 59, 59, 999));
    const periodStartIso = periodStart.toISOString().slice(0, 10);
    const periodEndIso = periodEnd.toISOString().slice(0, 10);

    const [allAttendance, allVacRecords] = await Promise.all([
      prisma.attendanceRecord.findMany({
        where: {
          tenantId,
          date: { gte: periodStart, lte: periodEnd },
        },
      }),
      BenefitsService.getVacationRecords(tenantId).catch(() => []),
    ]);

    // Consultar adelantos de sueldo pendientes del periodo (Cruce relacional 1:N)
    const pendingAdvances = await (prisma as any).salaryAdvance.findMany({
      where: {
        tenantId,
        status: 'PENDING',
        date: { lte: periodEnd }
      }
    }).catch(() => []);

    // Consultar vales de consumo descontables pendientes del periodo (Cruce relacional 1:N)
    const pendingVales = await (prisma as any).vale.findMany({
      where: {
        tenantId,
        status: 'PENDING',
        hasEmployee: true,
        isDeductibleFromLiquidation: true,
        date: { lte: periodEnd }
      }
    }).catch(() => []);

    // Helper: Cálculo de Horas Nocturnas efectivas en hora Lima UTC-5 (ventana legal 22:00 a 06:00 - Art. 8 D.L. 728)
    const computeNightHours = (checkIn: Date | null, checkOut: Date | null): number => {
      if (!checkIn || !checkOut) return 0;
      let nightMs = 0;
      let curr = new Date(checkIn.getTime());
      while (curr < checkOut) {
        const limaHour = (curr.getUTCHours() - 5 + 24) % 24;
        if (limaHour >= 22 || limaHour < 6) {
          nightMs += 5 * 60 * 1000;
        }
        curr = new Date(curr.getTime() + 5 * 60 * 1000);
      }
      return parseFloat((nightMs / (3600 * 1000)).toFixed(2));
    };

    let totalGross = 0;
    let totalDeductions = 0;
    let totalNet = 0;
    let totalEssalud = 0;

    for (const emp of employees) {
      const empAtt = allAttendance.filter(a => a.employeeId === emp.id);
      const empVacRanges = allVacRecords.filter(
        (v) => v.employeeId === emp.id && v.grantType === 'GOCE_FISICO' && v.endDate >= periodStartIso && v.startDate <= periodEndIso
      );

      // Días de vacaciones en el periodo (cruce Vacaciones -> Planilla sin doble conteo)
      const vacDateSet = new Set<string>();
      for (const a of empAtt) {
        if (a.status === 'VACATION') vacDateSet.add(a.date.toISOString().slice(0, 10));
      }
      for (const vr of empVacRanges) {
        const sIso = vr.startDate > periodStartIso ? vr.startDate : periodStartIso;
        const eIso = vr.endDate < periodEndIso ? vr.endDate : periodEndIso;
        let cur = new Date(`${sIso}T00:00:00.000Z`);
        const end = new Date(`${eIso}T00:00:00.000Z`);
        while (cur.getTime() <= end.getTime()) {
          vacDateSet.add(cur.toISOString().slice(0, 10));
          cur.setUTCDate(cur.getUTCDate() + 1);
        }
      }
      const vacationDaysInPeriod = vacDateSet.size;

      // 1. Días laborados, faltas (excluyendo días cubiertos por vacaciones) y asistencia real directamente del registro de marcaciones
      const absencesCount = empAtt.filter(a => a.status === 'ABSENT' && !vacDateSet.has(a.date.toISOString().slice(0, 10))).length;
      const attendedDaysCount = empAtt.filter(a => a.status === 'PRESENT' || a.status === 'LATE').length;
      const lateMinutes = empAtt.reduce((acc, a) => acc + (a.lateMinutes || 0), 0);
      const earlyLeaveMinutes = empAtt.reduce((acc, a) => acc + (a.earlyLeaveMinutes || 0), 0);
      const totalEffectiveHours = parseFloat(empAtt.reduce((acc, a) => acc + (a.effectiveHours || 0), 0).toFixed(2));

      // Horas nocturnas reales laboradas entre las 22:00 y las 06:00 Lima
      const nightHours = parseFloat(empAtt.reduce((acc, a) => acc + computeNightHours(a.checkIn, a.checkOut), 0).toFixed(2));

      // Jornada legal de ley (con prorrateo por fecha de ingreso si ingresó dentro del periodo)
      let baseDays = isQuincenal ? 15 : 30;
      const empHire = emp.hireDate ? new Date(emp.hireDate) : periodStart;
      const empHireDateOnly = new Date(Date.UTC(empHire.getUTCFullYear(), empHire.getUTCMonth(), empHire.getUTCDate()));
      if (empHireDateOnly.getTime() > periodEnd.getTime()) {
        baseDays = 0;
      } else if (empHireDateOnly.getTime() > periodStart.getTime()) {
        const elapsedDays = Math.floor((periodEnd.getTime() - empHireDateOnly.getTime()) / (24 * 60 * 60 * 1000)) + 1;
        baseDays = Math.min(baseDays, Math.max(1, elapsedDays));
      }

      const dsoDays = isQuincenal ? 2 : 4;
      const dsoHours = dsoDays * 8.0;
      const daysWorked = Math.max(0, baseDays - absencesCount);

      // Sobretiempo / Horas Extras: exceso que supere la jornada ordinaria de ley
      const totalPeriodHours = totalEffectiveHours + dsoHours;
      const maxNormalHours = isQuincenal ? 120.0 : 240.0;
      const overtimeHours = Math.max(0, parseFloat((totalPeriodHours - maxNormalHours).toFixed(2)));

      const realHoursStr = `${Math.floor(totalEffectiveHours)}:${String(Math.round((totalEffectiveHours % 1) * 60)).padStart(2, '0')}`;
      const normalHoursStr = isQuincenal ? '120:00' : '240:00';
      const holidayOvertimeStr = `${Math.floor(overtimeHours)}:${String(Math.round((overtimeHours % 1) * 60)).padStart(2, '0')}`;

      // 2. Valores legales según jornada (D.L. 728 / PDT PLAME) usando parámetros de Configuración
      const valorDia = Math.round((emp.basicSalary / WORKING_DAYS_MONTH) * 100) / 100;
      const valorHora = Math.round((valorDia / DAILY_HOURS) * 10000) / 10000;

      // Descuento por Faltas Injustificadas (Cód. PLAME 0705)
      const absenceDeduction = Math.round(absencesCount * valorDia * 100) / 100;

      // Descuento por Tardanzas y Salidas Anticipadas (Cód. PLAME 0704) - Respeta switch de Configuración
      const totalTardinessMinutes = lateMinutes + earlyLeaveMinutes;
      const tardinessDeduction = (DEDUCT_LATE && totalTardinessMinutes > 0)
        ? Math.round((totalTardinessMinutes / 60) * valorHora * 100) / 100
        : 0;

      // Sobretasa nocturna legal mínima del 35% sobre la RMV / hora ordinaria (Art. 8 D.L. 728 / D.S. 007-2002-TR)
      const rmvHourly = Math.round(((RMV / WORKING_DAYS_MONTH) / DAILY_HOURS) * 10000) / 10000;
      const nightSurchargeHourly = Math.max(valorHora * 0.35, rmvHourly * 0.35);
      const nightPay = (AUTO_OVERTIME && nightHours > 0)
        ? Math.round(nightHours * nightSurchargeHourly * 100) / 100
        : 0;

      // Horas extras ordinarias diarias (Primeras 2 horas/día al 25%, 3ra hora en adelante al 35% - D.L. 728 / D.S. 007-2002-TR)
      let overtimeHours25 = 0;
      let overtimeHours35 = 0;
      if (AUTO_OVERTIME) {
        let recordedOtSum = 0;
        for (const a of empAtt) {
          const dayOt = Number(a.overtimeHours) || 0;
          if (dayOt > 0) {
            recordedOtSum += dayOt;
            overtimeHours25 += Math.min(2, dayOt);
            overtimeHours35 += Math.max(0, dayOt - 2);
          }
        }
        const residualOt = Math.max(0, overtimeHours - recordedOtSum);
        if (residualOt > 0) {
          const maxDailyFirst2h = Math.max(2, attendedDaysCount * 2);
          const extra25 = Math.min(residualOt, Math.max(0, maxDailyFirst2h - overtimeHours25));
          overtimeHours25 += extra25;
          overtimeHours35 += Math.max(0, residualOt - extra25);
        }
        overtimeHours25 = parseFloat(overtimeHours25.toFixed(2));
        overtimeHours35 = parseFloat(overtimeHours35.toFixed(2));
      }
      const overtimeAmount25 = Math.round(overtimeHours25 * valorHora * 1.25 * 100) / 100;
      const overtimeAmount35 = Math.round(overtimeHours35 * valorHora * 1.35 * 100) / 100;
      const totalOvertimePay = Math.round((nightPay + overtimeAmount25 + overtimeAmount35) * 100) / 100;

      // Remuneración Básica, Asignación Familiar, Bonos, Comisiones y Movilidad supeditada a asistencia
      const periodBaseDays = isQuincenal ? 15 : 30;
      const hireRatio = baseDays < periodBaseDays ? (baseDays / periodBaseDays) : 1;
      const attendanceRatio = periodBaseDays > 0 ? Math.min(1, Math.max(0, daysWorked / periodBaseDays)) : 0;
      const empRegime = String(emp.regime || settings.regime || 'DL_728').toUpperCase();
      const isAgrarian = empRegime === 'AGRARIO_LEY_31110' || empRegime.includes('AGRAR');

      const basic = Math.round(((isQuincenal ? emp.basicSalary / 2 : emp.basicSalary) * hireRatio) * 100) / 100;
      const fam = emp.hasFamilyAllowance
        ? Math.round((((isQuincenal ? ASIGNACION_FAMILIAR_VALOR / 2 : ASIGNACION_FAMILIAR_VALOR) * hireRatio)) * 100) / 100
        : 0;
      const bonuses = Math.round(((Number((emp as any).fixedBonus) || 0) / (isQuincenal ? 2 : 1)) * hireRatio * 100) / 100;
      const commissions = Math.round(((Number((emp as any).fixedCommission) || 0) / (isQuincenal ? 2 : 1)) * hireRatio * 100) / 100;

      // Movilidad supeditada a asistencia (PLAME 0909): NO remunerativa, prorrateada según asistencia efectiva
      const mobilityAllowance = Math.round(((Number((emp as any).mobilityAllowance) || 0) / (isQuincenal ? 2 : 1)) * attendanceRatio * 100) / 100;

      // Régimen Agrario (Ley N° 31110): BETA 30% RMV (no remunerativo) + CTS 9.72% / Grati 16.66% prorrateados
      const agrarianBeta = isAgrarian
        ? Math.round(((RMV * AGRARIAN_BETA_RATE) / (isQuincenal ? 2 : 1)) * attendanceRatio * 100) / 100
        : 0;
      const agrarianBenefits = (isAgrarian && (emp as any).agrarianDailyBenefits !== false)
        ? Math.round((basic + fam) * (0.0972 + 0.1666) * 100) / 100
        : 0;

      const nonRemunerativeTotal = Math.round((mobilityAllowance + agrarianBeta + agrarianBenefits) * 100) / 100;
      const remunerativeGross = Math.round((basic + fam + totalOvertimePay + bonuses + commissions) * 100) / 100;

      // Total Ingresos Brutos Devengados (Remunerativos + No Remunerativos / Beneficios prorrateados)
      const gross = Math.round((remunerativeGross + nonRemunerativeTotal) * 100) / 100;

      // Base computable afecta para pensiones, EsSalud, SCTR y Vida Ley (excluye conceptos no remunerativos)
      const pensionBase = Math.max(0, Math.round((remunerativeGross - absenceDeduction - tardinessDeduction) * 100) / 100);

      // Cálculo de pensiones (SBS parametrizado)
      const pRates = PENSION_RATES[emp.pensionSystem] || PENSION_RATES.ONP;
      let onpDed = 0;
      let afpFund = 0;
      let afpSec = 0;
      let afpCom = 0;

      if (emp.pensionSystem === 'ONP') {
        onpDed = Math.round(pensionBase * pRates.fondo * 100) / 100;
      } else {
        afpFund = Math.round(pensionBase * pRates.fondo * 100) / 100;
        afpSec = Math.round(pensionBase * pRates.seguro * 100) / 100;
        afpCom = emp.afpCommissionType === 'FLUJO' ? Math.round(pensionBase * pRates.comision * 100) / 100 : 0;
      }

      const totalPension = Math.round((onpDed + afpFund + afpSec + afpCom) * 100) / 100;

      // Proyección Renta 5ta Categoría (Art. 40 Regl. LIR + acumulado anual real + régimen laboral)
      const monthlyHabitual = emp.basicSalary
        + (emp.hasFamilyAllowance ? ASIGNACION_FAMILIAR_VALOR : 0)
        + (Number((emp as any).fixedBonus) || 0)
        + (Number((emp as any).fixedCommission) || 0);
      const tax5th = computeTax5thCategoryMonthly({
        emp,
        year,
        month,
        monthlyHabitual,
        uit: UIT_2026,
        isQuincenal,
        priorMonthsData: priorByEmployee.get(emp.id) || new Map(),
      });

      // Cruce con Adelantos de Sueldo y Vales pendientes de amortizar
      const empAdvances = pendingAdvances.filter((a: any) => a.employeeId === emp.id);
      const advancesDeduction = Math.round(empAdvances.reduce((sum: number, a: any) => sum + (a.amount || 0), 0) * 100) / 100;

      const empVales = pendingVales.filter((v: any) => v.employeeId === emp.id);
      const valesDeduction = Math.round(empVales.reduce((sum: number, v: any) => sum + (v.amount || 0), 0) * 100) / 100;

      // Descuentos no tipificados (si hubiera otros conceptos manuales directos, por defecto 0.0)
      const otherDeductions = 0.0;

      // Total Descuentos Legal:
      // Faltas (0705) + Tardanzas (0704) + Pensiones (ONP/AFP) + Renta 5ta (0605) + Adelantos (0701) + Vales (0703) + Otros Descuentos (0706)
      const empTotalDeductions = Math.round(
        (absenceDeduction + tardinessDeduction + totalPension + tax5th + advancesDeduction + valesDeduction + otherDeductions) * 100
      ) / 100;
      const net = Math.round((gross - empTotalDeductions) * 100) / 100;

      // Aportes Empleador (EsSalud / EPS 6.75% + 2.25% / EsSalud Agrario + SCTR + Seguro Vida Ley obligatorio 1er día)
      const minHealthBase = isQuincenal ? (RMV / 2) : RMV;
      const {
        essaludContribution: essalud,
        epsContribution,
        sctrContribution,
        vidaLeyContribution,
      } = computeEmployerContributions({
        emp,
        settings,
        computableBase: pensionBase,
        minHealthBase,
        isAgrarian,
      });

      totalGross = Math.round((totalGross + gross) * 100) / 100;
      totalDeductions = Math.round((totalDeductions + empTotalDeductions) * 100) / 100;
      totalNet = Math.round((totalNet + net) * 100) / 100;
      totalEssalud = Math.round((totalEssalud + essalud) * 100) / 100;

      const createdDetail = await prisma.payrollDetail.create({
        data: {
          payrollPeriodId: period.id,
          employeeId: emp.id,
          daysWorked: daysWorked,
          daysUnworked: absencesCount,
          daysSubsidized: vacationDaysInPeriod,
          basicSalary: basic,
          familyAllowance: fam,
          overtimeHours25: overtimeHours25,
          overtimeAmount25: overtimeAmount25,
          overtimeHours35: overtimeHours35,
          overtimeAmount35: overtimeAmount35,
          bonuses,
          commissions,
          mobilityAllowance,
          agrarianBeta,
          agrarianBenefits,
          nonRemunerativeTotal,
          grossSalary: gross,
          onpDeduction: onpDed,
          afpFundDeduction: afpFund,
          afpInsuranceDeduction: afpSec,
          afpCommissionDeduction: afpCom,
          totalPensionDeduction: totalPension,
          incomeTax5thCategory: tax5th,
          absenceDeduction: absenceDeduction,
          tardinessDeduction: tardinessDeduction,
          tardinessMinutes: totalTardinessMinutes,
          earlyLeaveMinutes: earlyLeaveMinutes,
          normalHours: normalHoursStr,
          realHours: realHoursStr,
          holidayOvertimeStr: holidayOvertimeStr,
          advancesDeduction: advancesDeduction,
          valesDeduction: valesDeduction,
          otherDeductions: otherDeductions,
          totalDeductions: empTotalDeductions,
          netSalary: net,
          essaludContribution: essalud,
          epsContribution,
          sctrContribution,
          vidaLeyContribution,
        },
      });

      // Cruce relacional: marcar adelantos y vales como amortizados en esta boleta
      for (const adv of empAdvances) {
        await (prisma as any).salaryAdvance.update({
          where: { id: adv.id },
          data: {
            status: 'DEDUCTED',
            deductedInPeriodId: period.id,
            payrollDetailId: createdDetail.id
          }
        }).catch(() => {});
      }

      for (const val of empVales) {
        await (prisma as any).vale.update({
          where: { id: val.id },
          data: {
            status: 'DEDUCTED',
            deductedInPeriodId: period.id,
            payrollDetailId: createdDetail.id
          }
        }).catch(() => {});
      }
    }

    // Actualizar totales en el periodo
    const updatedPeriod = await prisma.payrollPeriod.update({
      where: { id: period.id },
      data: {
        totalGrossSalary: totalGross,
        totalDeductions,
        totalNetSalary: totalNet,
        totalEssaludEmployer: totalEssalud,
        totalEmployeesProcessed: employees.length,
      },
    });

    const mm = String(month).padStart(2, '0');
    const lastDayOfMonth = new Date(Date.UTC(year, month, 0)).getUTCDate();
    const periodLabel = isQ1
      ? `1ª Quincena (01/${mm} al 15/${mm}) del periodo ${cleanPeriod}`
      : (isQ2 ? `2ª Quincena (16/${mm} al ${lastDayOfMonth}/${mm}) del periodo ${cleanPeriod}` : `Mes Completo ${cleanPeriod}`);

    res.json({
      success: true,
      message: `Planilla ${periodLabel} calculada con éxito para ${employees.length} colaboradores (${daysWorked} días base).`,
      data: updatedPeriod,
    });
  } catch (error: any) {
    console.error('Error al calcular planilla:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al procesar cálculo de nómina.' });
  }
});

// ==========================================
// 3b. BENEFICIOS SOCIALES PERIÓDICOS (CTS, GRATIFICACIONES Y VACACIONES)
// ==========================================

// GET /api/v1/tenant/benefits/summary - Historial de CTS/Gratificaciones calculadas + Kárdex vacacional en tiempo real
router.get('/benefits/summary', requireModuleAccess('payroll', 'READ'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const [settings, rawBenefitRuns, vacations] = await Promise.all([
      getEffectiveTenantSettings(tenantId),
      BenefitsService.getStoredBenefitRuns(tenantId),
      BenefitsService.computeVacationsSummary(tenantId, await getEffectiveTenantSettings(tenantId)),
    ]);
    const benefitRuns = await BenefitsService.syncLiveBankAccountsOnCtsRuns(tenantId, rawBenefitRuns);

    res.json({
      success: true,
      data: {
        ctsRuns: benefitRuns.filter((r) => r.type === 'CTS'),
        gratificationRuns: benefitRuns.filter((r) => r.type === 'GRATIFICATION'),
        vacationKardex: vacations.kardex,
        vacationRecords: vacations.records,
        rules: {
          rmv: settings.rmv ?? 1230,
          asigFam: settings.asigFam ?? 123,
          essaludPct: settings.essaludPct ?? 9,
          onpPct: settings.onpPct ?? 13,
        },
      },
    });
  } catch (error: any) {
    console.error('Error al obtener resumen de beneficios sociales:', error);
    res.status(500).json({ success: false, message: 'Error al consultar CTS, Gratificaciones y Vacaciones.' });
  }
});

// POST /api/v1/tenant/benefits/cts/calculate - Calcular CTS Semestral (Mayo / Noviembre) según D. Leg. 650
router.post('/benefits/cts/calculate', requireModuleAccess('payroll', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const year = Math.min(2099, Math.max(2020, parseInt(String(req.body?.year || new Date().getFullYear()), 10) || new Date().getFullYear()));
    const semester: 'MAY' | 'NOV' = req.body?.semester === 'MAY' ? 'MAY' : 'NOV';
    const settings = await getEffectiveTenantSettings(tenantId);

    const { run, allRuns } = await BenefitsService.calculateAndStoreCts({
      tenantId,
      year,
      semester,
      settings,
      calculatedBy: req.user?.email || 'system',
    });

    await prisma.auditLog.create({
      data: {
        tenantId,
        userId: req.user?.id,
        userEmail: req.user?.email || 'system',
        userRole: req.user?.role || 'SYSTEM',
        action: 'CTS_CALCULATED',
        resource: 'BENEFITS',
        details: JSON.stringify({ periodCode: run.periodCode, totalNetToPay: run.totals.totalNetToPay, eligible: run.totals.eligibleEmployees }),
      },
    }).catch(() => {});

    res.json({
      success: true,
      message: `${run.periodLabel} calculada para ${run.totals.eligibleEmployees} colaborador(es) afectos (Total S/ ${run.totals.totalNetToPay.toFixed(2)}).`,
      data: {
        run,
        ctsRuns: allRuns.filter((r) => r.type === 'CTS'),
      },
    });
  } catch (error: any) {
    console.error('Error al calcular CTS:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al calcular la CTS semestral.' });
  }
});

// POST /api/v1/tenant/benefits/cts/close - Cierre oficial de lote CTS con validación preventiva obligatoria de cuentas CTS / CCI
router.post('/benefits/cts/close', requireModuleAccess('payroll', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const year = Math.min(2099, Math.max(2020, parseInt(String(req.body?.year || new Date().getFullYear()), 10) || new Date().getFullYear()));
    const semester: 'MAY' | 'NOV' = req.body?.semester === 'MAY' ? 'MAY' : 'NOV';

    const result = await BenefitsService.closeCtsRun({
      tenantId,
      year,
      semester,
      closedBy: req.user?.email || 'system',
    });

    if (!result.ok) {
      res.status(400).json({
        success: false,
        code: result.missingAccounts.length > 0 ? 'MISSING_CTS_ACCOUNTS' : 'CTS_NOT_CALCULATED',
        message: result.message,
        missingAccounts: result.missingAccounts,
      });
      return;
    }

    await prisma.auditLog.create({
      data: {
        tenantId,
        userId: req.user?.id,
        userEmail: req.user?.email || 'system',
        userRole: req.user?.role || 'SYSTEM',
        action: 'CTS_LOT_CLOSED',
        resource: 'BENEFITS',
        details: JSON.stringify({ periodCode: result.run.periodCode, totalNetToPay: result.run.totals.totalNetToPay, eligible: result.run.totals.eligibleEmployees }),
      },
    }).catch(() => {});

    res.json({
      success: true,
      message: `Lote ${result.run.periodCode} cerrado y validado para envío bancario.`,
      data: {
        run: result.run,
        ctsRuns: result.allRuns.filter((r) => r.type === 'CTS'),
      },
    });
  } catch (error: any) {
    console.error('Error al cerrar lote CTS:', error);
    res.status(500).json({ success: false, message: 'Error al validar y cerrar el lote CTS.' });
  }
});

// POST /api/v1/tenant/benefits/gratification/calculate - Calcular Gratificación + Bono Ext. 9% / 6.75% (Julio / Diciembre)
router.post('/benefits/gratification/calculate', requireModuleAccess('payroll', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const year = Math.min(2099, Math.max(2020, parseInt(String(req.body?.year || new Date().getFullYear()), 10) || new Date().getFullYear()));
    const semester: 'JUL' | 'DIC' = req.body?.semester === 'JUL' ? 'JUL' : 'DIC';
    const settings = await getEffectiveTenantSettings(tenantId);

    const { run, allRuns } = await BenefitsService.calculateAndStoreGratification({
      tenantId,
      year,
      semester,
      settings,
      calculatedBy: req.user?.email || 'system',
    });

    await prisma.auditLog.create({
      data: {
        tenantId,
        userId: req.user?.id,
        userEmail: req.user?.email || 'system',
        userRole: req.user?.role || 'SYSTEM',
        action: 'GRATIFICATION_CALCULATED',
        resource: 'BENEFITS',
        details: JSON.stringify({ periodCode: run.periodCode, totalNetToPay: run.totals.totalNetToPay, eligible: run.totals.eligibleEmployees }),
      },
    }).catch(() => {});

    res.json({
      success: true,
      message: `${run.periodLabel} calculada para ${run.totals.eligibleEmployees} colaborador(es) (Total con Bono Ext.: S/ ${run.totals.totalNetToPay.toFixed(2)}).`,
      data: {
        run,
        gratificationRuns: allRuns.filter((r) => r.type === 'GRATIFICATION'),
      },
    });
  } catch (error: any) {
    console.error('Error al calcular Gratificación:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al calcular la gratificación.' });
  }
});

// POST /api/v1/tenant/benefits/vacations/register - Registrar y calcular goce físico o compra de vacaciones (D. Leg. 713)
router.post('/benefits/vacations/register', requireModuleAccess('payroll', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { employeeId, grantType, startDate, endDate, daysCount, notes } = req.body || {};
    if (!employeeId || !startDate) {
      res.status(400).json({ success: false, message: 'Seleccione el colaborador y la fecha de inicio.' });
      return;
    }

    const settings = await getEffectiveTenantSettings(tenantId);
    const { record, summary } = await BenefitsService.registerVacationGrant({
      tenantId,
      employeeId: String(employeeId),
      grantType: grantType === 'VENTA_VACACIONES' ? 'VENTA_VACACIONES' : 'GOCE_FISICO',
      startDate: String(startDate),
      endDate: String(endDate || startDate),
      daysCount: daysCount ? Number(daysCount) : undefined,
      notes: typeof notes === 'string' ? notes : '',
      settings,
      createdBy: req.user?.email || 'system',
    });

    await prisma.auditLog.create({
      data: {
        tenantId,
        userId: req.user?.id,
        userEmail: req.user?.email || 'system',
        userRole: req.user?.role || 'SYSTEM',
        action: 'VACATION_REGISTERED',
        resource: 'BENEFITS',
        details: JSON.stringify({ recordId: record.id, employeeId: record.employeeId, daysCount: record.daysCount, grantType: record.grantType, netToPay: record.netToPay }),
      },
    }).catch(() => {});

    res.status(201).json({
      success: true,
      message: `Vacaciones registradas para ${record.fullName} (${record.daysCount} días • Neto S/ ${record.netToPay.toFixed(2)}).`,
      data: {
        record,
        vacationKardex: summary.kardex,
        vacationRecords: summary.records,
      },
    });
  } catch (error: any) {
    res.status(400).json({ success: false, message: error.message || 'No se pudo registrar el periodo vacacional.' });
  }
});

// DELETE /api/v1/tenant/benefits/vacations/:recordId - Anular un registro de vacaciones
router.delete('/benefits/vacations/:recordId', requireModuleAccess('payroll', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { recordId } = req.params;
    const settings = await getEffectiveTenantSettings(tenantId);
    const summary = await BenefitsService.deleteVacationGrant(tenantId, recordId, settings);

    res.json({
      success: true,
      message: 'Registro vacacional eliminado y saldo recalculado.',
      data: {
        vacationKardex: summary.kardex,
        vacationRecords: summary.records,
      },
    });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al eliminar el registro vacacional.' });
  }
});

// GET /api/v1/tenant/payroll/periods/:id/details (Boletas de pago del periodo)
router.get('/payroll/periods/:id/details', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;

    const [payrollLvl, payslipsLvl] = await Promise.all([
      getUserModulePermission(req.user!.role, 'payroll'),
      getUserModulePermission(req.user!.role, 'payslips'),
    ]);
    if (payrollLvl === 'NONE' && payslipsLvl === 'NONE') {
      res.status(403).json({ success: false, message: 'Sin permisos para consultar boletas de pago.' });
      return;
    }

    const period = await prisma.payrollPeriod.findFirst({ where: { id, tenantId } });
    if (!period) {
      res.status(404).json({ success: false, message: 'Periodo de planilla no encontrado.' });
      return;
    }

    const where: any = { payrollPeriodId: id };
    if (payrollLvl === 'NONE' && payslipsLvl === 'OWN') {
      if (!req.user?.employeeId) {
        res.json({ success: true, data: [] });
        return;
      }
      where.employeeId = req.user.employeeId;
    }

    const details = await prisma.payrollDetail.findMany({
      where,
      include: {
        employee: true,
      },
      orderBy: { employee: { fullName: 'asc' } },
    });

    res.json({ success: true, data: details });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al consultar boletas de pago.' });
  }
});

// GET /api/v1/tenant/payroll/monthly-plame-consolidated (Consolidación mensual de períodos quincenales para PDT PLAME .rem y .jor)
router.get('/payroll/monthly-plame-consolidated', requireModuleAccess('plame_afp', 'READ'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const year = parseInt(req.query.year as string, 10);
    const month = parseInt(req.query.month as string, 10);

    if (!year || !month) {
      res.status(400).json({ success: false, message: 'Año y mes son requeridos (ej. ?year=2026&month=11).' });
      return;
    }

    const monthPrefix = `${year}-${String(month).padStart(2, '0')}`;
    const periods = await prisma.payrollPeriod.findMany({
      where: {
        tenantId,
        OR: [
          { year, month },
          { periodCode: { startsWith: monthPrefix } }
        ]
      },
      include: {
        details: {
          include: {
            employee: true
          }
        }
      },
      orderBy: { periodCode: 'asc' }
    });

    if (!periods || periods.length === 0) {
      res.json({ success: true, data: [], periodsCount: 0, periods: [] });
      return;
    }

    const consolidatedMap = new Map<string, any>();

    for (const period of periods) {
      for (const det of period.details) {
        const empId = det.employeeId;
        if (!consolidatedMap.has(empId)) {
          consolidatedMap.set(empId, {
            id: det.id,
            employeeId: empId,
            employee: det.employee,
            basicSalary: 0,
            familyAllowance: 0,
            overtimeHours25: 0,
            overtimeAmount25: 0,
            overtimeHours35: 0,
            overtimeAmount35: 0,
            bonuses: 0,
            commissions: 0,
            mobilityAllowance: 0,
            agrarianBeta: 0,
            agrarianBenefits: 0,
            nonRemunerativeTotal: 0,
            grossSalary: 0,
            onpDeduction: 0,
            afpFundDeduction: 0,
            afpInsuranceDeduction: 0,
            afpCommissionDeduction: 0,
            totalPensionDeduction: 0,
            incomeTax5thCategory: 0,
            tardinessDeduction: 0,
            absenceDeduction: 0,
            advancesDeduction: 0,
            valesDeduction: 0,
            otherDeductions: 0,
            totalDeductions: 0,
            netSalary: 0,
            essaludContribution: 0,
            epsContribution: 0,
            sctrContribution: 0,
            vidaLeyContribution: 0,
            daysWorked: 0,
            daysUnworked: 0,
            daysSubsidized: 0,
            normalHoursInt: 0,
            normalMinutesInt: 0,
            periodsIncluded: []
          });
        }

        const item = consolidatedMap.get(empId);
        item.periodsIncluded.push(period.periodCode);
        item.basicSalary = Math.round((item.basicSalary + (det.basicSalary || 0)) * 100) / 100;
        item.familyAllowance = Math.round((item.familyAllowance + (det.familyAllowance || 0)) * 100) / 100;
        item.overtimeHours25 = Math.round((item.overtimeHours25 + (det.overtimeHours25 || 0)) * 100) / 100;
        item.overtimeAmount25 = Math.round((item.overtimeAmount25 + (det.overtimeAmount25 || 0)) * 100) / 100;
        item.overtimeHours35 = Math.round((item.overtimeHours35 + (det.overtimeHours35 || 0)) * 100) / 100;
        item.overtimeAmount35 = Math.round((item.overtimeAmount35 + (det.overtimeAmount35 || 0)) * 100) / 100;
        item.bonuses = Math.round((item.bonuses + (Number(det.bonuses) || 0)) * 100) / 100;
        item.commissions = Math.round((item.commissions + (Number((det as any).commissions) || 0)) * 100) / 100;
        item.mobilityAllowance = Math.round((item.mobilityAllowance + (Number((det as any).mobilityAllowance) || 0)) * 100) / 100;
        item.agrarianBeta = Math.round((item.agrarianBeta + (Number((det as any).agrarianBeta) || 0)) * 100) / 100;
        item.agrarianBenefits = Math.round((item.agrarianBenefits + (Number((det as any).agrarianBenefits) || 0)) * 100) / 100;
        item.nonRemunerativeTotal = Math.round((item.nonRemunerativeTotal + (Number((det as any).nonRemunerativeTotal) || 0)) * 100) / 100;
        item.grossSalary = Math.round((item.grossSalary + (det.grossSalary || 0)) * 100) / 100;

        item.onpDeduction = Math.round((item.onpDeduction + (det.onpDeduction || 0)) * 100) / 100;
        item.afpFundDeduction = Math.round((item.afpFundDeduction + (det.afpFundDeduction || 0)) * 100) / 100;
        item.afpInsuranceDeduction = Math.round((item.afpInsuranceDeduction + (det.afpInsuranceDeduction || 0)) * 100) / 100;
        item.afpCommissionDeduction = Math.round((item.afpCommissionDeduction + (det.afpCommissionDeduction || 0)) * 100) / 100;
        item.totalPensionDeduction = Math.round((item.totalPensionDeduction + (det.totalPensionDeduction || 0)) * 100) / 100;
        item.incomeTax5thCategory = Math.round((item.incomeTax5thCategory + (det.incomeTax5thCategory || 0)) * 100) / 100;
        item.tardinessDeduction = Math.round((item.tardinessDeduction + (det.tardinessDeduction || 0)) * 100) / 100;
        item.absenceDeduction = Math.round((item.absenceDeduction + (det.absenceDeduction || 0)) * 100) / 100;
        item.advancesDeduction = Math.round((item.advancesDeduction + (Number((det as any).advancesDeduction) || 0)) * 100) / 100;
        item.valesDeduction = Math.round((item.valesDeduction + (Number((det as any).valesDeduction) || 0)) * 100) / 100;
        item.otherDeductions = Math.round((item.otherDeductions + (Number((det as any).otherDeductions) || 0)) * 100) / 100;
        item.totalDeductions = Math.round((item.totalDeductions + (det.totalDeductions || 0)) * 100) / 100;
        item.netSalary = Math.round((item.netSalary + (det.netSalary || 0)) * 100) / 100;
        item.essaludContribution = Math.round((item.essaludContribution + (det.essaludContribution || 0)) * 100) / 100;
        item.epsContribution = Math.round((item.epsContribution + (Number((det as any).epsContribution) || 0)) * 100) / 100;
        item.sctrContribution = Math.round((item.sctrContribution + (Number((det as any).sctrContribution) || 0)) * 100) / 100;
        item.vidaLeyContribution = Math.round((item.vidaLeyContribution + (Number((det as any).vidaLeyContribution) || 0)) * 100) / 100;

        item.daysWorked += (det.daysWorked ?? 15);
        item.daysUnworked += (det.daysUnworked || 0);
        item.daysSubsidized += ((det as any).daysSubsidized || 0);

        let h = (det.daysWorked ?? 15) * 8;
        let m = 0;
        if (det.normalHours && typeof det.normalHours === 'string' && det.normalHours.includes(':')) {
          const parts = det.normalHours.split(':');
          const parsedH = parseInt(parts[0], 10);
          const parsedM = parseInt(parts[1], 10);
          if (!Number.isNaN(parsedH)) h = parsedH;
          if (!Number.isNaN(parsedM)) m = parsedM;
        }
        item.normalHoursInt += h;
        item.normalMinutesInt += m;
      }
    }

    const data = Array.from(consolidatedMap.values()).map(item => {
      const extraH = Math.floor(item.normalMinutesInt / 60);
      item.normalHoursInt += extraH;
      item.normalMinutesInt = item.normalMinutesInt % 60;
      item.normalHours = `${item.normalHoursInt}:${String(item.normalMinutesInt).padStart(2, '0')}`;
      item.insurableRemuneration = Math.max(0, Math.round((item.grossSalary - item.nonRemunerativeTotal - item.tardinessDeduction - item.absenceDeduction) * 100) / 100);
      return item;
    });

    res.json({
      success: true,
      data,
      periodsCount: periods.length,
      periods: periods.map(p => p.periodCode)
    });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al consolidar planilla mensual para PLAME: ' + error.message });
  }
});

// PUT /api/v1/tenant/payroll/details/:id (Actualizar / Agregar conceptos remunerativos y de descuento)
router.put('/payroll/details/:id', requireModuleAccess('payroll', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;
    const body = req.body || {};

    const [existing, settings] = await Promise.all([
      prisma.payrollDetail.findUnique({
        where: { id },
        include: { employee: true, payrollPeriod: true },
      }),
      getEffectiveTenantSettings(tenantId),
    ]);

    if (!existing || existing.employee.tenantId !== tenantId) {
      res.status(404).json({ success: false, message: 'Boleta de pago no encontrada.' });
      return;
    }

    const emp = existing.employee;
    const isQuincenal = existing.payrollPeriod.periodCode.includes('-Q');
    const RMV = Number(settings.rmv) || 1230.0;
    const PENSION_RATES = getPensionRatesDecimalMap(settings);

    // 1. Ingresos (Remunerativos vs No Remunerativos)
    const basicSalary = typeof body.basicSalary === 'number' ? Math.max(0, Math.round(body.basicSalary * 100) / 100) : existing.basicSalary;
    const familyAllowance = typeof body.familyAllowance === 'number' ? Math.max(0, Math.round(body.familyAllowance * 100) / 100) : existing.familyAllowance;
    const overtimeHours25 = typeof body.overtimeHours25 === 'number' ? Math.max(0, body.overtimeHours25) : (existing.overtimeHours25 || 0);
    const overtimeAmount25 = typeof body.overtimeAmount25 === 'number' ? Math.max(0, Math.round(body.overtimeAmount25 * 100) / 100) : (existing.overtimeAmount25 || 0);
    const overtimeHours35 = typeof body.overtimeHours35 === 'number' ? Math.max(0, body.overtimeHours35) : (existing.overtimeHours35 || 0);
    const overtimeAmount35 = typeof body.overtimeAmount35 === 'number' ? Math.max(0, Math.round(body.overtimeAmount35 * 100) / 100) : (existing.overtimeAmount35 || 0);
    const bonuses = typeof body.bonuses === 'number' ? Math.max(0, Math.round(body.bonuses * 100) / 100) : (existing.bonuses || 0);
    const commissions = typeof body.commissions === 'number' ? Math.max(0, Math.round(body.commissions * 100) / 100) : ((existing as any).commissions || 0);
    const mobilityAllowance = typeof body.mobilityAllowance === 'number' ? Math.max(0, Math.round(body.mobilityAllowance * 100) / 100) : ((existing as any).mobilityAllowance || 0);
    const agrarianBeta = typeof body.agrarianBeta === 'number' ? Math.max(0, Math.round(body.agrarianBeta * 100) / 100) : ((existing as any).agrarianBeta || 0);
    const agrarianBenefits = typeof body.agrarianBenefits === 'number' ? Math.max(0, Math.round(body.agrarianBenefits * 100) / 100) : ((existing as any).agrarianBenefits || 0);

    const existingKnownIncome =
      (existing.basicSalary || 0) +
      (existing.familyAllowance || 0) +
      (existing.overtimeAmount25 || 0) +
      (existing.overtimeAmount35 || 0) +
      (existing.bonuses || 0) +
      ((existing as any).commissions || 0) +
      ((existing as any).nonRemunerativeTotal || 0);
    const existingNightPay = Math.max(0, Math.round(((existing.grossSalary || 0) - existingKnownIncome) * 100) / 100);
    const nightPay = typeof body.nightPay === 'number' ? Math.max(0, Math.round(body.nightPay * 100) / 100) : existingNightPay;

    const nonRemunerativeTotal = Math.round((mobilityAllowance + agrarianBeta + agrarianBenefits) * 100) / 100;
    const remunerativeGross = Math.round((basicSalary + familyAllowance + overtimeAmount25 + overtimeAmount35 + nightPay + bonuses + commissions) * 100) / 100;
    const grossSalary = Math.round((remunerativeGross + nonRemunerativeTotal) * 100) / 100;

    // 2. Descuentos laborales
    const daysUnworked = typeof body.daysUnworked === 'number' ? Math.max(0, body.daysUnworked) : (existing.daysUnworked || 0);
    const absenceDeduction = typeof body.absenceDeduction === 'number' ? Math.max(0, Math.round(body.absenceDeduction * 100) / 100) : (existing.absenceDeduction || 0);
    const tardinessMinutes = typeof body.tardinessMinutes === 'number' ? Math.max(0, body.tardinessMinutes) : (existing.tardinessMinutes || 0);
    const tardinessDeduction = typeof body.tardinessDeduction === 'number' ? Math.max(0, Math.round(body.tardinessDeduction * 100) / 100) : (existing.tardinessDeduction || 0);
    const advancesDeduction = typeof body.advancesDeduction === 'number' ? Math.max(0, Math.round(body.advancesDeduction * 100) / 100) : (existing.advancesDeduction || 0);
    const valesDeduction = typeof body.valesDeduction === 'number' ? Math.max(0, Math.round(body.valesDeduction * 100) / 100) : (existing.valesDeduction || 0);
    const otherDeductions = typeof body.otherDeductions === 'number' ? Math.max(0, Math.round(body.otherDeductions * 100) / 100) : (existing.otherDeductions || 0);
    const incomeTax5thCategory = typeof body.incomeTax5thCategory === 'number' ? Math.max(0, Math.round(body.incomeTax5thCategory * 100) / 100) : (existing.incomeTax5thCategory || 0);

    // 3. Aportes Previsionales del Trabajador (ONP / AFP) solo sobre base remunerativa afecta
    const pensionBase = Math.max(0, Math.round((remunerativeGross - absenceDeduction - tardinessDeduction) * 100) / 100);
    const pRates = PENSION_RATES[emp.pensionSystem] || PENSION_RATES.ONP;
    let onpDed = 0;
    let afpFund = 0;
    let afpSec = 0;
    let afpCom = 0;

    if (emp.pensionSystem === 'ONP') {
      onpDed = Math.round(pensionBase * pRates.fondo * 100) / 100;
    } else {
      afpFund = Math.round(pensionBase * pRates.fondo * 100) / 100;
      afpSec = Math.round(pensionBase * pRates.seguro * 100) / 100;
      afpCom = emp.afpCommissionType === 'FLUJO' ? Math.round(pensionBase * pRates.comision * 100) / 100 : 0;
    }
    const totalPensionDeduction = Math.round((onpDed + afpFund + afpSec + afpCom) * 100) / 100;

    // Total Descuentos al Trabajador
    const totalDeductions = Math.round((totalPensionDeduction + incomeTax5thCategory + absenceDeduction + tardinessDeduction + advancesDeduction + valesDeduction + otherDeductions) * 100) / 100;
    const netSalary = Math.max(0, Math.round((grossSalary - totalDeductions) * 100) / 100);

    // 4. Aportaciones del Empleador (EsSalud / EPS / Agrario / SCTR / Vida Ley)
    const empRegime = String(emp.regime || settings.regime || 'DL_728').toUpperCase();
    const isAgrarian = empRegime === 'AGRARIO_LEY_31110' || empRegime.includes('AGRAR');
    const minHealthBase = isQuincenal ? (RMV / 2) : RMV;
    const {
      essaludContribution,
      epsContribution,
      sctrContribution,
      vidaLeyContribution,
    } = computeEmployerContributions({
      emp,
      settings,
      computableBase: pensionBase,
      minHealthBase,
      isAgrarian,
    });

    const updated = await prisma.payrollDetail.update({
      where: { id },
      data: {
        basicSalary,
        familyAllowance,
        overtimeHours25,
        overtimeAmount25,
        overtimeHours35,
        overtimeAmount35,
        bonuses,
        commissions,
        mobilityAllowance,
        agrarianBeta,
        agrarianBenefits,
        nonRemunerativeTotal,
        grossSalary,
        daysUnworked,
        absenceDeduction,
        tardinessMinutes,
        tardinessDeduction,
        advancesDeduction,
        valesDeduction,
        otherDeductions,
        incomeTax5thCategory,
        onpDeduction: onpDed,
        afpFundDeduction: afpFund,
        afpInsuranceDeduction: afpSec,
        afpCommissionDeduction: afpCom,
        totalPensionDeduction,
        totalDeductions,
        netSalary,
        essaludContribution,
        epsContribution,
        sctrContribution,
        vidaLeyContribution,
      },
      include: {
        employee: true,
        payrollPeriod: true,
      },
    });

    // Cruce relacional: si se incluyeron adelantos/vales en la edición manual, amortizar los pendientes en PostgreSQL
    if (advancesDeduction > 0) {
      await prisma.salaryAdvance.updateMany({
        where: { tenantId, employeeId: emp.id, status: 'PENDING' },
        data: { status: 'DEDUCTED', deductedInPeriodId: existing.payrollPeriodId, payrollDetailId: updated.id },
      }).catch(() => {});
    }
    if (valesDeduction > 0) {
      await prisma.vale.updateMany({
        where: { tenantId, employeeId: emp.id, status: 'PENDING', hasEmployee: true, isDeductibleFromLiquidation: true },
        data: { status: 'DEDUCTED', deductedInPeriodId: existing.payrollPeriodId, payrollDetailId: updated.id },
      }).catch(() => {});
    }

    // Actualizar totales consolidados del periodo (campo correcto: totalEssaludEmployer)
    const allDetails = await prisma.payrollDetail.findMany({
      where: { payrollPeriodId: existing.payrollPeriodId },
    });
    const periodGross = allDetails.reduce((s, d) => s + (d.grossSalary || 0), 0);
    const periodDeductions = allDetails.reduce((s, d) => s + (d.totalDeductions || 0), 0);
    const periodNet = allDetails.reduce((s, d) => s + (d.netSalary || 0), 0);
    const periodEssalud = allDetails.reduce((s, d) => s + (d.essaludContribution || 0), 0);

    await prisma.payrollPeriod.update({
      where: { id: existing.payrollPeriodId },
      data: {
        totalGrossSalary: Math.round(periodGross * 100) / 100,
        totalDeductions: Math.round(periodDeductions * 100) / 100,
        totalNetSalary: Math.round(periodNet * 100) / 100,
        totalEssaludEmployer: Math.round(periodEssalud * 100) / 100,
      },
    });

    res.json({
      success: true,
      message: 'Conceptos de planilla actualizados y recalculados exitosamente.',
      data: updated,
    });
  } catch (error: any) {
    console.error('Error al actualizar conceptos de boleta:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al actualizar conceptos.' });
  }
});

// ==========================================
// 3.1. NOTIFICACIÓN Y DESPACHO DE BOLETAS (CORREO Y WHATSAPP)
// ==========================================

// POST /api/v1/tenant/payroll/periods/:id/send-bulk (Envío masivo por periodo)
router.post('/payroll/periods/:id/send-bulk', requireModuleAccess('payslips', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;
    const { channel, employeeIds } = req.body;

    if (!channel || !['EMAIL', 'WHATSAPP', 'BOTH'].includes(channel)) {
      res.status(400).json({ success: false, message: 'Canal inválido. Debe ser EMAIL, WHATSAPP o BOTH.' });
      return;
    }

    const result = await notificationService.processBulkDispatch(
      tenantId,
      id,
      channel,
      employeeIds
    );

    res.json({
      success: true,
      message: `Despacho procesado para el periodo ${result.periodCode}.`,
      data: result,
    });
  } catch (error: any) {
    console.error('Error en despacho masivo de boletas:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al procesar despacho masivo.' });
  }
});

// POST /api/v1/tenant/payroll/details/:id/send-email (Envío individual por correo)
router.post('/payroll/details/:id/send-email', requireModuleAccess('payslips', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;

    const detail = await prisma.payrollDetail.findUnique({
      where: { id },
      include: {
        employee: true,
        payrollPeriod: true,
      },
    });

    if (!detail || detail.employee.tenantId !== tenantId) {
      res.status(404).json({ success: false, message: 'Boleta de pago no encontrada.' });
      return;
    }

    const tenant = await prisma.tenant.findUnique({
      where: { id: tenantId },
      select: { businessName: true, ruc: true },
    });

    const email = detail.employee.email?.trim();
    if (!email || !email.includes('@')) {
      res.status(400).json({ success: false, message: 'El colaborador no cuenta con un correo electrónico válido registrado.' });
      return;
    }

    const sendRes = await notificationService.sendSingleEmail(
      email,
      detail.employee.fullName,
      detail.payrollPeriod.periodCode,
      detail.grossSalary,
      detail.totalDeductions,
      detail.netSalary,
      tenant?.businessName || 'PÍO RICO',
      tenant?.ruc || '20100000001'
    );

    if (sendRes.status === 'FAILED') {
      res.status(500).json({ success: false, message: sendRes.error || 'Error al conectar con el servidor SMTP.' });
      return;
    }

    res.json({
      success: true,
      message: sendRes.status === 'SENT' ? 'Boleta enviada correctamente al correo.' : 'Boleta simulada (servidor SMTP no configurado).',
      data: sendRes,
    });
  } catch (error: any) {
    console.error('Error enviando boleta individual por correo:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al enviar correo.' });
  }
});

// GET /api/v1/tenant/payroll/details/:id/whatsapp-link (Generación de enlace directo WhatsApp)
router.get('/payroll/details/:id/whatsapp-link', requireModuleAccess('payslips', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;

    const detail = await prisma.payrollDetail.findUnique({
      where: { id },
      include: {
        employee: true,
        payrollPeriod: true,
      },
    });

    if (!detail || detail.employee.tenantId !== tenantId) {
      res.status(404).json({ success: false, message: 'Boleta de pago no encontrada.' });
      return;
    }

    const tenant = await prisma.tenant.findUnique({
      where: { id: tenantId },
      select: { businessName: true },
    });

    const rawPhone = detail.employee.phone?.trim();
    const formattedPhone = notificationService.formatWhatsAppPhone(rawPhone);

    if (!formattedPhone) {
      res.status(400).json({ success: false, message: 'El colaborador no cuenta con un teléfono celular válido registrado.' });
      return;
    }

    const whatsappUrl = notificationService.generateWhatsAppLink(
      formattedPhone,
      detail.employee.fullName,
      detail.payrollPeriod.periodCode,
      detail.netSalary,
      tenant?.businessName || 'PÍO RICO'
    );

    res.json({
      success: true,
      data: {
        phone: formattedPhone,
        whatsappUrl,
        employeeName: detail.employee.fullName,
        periodCode: detail.payrollPeriod.periodCode,
      },
    });
  } catch (error: any) {
    console.error('Error generando link de WhatsApp:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al generar enlace de WhatsApp.' });
  }
});

// ==========================================
// 3.2. CONFORMIDAD DIGITAL Y ACUSE SUNAFIL (D.S. N° 009-2011-TR / LEY N° 27269)
// ==========================================

// POST /api/v1/tenant/payroll/details/:id/acknowledge
router.post('/payroll/details/:id/acknowledge', requireModuleAccess('payslips', 'OWN'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;
    const { status, comment } = req.body; // status: 'SIGNED' | 'OBSERVED'

    const detail = await prisma.payrollDetail.findUnique({
      where: { id },
      include: {
        employee: true,
        payrollPeriod: true,
      },
    });

    if (!detail || detail.employee.tenantId !== tenantId) {
      res.status(404).json({ success: false, message: 'Boleta de pago no encontrada.' });
      return;
    }

    const level = (req as any).modulePermissionLevel;
    if (level === 'OWN' && req.user?.employeeId && detail.employeeId !== req.user.employeeId) {
      res.status(403).json({ success: false, message: 'Solo puedes firmar tus propias boletas de pago.' });
      return;
    }

    const clientIp = (req.headers['x-forwarded-for'] as string) || req.socket.remoteAddress || '127.0.0.1';
    const cleanIp = clientIp.split(',')[0].trim();
    const now = new Date();
    
    // Generar hash digital SHA-256 (validez legal e inalterabilidad según Ley 27269)
    const rawData = `${detail.id}|${detail.employee.documentNumber}|${detail.payrollPeriod.periodCode}|${detail.netSalary}|${now.toISOString()}|${cleanIp}`;
    const signatureHash = crypto.createHash('sha256').update(rawData).digest('hex');

    // Sanitizar comentario para garantizar tipo String en Prisma
    const sanitizedComment: string = (typeof comment === 'string' && comment.trim().length > 0)
      ? comment.trim()
      : (status === 'OBSERVED' ? 'Observada por el trabajador' : 'Conformidad digital registrada sin observaciones');

    const updated = await (prisma.payrollDetail as any).update({
      where: { id },
      data: {
        signatureStatus: status === 'OBSERVED' ? 'OBSERVED' : 'SIGNED',
        signedAt: now,
        signatureIp: cleanIp,
        signatureHash,
        signatureComment: sanitizedComment,
      },
      include: {
        employee: true,
        payrollPeriod: true,
      },
    });

    res.json({
      success: true,
      message: status === 'OBSERVED' ? 'Observación de boleta registrada.' : 'Conformidad digital y acuse de boleta firmado exitosamente.',
      data: updated,
    });
  } catch (error: any) {
    console.error('Error al registrar acuse de recibo de boleta:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al registrar firma digital.' });
  }
});

// ==========================================
// 4. CONTROL DE ASISTENCIA Y BIOMETRÍA (WORKERA / PUSH ADMS)
// ==========================================
router.get('/attendance', requireModuleAccess('attendance', 'OWN'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const level = (req as any).modulePermissionLevel;
    const attendanceWhere: any = { tenantId };
    if (level === 'OWN') {
      if (!req.user?.employeeId) {
        res.json({ success: true, data: { records: [], metrics: { totalRecords: 0, devicesConnected: 1, deviceLabel: 'Portal Colaborador', deviceLocation: 'Autoservicio', punctualityRate: 100, totalLateCount: 0, overtimeHours: 0, workeraConnected: false, workeraCompanyId: 'piorico', workeraLastSync: null } } });
        return;
      }
      attendanceWhere.employeeId = req.user.employeeId;
    }

    const tenant = await (prisma.tenant as any).findUnique({
      where: { id: tenantId },
      select: {
        id: true,
        ruc: true,
        businessName: true,
        tradeName: true,
        workeraToken: true,
        workeraCompanyId: true,
        workeraLastSync: true,
      }
    });

    const fromParam = typeof req.query.from === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(req.query.from.trim()) ? req.query.from.trim() : '';
    const toParam = typeof req.query.to === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(req.query.to.trim()) ? req.query.to.trim() : '';
    if (fromParam || toParam) {
      attendanceWhere.date = {
        ...(fromParam ? { gte: new Date(`${fromParam}T00:00:00.000Z`) } : {}),
        ...(toParam ? { lte: new Date(`${toParam}T23:59:59.999Z`) } : {}),
      };
    }

    const [attendances, shifts, allEmpShifts] = await Promise.all([
      prisma.attendanceRecord.findMany({
        where: attendanceWhere,
        include: {
          employee: {
            select: {
              id: true,
              fullName: true,
              documentType: true,
              documentNumber: true,
              position: true,
              department: true,
              status: true,
            }
          },
          shift: {
            select: {
              id: true,
              code: true,
              name: true,
              startTime: true,
              endTime: true,
              breakMinutes: true,
              graceMinutes: true,
            }
          }
        },
        orderBy: { date: 'desc' },
        take: fromParam || toParam ? 10000 : 2000,
      }),
      ensureAndGetShifts(tenantId),
      prisma.employeeShift.findMany({
        where: { tenantId },
        orderBy: { createdAt: 'desc' },
      }),
    ]);

    const enrichedAttendances = attendances.map((a) => {
      const catalogShift = a.shiftId ? shifts.find((s) => s.id === a.shiftId) : null;
      let resolvedShift = catalogShift
        ? {
            id: catalogShift.id,
            code: catalogShift.code,
            name: catalogShift.name,
            startTime: catalogShift.startTime,
            endTime: catalogShift.endTime,
            isSplitShift: Boolean(catalogShift.isSplitShift),
            startTime2: catalogShift.startTime2,
            endTime2: catalogShift.endTime2,
            hours: catalogShift.hours || `${catalogShift.startTime} - ${catalogShift.endTime}`,
          }
        : a.shift
          ? {
              id: a.shift.id,
              code: a.shift.code,
              name: a.shift.name,
              startTime: a.shift.startTime,
              endTime: a.shift.endTime,
              hours: `${a.shift.startTime} - ${a.shift.endTime}`,
            }
          : null;

      if (!resolvedShift && a.date) {
        const ymd = a.date.toISOString().slice(0, 10);
        const dow = a.date.getUTCDay();
        const empAssigns = allEmpShifts.filter((s) => s.employeeId === a.employeeId);
        const exact = empAssigns.find((s) => s.specificDate && s.specificDate.toISOString().slice(0, 10) === ymd);
        const tpl = empAssigns.find((s) => !s.specificDate && s.dayOfWeek === dow) || empAssigns.find((s) => !s.specificDate);
        const picked = exact || tpl;
        const sh = picked ? shifts.find((s) => s.id === picked.shiftId) : shifts[0];
        if (sh) {
          resolvedShift = {
            id: sh.id,
            code: sh.code,
            name: sh.name,
            startTime: sh.startTime,
            endTime: sh.endTime,
            hours: sh.hours || `${sh.startTime} - ${sh.endTime}`,
          };
        }
      }

      return {
        ...a,
        shift: resolvedShift,
      };
    });

    // Calcular métricas analíticas
    const totalRecords = attendances.length;
    const lateRecords = attendances.filter(a => a.lateMinutes > 0).length;
    const absentRecords = attendances.filter(a => a.status === 'ABSENT').length;
    const earlyLeaveRecords = attendances.filter(a => (a.earlyLeaveMinutes || 0) > 0).length;
    const punctualityRate = totalRecords > 0
      ? Math.round(((totalRecords - lateRecords - absentRecords) / totalRecords) * 100)
      : 100;
    const totalOvertimeHours = attendances.reduce((acc, curr) => acc + (curr.overtimeHours || 0), 0);
    const totalHolidayOvertimeHours = attendances.reduce((acc, curr) => acc + (curr.holidayOvertimeHours || 0), 0);
    const totalEarlyLeaveMinutes = attendances.reduce((acc, curr) => acc + (curr.earlyLeaveMinutes || 0), 0);
    const totalEffectiveHours = attendances.reduce((acc, curr) => acc + (curr.effectiveHours || 0), 0);

    // Determinar terminales activas y etiquetas según registros de hoy
    const recordedDevices = Array.from(new Set(
      attendances
        .map(a => a.deviceSource)
        .filter((d): d is string => Boolean(d && d.trim()))
    )).map(d => {
      if (d === 'KIOSKO_TABLET_PIORICO' || d === 'KIOSKO_TABLET' || d === 'KIOSKO_TABLET_OFFLINE') {
        return 'Kiosko Tablet (Biométrica Facial)';
      }
      if (d === 'MANUAL_RRHH') {
        return 'Marcación Manual (RRHH)';
      }
      if (d.includes('ZKTeco') || d.includes('BioTime') || d === 'HUELLERO_ZKTECO') {
        return 'Kiosko Tablet (Biométrica Facial)';
      }
      return d;
    });

    const activeDevicesList = recordedDevices.length > 0
      ? recordedDevices
      : ['Kiosko Tablet (Biométrica Facial)'];
    const deviceLabel = activeDevicesList[0];
    const devicesConnected = activeDevicesList.length;

    res.json({
      success: true,
      data: {
        tenant: {
          id: tenant?.id || tenantId,
          ruc: tenant?.ruc || '',
          businessName: tenant?.businessName || '',
          tradeName: tenant?.tradeName || null,
        },
        retentionPolicyYears: 5,
        records: enrichedAttendances,
        metrics: {
          totalRecords,
          devicesConnected,
          deviceLabel,
          deviceLocation: 'Sede Principal - Pío Rico',
          punctualityRate,
          totalLateCount: lateRecords,
          totalAbsentCount: absentRecords,
          totalEarlyLeaveCount: earlyLeaveRecords,
          totalEarlyLeaveMinutes,
          overtimeHours: parseFloat(totalOvertimeHours.toFixed(2)),
          holidayOvertimeHours: parseFloat(totalHolidayOvertimeHours.toFixed(2)),
          effectiveHours: parseFloat(totalEffectiveHours.toFixed(2)),
          workeraConnected: Boolean(tenant?.workeraToken),
          workeraCompanyId: tenant?.workeraCompanyId || 'piorico',
          workeraLastSync: tenant?.workeraLastSync || null,
        }
      }
    });
  } catch (error: any) {
    console.error('Error al listar marcaciones:', error);
    res.status(500).json({ success: false, message: 'Error al listar marcaciones.' });
  }
});

// GET /api/v1/tenant/attendance/shifts (Turnos Oficiales y Rol de Descanso Semanal Rotativo - PostgreSQL)
router.get('/attendance/shifts', requireModuleAccess('attendance', 'OWN'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const employees = await prisma.employee.findMany({
      where: { tenantId, status: 'ACTIVE' },
      select: { id: true, fullName: true, documentNumber: true, position: true, department: true },
      orderBy: { fullName: 'asc' },
    });

    const shifts = await ensureAndGetShifts(tenantId);
    const dbAssignments = await prisma.employeeShift.findMany({
      where: { tenantId },
      orderBy: { createdAt: 'desc' },
    });

    const defaultRestDays = ['Domingo', 'Lunes', 'Martes', 'Miércoles', 'Jueves', 'Viernes', 'Sábado'];
    const roster = [];

    for (let idx = 0; idx < employees.length; idx++) {
      const emp = employees[idx];
      let assign = dbAssignments.find((a) => a.employeeId === emp.id);
      if (!assign || !shifts.some((s) => s.id === assign!.shiftId)) {
        const defaultShift = shifts[idx % shifts.length] || shifts[0];
        const defaultRest = defaultRestDays[idx % defaultRestDays.length];
        assign = await assignEmployeeShiftInDb(tenantId, emp.id, defaultShift.id, defaultRest);
      }
      const shiftObj = shifts.find((s) => s.id === assign!.shiftId) || shifts[0];
      const restDay = defaultRestDays[assign!.dayOfWeek ?? 0] || 'Domingo';
      roster.push({
        employee: emp,
        shift: shiftObj,
        restDay,
        rotationCycle: 'SEMANAL',
      });
    }

    res.json({
      success: true,
      data: {
        shifts,
        restDays: VALID_REST_DAYS,
        roster,
      },
    });
  } catch (error: any) {
    console.error('Error al obtener rol de turnos:', error);
    res.status(500).json({ success: false, message: 'Error al consultar rol de turnos rotativos.' });
  }
});

// POST /api/v1/tenant/attendance/shifts/save (Crear o Actualizar Turno de Trabajo en PostgreSQL)
router.post('/attendance/shifts/save', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const {
      id,
      code,
      name,
      startTime = '08:00',
      endTime = '16:00',
      isSplitShift = false,
      startTime2 = '',
      endTime2 = '',
      toleranceMinutes = 15,
      breakMinutes = 45,
    } = req.body;

    if (!name || !code) {
      res.status(400).json({ success: false, message: 'Nombre del turno y código son obligatorios.' });
      return;
    }

    if (isSplitShift && (!startTime2 || !endTime2)) {
      res.status(400).json({ success: false, message: 'En Turno Partido debes ingresar inicio y fin del 2do bloque.' });
      return;
    }

    const cleanCode = code.trim().toUpperCase();
    const cleanName = name.trim();
    const finalBreak = isSplitShift ? Number(req.body?.breakMinutes ?? 0) : Number(breakMinutes);

    if (id) {
      const existing = await prisma.shift.findFirst({ where: { id, tenantId } });
      if (existing) {
        const updated = await prisma.shift.update({
          where: { id },
          data: {
            code: cleanCode,
            name: cleanName,
            startTime,
            endTime,
            graceMinutes: Number(toleranceMinutes),
            breakMinutes: finalBreak,
            isActive: true,
          },
        });
        await saveShiftSplitMeta(
          tenantId,
          updated.id,
          isSplitShift ? { isSplitShift: true, startTime2, endTime2 } : null
        );
        const all = await ensureAndGetShifts(tenantId);
        res.json({
          success: true,
          message: 'Configuración del turno actualizada correctamente en base de datos.',
          data: all.find((s) => s.id === updated.id) || updated,
        });
        return;
      }
    }

    const created = await prisma.shift.upsert({
      where: { tenantId_code: { tenantId, code: cleanCode } },
      create: {
        tenantId,
        code: cleanCode,
        name: cleanName,
        startTime,
        endTime,
        graceMinutes: Number(toleranceMinutes),
        breakMinutes: finalBreak,
        isActive: true,
      },
      update: {
        name: cleanName,
        startTime,
        endTime,
        graceMinutes: Number(toleranceMinutes),
        breakMinutes: finalBreak,
        isActive: true,
      },
    });
    await saveShiftSplitMeta(
      tenantId,
      created.id,
      isSplitShift ? { isSplitShift: true, startTime2, endTime2 } : null
    );
    const all = await ensureAndGetShifts(tenantId);
    res.json({
      success: true,
      message: 'Turno registrado exitosamente en base de datos.',
      data: all.find((s) => s.id === created.id) || created,
    });
  } catch (error: any) {
    console.error('Error al guardar turno:', error);
    res.status(500).json({ success: false, message: 'Error al guardar la configuración del turno.' });
  }
});

// DELETE /api/v1/tenant/attendance/shifts/:id (Eliminar Turno de Trabajo en PostgreSQL)
router.delete('/attendance/shifts/:id', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { id } = req.params;
    const shifts = await ensureAndGetShifts(tenantId);

    if (shifts.length <= 1) {
      res.status(400).json({ success: false, message: 'No se puede eliminar el único turno existente de la empresa.' });
      return;
    }

    const target = shifts.find((s) => s.id === id);
    if (!target) {
      res.status(404).json({ success: false, message: 'Turno no encontrado.' });
      return;
    }

    const fallbackShift = shifts.find((s) => s.id !== id) || shifts[0];
    await prisma.employeeShift.updateMany({
      where: { tenantId, shiftId: id },
      data: { shiftId: fallbackShift.id },
    });

    await prisma.shift.delete({ where: { id } });
    await saveShiftSplitMeta(tenantId, id, null).catch(() => {});

    res.json({ success: true, message: 'Turno eliminado correctamente.' });
  } catch (error: any) {
    console.error('Error al eliminar turno:', error);
    res.status(500).json({ success: false, message: 'Error al eliminar el turno.' });
  }
});

// POST /api/v1/tenant/attendance/shifts/reset (Restablecer Turnos Legales Estándar en PostgreSQL)
router.post('/attendance/shifts/reset', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    await prisma.shift.deleteMany({
      where: { tenantId, code: { notIn: ['TM', 'TT', 'TN'] } },
    });
    await prisma.shift.deleteMany({
      where: { tenantId },
    });
    const restored = await ensureAndGetShifts(tenantId);

    res.json({
      success: true,
      message: 'Turnos restablecidos a los estándares oficiales de ley (D.S. 007-2002-TR).',
      data: restored,
    });
  } catch (error: any) {
    console.error('Error al restablecer turnos:', error);
    res.status(500).json({ success: false, message: 'Error al restablecer los turnos.' });
  }
});

// POST /api/v1/tenant/attendance/shifts/assign (Asignar Turno y Día de Descanso Rotativo en PostgreSQL)
router.post('/attendance/shifts/assign', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { employeeId, shiftId, restDay, rotationCycle = 'SEMANAL' } = req.body;
    if (!employeeId || !shiftId || !restDay) {
      res.status(400).json({ success: false, message: 'employeeId, shiftId y restDay son obligatorios.' });
      return;
    }

    const emp = await prisma.employee.findFirst({ where: { id: employeeId, tenantId } });
    if (!emp) {
      res.status(404).json({ success: false, message: 'Colaborador no encontrado.' });
      return;
    }

    const assigned = await assignEmployeeShiftInDb(tenantId, employeeId, shiftId, restDay);

    res.json({
      success: true,
      message: 'Turno y día de descanso rotativo asignados correctamente en base de datos.',
      data: {
        employeeId,
        shiftId: assigned.shiftId,
        restDay,
        rotationCycle,
      },
    });
  } catch (error: any) {
    console.error('Error al asignar turno rotativo:', error);
    res.status(500).json({ success: false, message: 'Error al asignar turno rotativo.' });
  }
});

// Helper: obtener lunes de la semana calendario (Lunes a Domingo) en formato YYYY-MM-DD
function getWeekStartMondayStr(dateInput?: string): string {
  const baseStr = dateInput && /^\d{4}-\d{2}-\d{2}$/.test(dateInput.trim())
    ? dateInput.trim()
    : getLimaDateInfo(new Date()).dateStr;
  const d = new Date(`${baseStr}T00:00:00.000Z`);
  const dow = d.getUTCDay(); // 0=Dom, 1=Lun, ..., 6=Sab
  const offsetToMonday = dow === 0 ? 6 : dow - 1;
  d.setUTCDate(d.getUTCDate() - offsetToMonday);
  return d.toISOString().slice(0, 10);
}

function buildWeekDays(weekStartStr: string): Array<{
  date: string;
  dayOfWeek: number;
  label: string;
  shortLabel: string;
  shortDate: string;
}> {
  const dayLabels = ['Dom', 'Lun', 'Mar', 'Mié', 'Jue', 'Vie', 'Sáb'];
  const fullLabels = ['Domingo', 'Lunes', 'Martes', 'Miércoles', 'Jueves', 'Viernes', 'Sábado'];
  const base = new Date(`${weekStartStr}T00:00:00.000Z`);
  const days = [];
  for (let i = 0; i < 7; i++) {
    const d = new Date(base.getTime());
    d.setUTCDate(base.getUTCDate() + i);
    const date = d.toISOString().slice(0, 10);
    const dow = d.getUTCDay();
    const [, mm, dd] = date.split('-');
    days.push({
      date,
      dayOfWeek: dow,
      label: fullLabels[dow],
      shortLabel: dayLabels[dow],
      shortDate: `${dd}/${mm}`,
    });
  }
  return days;
}

// GET /api/v1/tenant/attendance/weekly-schedule?weekStart=YYYY-MM-DD
router.get('/attendance/weekly-schedule', requireModuleAccess('attendance', 'OWN'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const weekStart = getWeekStartMondayStr(req.query.weekStart as string | undefined);
    const days = buildWeekDays(weekStart);
    const weekEnd = days[days.length - 1]?.date || weekStart;
    const weekUtcDates = days.map((d) => new Date(`${d.date}T00:00:00.000Z`));

    const [employees, shifts, settings, allAssignments] = await Promise.all([
      prisma.employee.findMany({
        where: { tenantId, status: 'ACTIVE' },
        select: { id: true, fullName: true, documentNumber: true, position: true, department: true },
        orderBy: { fullName: 'asc' },
      }),
      ensureAndGetShifts(tenantId),
      getEffectiveTenantSettings(tenantId),
      prisma.employeeShift.findMany({
        where: {
          tenantId,
          OR: [{ specificDate: null }, { specificDate: { in: weekUtcDates } }],
        },
        orderBy: { createdAt: 'desc' },
      }),
    ]);

    const { lunchAllowedMin: breakMinutesDefault } = resolveLunchRules(settings);
    const employeesSchedule = employees.map((emp) => {
      const empRows = allAssignments.filter((a) => a.employeeId === emp.id);
      const templateRows = empRows.filter((a) => !a.specificDate);
      const exactRows = empRows.filter((a) => a.specificDate);

      let totalWorkDays = 0;
      let totalGrossHours = 0;
      let totalNetHours = 0;
      let totalNightHours = 0;

      const dayCells = days.map((d) => {
        const exact = exactRows.find((r) => r.specificDate!.toISOString().slice(0, 10) === d.date);
        let shiftObj = shifts[0];
        let isRestDay = d.dayOfWeek === 0;
        let source: 'SPECIFIC_DATE' | 'WEEKLY_TEMPLATE' | 'DEFAULT' = 'DEFAULT';

        if (exact) {
          shiftObj = shifts.find((s) => s.id === exact.shiftId) || shifts[0];
          isRestDay = Boolean(exact.isRestDay);
          source = 'SPECIFIC_DATE';
        } else if (templateRows.length > 1) {
          const tpl = templateRows.find((r) => r.dayOfWeek === d.dayOfWeek);
          if (tpl) {
            shiftObj = shifts.find((s) => s.id === tpl.shiftId) || shifts[0];
            isRestDay = Boolean(tpl.isRestDay);
            source = 'WEEKLY_TEMPLATE';
          }
        } else if (templateRows.length === 1) {
          const single = templateRows[0];
          shiftObj = shifts.find((s) => s.id === single.shiftId) || shifts[0];
          isRestDay = Boolean(single.isRestDay || single.dayOfWeek === d.dayOfWeek);
          source = 'DEFAULT';
        }

        let netDayHours = 0;
        let grossDayHours = 0;
        let nightDayHours = 0;
        if (!isRestDay && shiftObj) {
          grossDayHours = shiftObj.durationHours || 8;
          const breakHrs = shiftObj.isSplitShift
            ? ((shiftObj.breakMinutes ?? 0) / 60)
            : (grossDayHours >= 6 ? ((shiftObj.breakMinutes ?? breakMinutesDefault) / 60) : 0);
          netDayHours = parseFloat(Math.max(0, grossDayHours - breakHrs).toFixed(2));
          nightDayHours = shiftObj.nightHours || 0;
          totalWorkDays++;
          totalGrossHours += grossDayHours;
          totalNetHours += netDayHours;
          totalNightHours += nightDayHours;
        }

        return {
          date: d.date,
          dayOfWeek: d.dayOfWeek,
          shiftId: isRestDay ? 'DSO' : (shiftObj?.id || shifts[0]?.id || ''),
          shiftCode: isRestDay ? 'DSO' : (shiftObj?.code || ''),
          shiftName: isRestDay ? 'Descanso (DSO)' : (shiftObj?.name || ''),
          hours: isRestDay ? 'Descanso' : (shiftObj?.hours || ''),
          type: isRestDay ? 'DSO' : (shiftObj?.type || 'DIURNO'),
          isRestDay,
          source,
          grossHours: grossDayHours,
          netHours: netDayHours,
          nightHours: nightDayHours,
        };
      });

      const roundedNet = parseFloat(totalNetHours.toFixed(2));
      const roundedGross = parseFloat(totalGrossHours.toFixed(2));
      const roundedNight = parseFloat(totalNightHours.toFixed(2));

      return {
        employee: emp,
        days: dayCells,
        totalWorkDays,
        totalGrossHours: roundedGross,
        totalNetHours: roundedNet,
        totalNightHours: roundedNight,
        overLimit48h: roundedNet > 48,
      };
    });

    res.json({
      success: true,
      data: {
        weekStart,
        weekEnd,
        days,
        shifts,
        employeesSchedule,
      },
    });
  } catch (error: any) {
    console.error('Error al consultar rol semanal:', error);
    res.status(500).json({ success: false, message: 'Error al cargar programación semanal de horarios.' });
  }
});

// POST /api/v1/tenant/attendance/weekly-schedule/save
router.post('/attendance/weekly-schedule/save', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { weekStart: rawWeekStart, mode = 'WEEK_ONLY', entries } = req.body || {};
    if (!Array.isArray(entries) || entries.length === 0) {
      res.status(400).json({ success: false, message: 'Debe enviar la programación de al menos un colaborador.' });
      return;
    }

    const weekStart = getWeekStartMondayStr(rawWeekStart);
    const weekDays = buildWeekDays(weekStart);
    const shifts = await ensureAndGetShifts(tenantId);
    const fallbackShiftId = shifts[0]?.id;
    if (!fallbackShiftId) {
      res.status(400).json({ success: false, message: 'No existen turnos configurados para la empresa.' });
      return;
    }
    const validShiftIds = new Set(shifts.map((s) => s.id));

    const employeeIds = Array.from(new Set(entries.map((e: any) => String(e.employeeId)).filter(Boolean)));
    const weekUtcDates = weekDays.map((d) => new Date(`${d.date}T00:00:00.000Z`));

    const specificRowsToCreate: any[] = [];
    const templateRowsToCreate: any[] = [];

    for (const entry of entries) {
      const empId = String(entry.employeeId || '').trim();
      if (!empId || !Array.isArray(entry.days)) continue;

      for (const dayItem of entry.days) {
        const dateStr = String(dayItem.date || '').trim();
        if (!/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) continue;
        const utcDate = new Date(`${dateStr}T00:00:00.000Z`);
        const dow = typeof dayItem.dayOfWeek === 'number' ? dayItem.dayOfWeek : utcDate.getUTCDay();
        const isRestDay = Boolean(dayItem.isRestDay || dayItem.shiftId === 'DSO' || !dayItem.shiftId);
        const shiftId = !isRestDay && validShiftIds.has(dayItem.shiftId) ? dayItem.shiftId : fallbackShiftId;

        specificRowsToCreate.push({
          tenantId,
          employeeId: empId,
          shiftId,
          dayOfWeek: dow,
          specificDate: utcDate,
          isRestDay,
        });

        if (mode === 'WEEK_AND_TEMPLATE') {
          templateRowsToCreate.push({
            tenantId,
            employeeId: empId,
            shiftId,
            dayOfWeek: dow,
            specificDate: null,
            isRestDay,
          });
        }
      }
    }

    await prisma.$transaction(async (tx) => {
      await tx.employeeShift.deleteMany({
        where: {
          tenantId,
          employeeId: { in: employeeIds },
          specificDate: { in: weekUtcDates },
        },
      });
      if (specificRowsToCreate.length > 0) {
        await tx.employeeShift.createMany({ data: specificRowsToCreate });
      }
      if (mode === 'WEEK_AND_TEMPLATE' && templateRowsToCreate.length > 0) {
        const savedDows = Array.from(new Set(templateRowsToCreate.map((r) => r.dayOfWeek)));
        await tx.employeeShift.deleteMany({
          where: {
            tenantId,
            employeeId: { in: employeeIds },
            specificDate: null,
            dayOfWeek: { in: savedDows },
          },
        });
        await tx.employeeShift.createMany({ data: templateRowsToCreate });
      }
    });

    if (specificRowsToCreate.length > 0) {
      const settings = await getEffectiveTenantSettings(tenantId);
      const lunchRules = resolveLunchRules(settings);
      await syncAttendanceRecordsForScheduleChange(
        tenantId,
        specificRowsToCreate.map((r) => ({
          employeeId: r.employeeId,
          dateStr: r.specificDate.toISOString().slice(0, 10),
          shiftId: r.shiftId,
          isRestDay: r.isRestDay,
        })),
        shifts,
        { graceMinutes: settings.graceMinutes, ...lunchRules }
      );
    }

    await prisma.auditLog.create({
      data: {
        tenantId,
        userId: req.user?.id,
        userEmail: req.user?.email || 'system',
        userRole: req.user?.role || 'SYSTEM',
        action: 'WEEKLY_SCHEDULE_SAVE',
        resource: 'ATTENDANCE_SHIFTS',
        details: JSON.stringify({ weekStart, mode, employeesCount: employeeIds.length, cellsCount: specificRowsToCreate.length }),
      },
    }).catch(() => {});

    res.json({
      success: true,
      message: mode === 'WEEK_AND_TEMPLATE'
        ? `Horario semanal (${weekStart}) y plantilla base guardados para ${employeeIds.length} colaborador(es).`
        : `Programación de la semana del ${weekStart} guardada para ${employeeIds.length} colaborador(es).`,
      data: { weekStart, employeesCount: employeeIds.length, cellsCount: specificRowsToCreate.length },
    });
  } catch (error: any) {
    console.error('Error al guardar horario semanal:', error);
    res.status(500).json({ success: false, message: 'Error al guardar programación semanal.' });
  }
});

// POST /api/v1/tenant/attendance/weekly-schedule/clone-previous
router.post('/attendance/weekly-schedule/clone-previous', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const targetWeekStart = getWeekStartMondayStr(req.body?.targetWeekStart);
    const targetDays = buildWeekDays(targetWeekStart);
    const prevUtcDates = targetDays.map((d) => new Date(new Date(`${d.date}T00:00:00.000Z`).getTime() - 7 * 86400000));
    const targetUtcDates = targetDays.map((d) => new Date(`${d.date}T00:00:00.000Z`));

    const requestedIds = Array.isArray(req.body?.employeeIds) ? req.body.employeeIds.map(String) : null;
    const [employees, shifts] = await Promise.all([
      prisma.employee.findMany({
        where: {
          tenantId,
          status: 'ACTIVE',
          ...(requestedIds && requestedIds.length > 0 ? { id: { in: requestedIds } } : {}),
        },
        select: { id: true },
      }),
      ensureAndGetShifts(tenantId),
    ]);

    if (employees.length === 0 || shifts.length === 0) {
      res.status(400).json({ success: false, message: 'No hay colaboradores activos o turnos disponibles para clonar.' });
      return;
    }

    const empIds = employees.map((e) => e.id);
    const sourceRows = await prisma.employeeShift.findMany({
      where: {
        tenantId,
        employeeId: { in: empIds },
        OR: [{ specificDate: null }, { specificDate: { in: prevUtcDates } }],
      },
      orderBy: { createdAt: 'desc' },
    });

    const fallbackShiftId = shifts[0].id;
    const rowsToCreate: any[] = [];

    for (const empId of empIds) {
      const empRows = sourceRows.filter((r) => r.employeeId === empId);
      const templates = empRows.filter((r) => !r.specificDate);

      for (let i = 0; i < targetDays.length; i++) {
        const targetDay = targetDays[i];
        const prevDateStr = prevUtcDates[i].toISOString().slice(0, 10);
        const prevExact = empRows.find(
          (r) => r.specificDate && r.specificDate.toISOString().slice(0, 10) === prevDateStr
        );
        const tplDay = templates.length > 1
          ? templates.find((r) => r.dayOfWeek === targetDay.dayOfWeek)
          : templates[0];

        const chosen = prevExact || tplDay;
        const isRestDay = chosen
          ? Boolean(chosen.isRestDay || (!prevExact && templates.length === 1 && chosen.dayOfWeek === targetDay.dayOfWeek))
          : targetDay.dayOfWeek === 0;
        const shiftId = chosen && shifts.some((s) => s.id === chosen.shiftId) ? chosen.shiftId : fallbackShiftId;

        rowsToCreate.push({
          tenantId,
          employeeId: empId,
          shiftId,
          dayOfWeek: targetDay.dayOfWeek,
          specificDate: targetUtcDates[i],
          isRestDay,
        });
      }
    }

    await prisma.$transaction(async (tx) => {
      await tx.employeeShift.deleteMany({
        where: { tenantId, employeeId: { in: empIds }, specificDate: { in: targetUtcDates } },
      });
      if (rowsToCreate.length > 0) {
        await tx.employeeShift.createMany({ data: rowsToCreate });
      }
    });

    if (rowsToCreate.length > 0) {
      const settings = await getEffectiveTenantSettings(tenantId);
      const lunchRules = resolveLunchRules(settings);
      await syncAttendanceRecordsForScheduleChange(
        tenantId,
        rowsToCreate.map((r) => ({
          employeeId: r.employeeId,
          dateStr: r.specificDate.toISOString().slice(0, 10),
          shiftId: r.shiftId,
          isRestDay: r.isRestDay,
        })),
        shifts,
        { graceMinutes: settings.graceMinutes, ...lunchRules }
      );
    }

    res.json({
      success: true,
      message: `Semana anterior (${prevUtcDates[0]?.toISOString().slice(0, 10) || targetWeekStart}) clonada al bloque del ${targetWeekStart} para ${empIds.length} colaborador(es).`,
      data: { targetWeekStart, clonedEmployees: empIds.length },
    });
  } catch (error: any) {
    console.error('Error al clonar semana anterior:', error);
    res.status(500).json({ success: false, message: 'Error al clonar la programación de la semana anterior.' });
  }
});

// GET /api/v1/tenant/settings (Obtener configuración integral de la empresa y parámetros operativos)
router.get('/settings', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }
    const [tenant, settings] = await Promise.all([
      prisma.tenant.findUnique({ where: { id: tenantId } }),
      getEffectiveTenantSettings(tenantId),
    ]);
    const isAdminOrHr = ['SUPER_ADMIN', 'TENANT_ADMIN', 'HR_MANAGER'].includes(req.user?.role || '');
    const {
      kioskDeviceSecret: _secret,
      kioskPendingEnrollments: _pending,
      kioskExitPin,
      ...publicSettings
    } = settings as any;
    const safeSettings = isAdminOrHr
      ? { ...publicSettings, kioskExitPin, kioskProvisioned: !!_secret }
      : { ...publicSettings, kioskProvisioned: !!_secret };
    res.json({ success: true, data: { tenant, settings: safeSettings } });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al cargar configuración del sistema.' });
  }
});

// POST /api/v1/tenant/settings/all (Guardar parámetros de Planilla, Asistencia, Boletas y Sesión en PostgreSQL)
router.post('/settings/all', requireModuleAccess('settings', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const sanitizedBody = { ...(req.body || {}) };
    delete sanitizedBody.kioskDeviceSecret;
    delete sanitizedBody.kioskAuthorizedDevices;
    delete sanitizedBody.kioskPendingEnrollments;
    const saved = await saveTenantOperationalSettings(tenantId, sanitizedBody);
    await prisma.auditLog.create({
      data: {
        tenantId,
        userId: req.user?.id,
        userEmail: req.user?.email || 'system',
        userRole: req.user?.role || 'SYSTEM',
        action: 'SYSTEM_SETTINGS_UPDATE',
        resource: 'SETTINGS',
        details: JSON.stringify({ keys: Object.keys(req.body || {}) }),
      },
    }).catch(() => {});

    res.json({
      success: true,
      message: 'Configuración y parámetros del sistema guardados en servidor.',
      data: saved,
    });
  } catch (error: any) {
    console.error('Error guardando configuración:', error);
    res.status(500).json({ success: false, message: 'Error al guardar configuración del sistema.' });
  }
});

// POST /api/v1/tenant/settings/branding (Actualizar Identidad Corporativa y Configuración de Empresa)
router.post('/settings/branding', requireModuleAccess('settings', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { ruc, tradeName, businessName, address, contactPhone, contactEmail, ubigeo, logoUrl, legalRepName, legalRepDni, regime } = req.body;

    const updated = await prisma.tenant.update({
      where: { id: tenantId },
      data: {
        ...(ruc !== undefined && String(ruc).trim().length === 11 ? { ruc: String(ruc).trim() } : {}),
        ...(tradeName !== undefined ? { tradeName: tradeName?.trim() || null } : {}),
        ...(businessName !== undefined ? { businessName: businessName?.trim() } : {}),
        ...(address !== undefined ? { address: address?.trim() || null } : {}),
        ...(contactPhone !== undefined ? { contactPhone: contactPhone?.trim() || null } : {}),
        ...(contactEmail !== undefined ? { contactEmail: contactEmail?.trim() || null } : {}),
        ...(ubigeo !== undefined ? { ubigeo: ubigeo?.trim() || null } : {}),
      }
    });

    await saveTenantOperationalSettings(tenantId, {
      ...(logoUrl !== undefined ? { logoUrl } : {}),
      ...(legalRepName !== undefined ? { legalRepName } : {}),
      ...(legalRepDni !== undefined ? { legalRepDni } : {}),
      ...(regime !== undefined ? { regime } : {}),
    });

    res.json({
      success: true,
      message: 'Configuración de la empresa actualizada exitosamente.',
      data: updated
    });
  } catch (error: any) {
    console.error('Error al actualizar identidad corporativa:', error);
    res.status(500).json({ success: false, message: 'Error al actualizar identidad corporativa.' });
  }
});

// GET /api/v1/tenant/backup/export (Exportar copia de seguridad INTEGRAL de todos los módulos en JSON)
router.get('/backup/export', requireModuleAccess('settings', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const [
      tenant,
      settings,
      rbacMatrix,
      employees,
      shifts,
      employeeShifts,
      attendance,
      payrollPeriods,
      salaryAdvances,
      vales,
      warehouseItems,
      warehouseMovements,
      dailyShiftControls,
      users,
    ] = await Promise.all([
      prisma.tenant.findUnique({ where: { id: tenantId } }),
      getEffectiveTenantSettings(tenantId),
      getRbacMatrix(),
      prisma.employee.findMany({ where: { tenantId } }),
      prisma.shift.findMany({ where: { tenantId } }),
      prisma.employeeShift.findMany({ where: { tenantId } }),
      prisma.attendanceRecord.findMany({ where: { tenantId }, take: 5000 }),
      prisma.payrollPeriod.findMany({ where: { tenantId }, include: { details: true } }),
      prisma.salaryAdvance.findMany({ where: { tenantId } }),
      prisma.vale.findMany({ where: { tenantId } }),
      prisma.warehouseItem.findMany({ where: { tenantId } }),
      prisma.warehouseMovement.findMany({ where: { tenantId }, take: 2000 }),
      prisma.dailyShiftControl.findMany({ where: { tenantId }, include: { items: true } }),
      prisma.user.findMany({
        where: { tenantId },
        select: { id: true, email: true, fullName: true, role: true, isActive: true, employeeId: true, lastLoginAt: true, createdAt: true },
      }),
    ]);

    const settlements = await SettlementService.listSettlements(tenantId);

    res.json({
      success: true,
      data: {
        exportDate: new Date().toISOString(),
        system: 'Pío Rico RRHH - Respaldo Integral Cross-Module',
        tenant,
        settings,
        rbacMatrix,
        totalEmployees: employees.length,
        employees,
        users,
        shifts,
        employeeShifts,
        attendance,
        payrollPeriods,
        salaryAdvances,
        vales,
        warehouseItems,
        warehouseMovements,
        dailyShiftControls,
        settlements,
      }
    });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al exportar datos.' });
  }
});

// Probar conectividad real con el dispositivo biométrico en red local (TCP/IP)
router.post('/attendance/biometric/test-connection', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { type, ip, port } = req.body;
    if (type === 'usb_dat') {
      res.json({
        success: true,
        connected: false,
        isUsb: true,
        message: 'Modo USB seleccionado. Las marcaciones se importan mediante archivo (.dat / .xls).'
      });
      return;
    }

    if (!ip || !port) {
      res.status(400).json({ success: false, connected: false, message: 'Dirección IP y puerto requeridos.' });
      return;
    }

    const net = await import('net');
    const socket = new net.Socket();
    let isDone = false;

    const cleanup = () => {
      if (!isDone) {
        isDone = true;
        socket.destroy();
      }
    };

    socket.setTimeout(2500);

    socket.on('connect', () => {
      cleanup();
      res.json({
        success: true,
        connected: true,
        message: `Conexión establecida con éxito con el huellero biométrico en ${ip}:${port}.`
      });
    });

    socket.on('timeout', () => {
      cleanup();
      res.json({
        success: true,
        connected: false,
        message: `Tiempo de espera agotado. El huellero en ${ip}:${port} no responde o está apagado.`
      });
    });

    socket.on('error', (err) => {
      cleanup();
      res.json({
        success: true,
        connected: false,
        message: `No se pudo conectar con el dispositivo (${err.message}). Verifique la red local y la IP.`
      });
    });

    socket.connect(Number(port), String(ip).trim());
  } catch (err: any) {
    res.status(500).json({
      success: false,
      connected: false,
      message: err.message || 'Error al verificar conexión con el biométrico.'
    });
  }
});

// ==========================================
// MÓDULO DE ADELANTOS DE SUELDO (PostgreSQL Relacional)
// ==========================================

// GET /api/v1/tenant/advances
router.get('/advances', requireModuleAccess('advances_vales', 'OWN'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const level = (req as any).modulePermissionLevel;
    const where: any = { tenantId };
    if (level === 'OWN') {
      if (!req.user?.employeeId) {
        res.json({ success: true, data: [] });
        return;
      }
      where.employeeId = req.user.employeeId;
    }

    const advances = await prisma.salaryAdvance.findMany({
      where,
      include: {
        employee: {
          select: {
            id: true,
            fullName: true,
            documentNumber: true,
            position: true,
          }
        }
      },
      orderBy: { createdAt: 'desc' }
    });

    const formatted = advances.map((adv: any) => ({
      id: adv.id,
      code: adv.code,
      employeeId: adv.employeeId,
      employeeName: adv.employee?.fullName || 'Colaborador',
      employeeDocument: adv.employee?.documentNumber || '',
      employeePosition: adv.employee?.position || '',
      date: adv.date ? adv.date.toISOString().split('T')[0] : '',
      amount: adv.amount,
      reason: adv.reason,
      paymentMethod: adv.paymentMethod,
      bankName: adv.bankName,
      status: adv.status,
      notes: adv.notes || '',
      deductedIn: adv.deductedInPeriodId || null,
      createdAt: adv.createdAt
    }));

    res.json({ success: true, data: formatted });
  } catch (error: any) {
    console.error('Error al obtener adelantos:', error);
    res.status(500).json({ success: false, message: 'Error al consultar adelantos.' });
  }
});

// POST /api/v1/tenant/advances (Crear o Actualizar Adelanto)
router.post('/advances', requireModuleAccess('advances_vales', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id, code, employeeId, amount, date, reason, paymentMethod, bankName, notes, status } = req.body;

    if (!employeeId || !amount || Number(amount) <= 0) {
      res.status(400).json({ success: false, message: 'Colaborador y monto válido son obligatorios.' });
      return;
    }

    const emp = await prisma.employee.findFirst({ where: { id: employeeId, tenantId } });
    if (!emp) {
      res.status(404).json({ success: false, message: 'Colaborador no encontrado en esta empresa.' });
      return;
    }

    let advanceCode = code;
    if (!advanceCode) {
      const count = await prisma.salaryAdvance.count({ where: { tenantId } });
      advanceCode = `ADE-${String(count + 1).padStart(3, '0')}`;
    }

    const payload = {
      tenantId,
      code: advanceCode,
      employeeId,
      amount: Number(amount),
      date: new Date(date || new Date().toISOString().split('T')[0]),
      reason: reason || 'Adelanto de Sueldo',
      paymentMethod: paymentMethod || 'TRANSFERENCIA',
      bankName: paymentMethod === 'TRANSFERENCIA' ? (bankName || 'BCP') : null,
      notes: notes || '',
      status: status || 'PENDING'
    };

    let result;
    if (id) {
      const existing = await prisma.salaryAdvance.findFirst({ where: { id, tenantId } });
      if (existing) {
        result = await prisma.salaryAdvance.update({
          where: { id },
          data: payload,
          include: { employee: true }
        });
      } else {
        result = await prisma.salaryAdvance.create({
          data: payload,
          include: { employee: true }
        });
      }
    } else {
      result = await prisma.salaryAdvance.create({
        data: payload,
        include: { employee: true }
      });
    }

    res.json({ success: true, data: result });
  } catch (error: any) {
    console.error('Error al guardar adelanto:', error);
    res.status(500).json({ success: false, message: 'Error al registrar adelanto.' });
  }
});

// PATCH /api/v1/tenant/advances/:id/status
router.patch('/advances/:id/status', requireModuleAccess('advances_vales', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;
    const { status } = req.body;

    const existing = await prisma.salaryAdvance.findFirst({ where: { id, tenantId } });
    if (!existing) {
      res.status(404).json({ success: false, message: 'Adelanto no encontrado.' });
      return;
    }

    const updated = await prisma.salaryAdvance.update({
      where: { id },
      data: { status }
    });
    res.json({ success: true, data: updated });
  } catch (error: any) {
    console.error('Error al actualizar estado de adelanto:', error);
    res.status(500).json({ success: false, message: 'Error al actualizar estado.' });
  }
});

// DELETE /api/v1/tenant/advances/:id
router.delete('/advances/:id', requireModuleAccess('advances_vales', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;
    const existing = await prisma.salaryAdvance.findFirst({ where: { id, tenantId } });
    if (!existing) {
      res.status(404).json({ success: false, message: 'Adelanto no encontrado.' });
      return;
    }
    await prisma.salaryAdvance.delete({ where: { id } });
    res.json({ success: true, message: 'Adelanto eliminado correctamente.' });
  } catch (error: any) {
    console.error('Error al eliminar adelanto:', error);
    res.status(500).json({ success: false, message: 'Error al eliminar adelanto.' });
  }
});

// ==========================================
// MÓDULO DE VALES Y CONSUMOS (PostgreSQL Relacional + Cruce Almacén)
// ==========================================

// GET /api/v1/tenant/vales
router.get('/vales', requireModuleAccess('advances_vales', 'OWN'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const level = (req as any).modulePermissionLevel;
    const where: any = { tenantId };
    if (level === 'OWN') {
      if (!req.user?.employeeId) {
        res.json({ success: true, data: [] });
        return;
      }
      where.employeeId = req.user.employeeId;
    }

    const vales = await prisma.vale.findMany({
      where,
      include: {
        employee: {
          select: {
            id: true,
            fullName: true,
            documentNumber: true,
            position: true,
          }
        }
      },
      orderBy: { createdAt: 'desc' }
    });

    const formatted = vales.map((v: any) => ({
      id: v.id,
      code: v.code,
      type: v.type,
      typeName: v.typeName,
      hasEmployee: v.hasEmployee,
      employeeId: v.employeeId,
      employeeName: v.employee?.fullName || '',
      employeeDocument: v.employee?.documentNumber || '',
      employeePosition: v.employee?.position || '',
      beneficiaryDescription: v.beneficiaryDescription || '',
      isDeductibleFromLiquidation: v.isDeductibleFromLiquidation,
      amount: v.amount,
      date: v.date ? v.date.toISOString().split('T')[0] : '',
      reason: v.reason,
      authorizedBy: v.authorizedBy,
      status: v.status,
      notes: v.notes || '',
      deductedIn: v.deductedInPeriodId || null,
      createdAt: v.createdAt
    }));

    res.json({ success: true, data: formatted });
  } catch (error: any) {
    console.error('Error al obtener vales:', error);
    res.status(500).json({ success: false, message: 'Error al consultar vales.' });
  }
});

// POST /api/v1/tenant/vales (Crear o Actualizar Vale)
router.post('/vales', requireModuleAccess('advances_vales', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const {
      id, code, type, typeName, hasEmployee, employeeId, beneficiaryDescription,
      isDeductibleFromLiquidation, amount, date, reason, authorizedBy, notes, status,
      warehouseItemId, warehouseQuantity
    } = req.body;

    if (!amount || Number(amount) <= 0) {
      res.status(400).json({ success: false, message: 'El monto del vale debe ser válido.' });
      return;
    }

    if (hasEmployee && employeeId) {
      const emp = await prisma.employee.findFirst({ where: { id: employeeId, tenantId } });
      if (!emp) {
        res.status(404).json({ success: false, message: 'Colaborador no encontrado en esta empresa.' });
        return;
      }
    }

    let valeCode = code;
    if (!valeCode) {
      const count = await prisma.vale.count({ where: { tenantId } });
      valeCode = `VAL-${String(count + 1).padStart(3, '0')}`;
    }

    const payload = {
      tenantId,
      code: valeCode,
      type: type || 'CONSUMO_POLLERIA',
      typeName: typeName || 'Consumo Pollería',
      hasEmployee: Boolean(hasEmployee),
      employeeId: hasEmployee && employeeId ? employeeId : null,
      beneficiaryDescription: !hasEmployee ? (beneficiaryDescription || '') : null,
      isDeductibleFromLiquidation: isDeductibleFromLiquidation !== undefined ? Boolean(isDeductibleFromLiquidation) : true,
      amount: Number(amount),
      date: new Date(date || new Date().toISOString().split('T')[0]),
      reason: reason || 'Consumo autorizado',
      authorizedBy: authorizedBy || req.user?.fullName || 'Administración',
      notes: notes || '',
      status: status || 'PENDING'
    };

    let result;
    if (id) {
      const existing = await prisma.vale.findFirst({ where: { id, tenantId } });
      if (existing) {
        result = await prisma.vale.update({
          where: { id },
          data: payload,
          include: { employee: true }
        });
      } else {
        result = await prisma.vale.create({
          data: payload,
          include: { employee: true }
        });
      }
    } else {
      result = await prisma.vale.create({
        data: payload,
        include: { employee: true }
      });

      // Cruce opcional Vale -> Almacén: si el vale retira mercadería de almacén, registrar salida en Kardex
      if (warehouseItemId && Number(warehouseQuantity) > 0) {
        const wItem = await prisma.warehouseItem.findFirst({ where: { id: warehouseItemId, tenantId } });
        if (wItem) {
          const qty = Number(warehouseQuantity);
          const newStock = Math.max(0, wItem.currentStock - qty);
          await prisma.$transaction([
            prisma.warehouseItem.update({
              where: { id: wItem.id },
              data: { currentStock: newStock },
            }),
            prisma.warehouseMovement.create({
              data: {
                tenantId,
                itemId: wItem.id,
                movementType: 'SALIDA_CONSUMO',
                quantity: qty,
                unitCost: wItem.costPrice,
                totalCost: Math.round(qty * wItem.costPrice * 100) / 100,
                balanceStock: newStock,
                referenceDoc: valeCode,
                responsible: result.employee?.fullName || beneficiaryDescription || authorizedBy || 'Colaborador',
                notes: `Retiro automático por ${valeCode}: ${payload.reason}`,
              },
            }),
          ]);
        }
      }
    }

    res.json({ success: true, data: result });
  } catch (error: any) {
    console.error('Error al guardar vale:', error);
    res.status(500).json({ success: false, message: 'Error al registrar vale.' });
  }
});

// PATCH /api/v1/tenant/vales/:id/status
router.patch('/vales/:id/status', requireModuleAccess('advances_vales', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;
    const { status } = req.body;
    const existing = await prisma.vale.findFirst({ where: { id, tenantId } });
    if (!existing) {
      res.status(404).json({ success: false, message: 'Vale no encontrado.' });
      return;
    }
    const updated = await prisma.vale.update({
      where: { id },
      data: { status }
    });
    res.json({ success: true, data: updated });
  } catch (error: any) {
    console.error('Error al actualizar estado de vale:', error);
    res.status(500).json({ success: false, message: 'Error al actualizar estado.' });
  }
});

// DELETE /api/v1/tenant/vales/:id
router.delete('/vales/:id', requireModuleAccess('advances_vales', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;
    const existing = await prisma.vale.findFirst({ where: { id, tenantId } });
    if (!existing) {
      res.status(404).json({ success: false, message: 'Vale no encontrado.' });
      return;
    }
    await prisma.vale.delete({ where: { id } });
    res.json({ success: true, message: 'Vale eliminado correctamente.' });
  } catch (error: any) {
    console.error('Error al eliminar vale:', error);
    res.status(500).json({ success: false, message: 'Error al eliminar vale.' });
  }
});

// ==================== MÓDULO DE ALMACÉN & KARDEX (PostgreSQL Relacional) ====================

// GET /api/v1/tenant/warehouse
router.get('/warehouse', requireModuleAccess('warehouse', 'READ'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const data = await ensureAndGetWarehouse(tenantId);
    res.json({ success: true, data });
  } catch (error: any) {
    console.error('Error al consultar almacén:', error);
    res.status(500).json({ success: false, message: 'Error al consultar inventario de almacén.' });
  }
});

// POST /api/v1/tenant/warehouse/items
router.post('/warehouse/items', requireModuleAccess('warehouse', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id, code, name, category = 'carnes', unit = 'Kg', currentStock = 0, minStock = 5, idealStock = 20, unitCost = 0 } = req.body;

    if (!name || !String(name).trim()) {
      res.status(400).json({ success: false, message: 'El nombre del insumo es obligatorio.' });
      return;
    }

    let itemCode = String(code || '').trim().toUpperCase();
    if (!itemCode) {
      const count = await prisma.warehouseItem.count({ where: { tenantId } });
      itemCode = `INS-${String(count + 1).padStart(3, '0')}`;
    }

    const item = id
      ? await prisma.warehouseItem.update({
          where: { id },
          data: {
            name: String(name).trim(),
            category: String(category),
            unit: String(unit),
            currentStock: Number(currentStock) || 0,
            minimumStock: Number(minStock) || 5,
            costPrice: Number(unitCost) || 0,
            salePrice: Number(idealStock) || 20,
          },
        })
      : await prisma.warehouseItem.upsert({
          where: { tenantId_code: { tenantId, code: itemCode } },
          create: {
            tenantId,
            code: itemCode,
            name: String(name).trim(),
            category: String(category),
            unit: String(unit),
            currentStock: Number(currentStock) || 0,
            minimumStock: Number(minStock) || 5,
            costPrice: Number(unitCost) || 0,
            salePrice: Number(idealStock) || 20,
            isActive: true,
          },
          update: {
            name: String(name).trim(),
            category: String(category),
            unit: String(unit),
            currentStock: Number(currentStock) || 0,
            minimumStock: Number(minStock) || 5,
            costPrice: Number(unitCost) || 0,
            salePrice: Number(idealStock) || 20,
            isActive: true,
          },
        });

    res.json({
      success: true,
      message: 'Insumo guardado en PostgreSQL.',
      data: {
        id: item.id,
        code: item.code,
        name: item.name,
        category: item.category,
        unit: item.unit,
        currentStock: item.currentStock,
        minStock: item.minimumStock,
        idealStock: item.salePrice || Math.max(20, item.minimumStock * 3),
        unitCost: item.costPrice,
        status: computeStockStatus(item.currentStock, item.minimumStock),
        updatedAt: item.updatedAt.toISOString().replace('T', ' ').substring(0, 16),
      },
    });
  } catch (error: any) {
    console.error('Error guardando insumo:', error);
    res.status(500).json({ success: false, message: 'Error al guardar insumo de almacén.' });
  }
});

// DELETE /api/v1/tenant/warehouse/items/:id
router.delete('/warehouse/items/:id', requireModuleAccess('warehouse', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { id } = req.params;
    const existing = await prisma.warehouseItem.findFirst({ where: { id, tenantId } });
    if (!existing) {
      res.status(404).json({ success: false, message: 'Insumo no encontrado.' });
      return;
    }
    await prisma.warehouseItem.update({ where: { id }, data: { isActive: false } });
    res.json({ success: true, message: 'Insumo eliminado del catálogo.' });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al eliminar insumo.' });
  }
});

// POST /api/v1/tenant/warehouse/movements (Registrar Movimiento Kardex atómico en PostgreSQL)
router.post('/warehouse/movements', requireModuleAccess('warehouse', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { itemId, type, date, quantity, unitCost, documentNumber, destinationOrSupplier, responsible, notes } = req.body;

    const item = await prisma.warehouseItem.findFirst({ where: { id: itemId, tenantId } });
    if (!item) {
      res.status(404).json({ success: false, message: 'Insumo no encontrado en almacén.' });
      return;
    }

    const qty = Number(quantity) || 0;
    if (qty <= 0) {
      res.status(400).json({ success: false, message: 'La cantidad debe ser mayor a 0.' });
      return;
    }

    const movType = String(type || 'ENTRADA').toUpperCase();
    if ((movType.startsWith('SALIDA') || movType === 'MERMA') && item.currentStock < qty) {
      res.status(400).json({
        success: false,
        message: `Stock insuficiente. Solo hay ${item.currentStock} ${item.unit} disponibles.`,
      });
      return;
    }

    let newStock = item.currentStock;
    const effectiveUnitCost = Number(unitCost) || item.costPrice;
    if (movType === 'ENTRADA') {
      newStock += qty;
    } else if (movType.startsWith('SALIDA') || movType === 'MERMA') {
      newStock = Math.max(0, newStock - qty);
    } else if (movType === 'AJUSTE') {
      newStock = qty;
    }

    const totalCost = Math.round(qty * effectiveUnitCost * 100) / 100;
    const movDate = date ? new Date(`${String(date).slice(0, 10)}T12:00:00.000Z`) : new Date();

    const [updatedItem, movement] = await prisma.$transaction([
      prisma.warehouseItem.update({
        where: { id: item.id },
        data: {
          currentStock: newStock,
          ...(movType === 'ENTRADA' && effectiveUnitCost > 0 ? { costPrice: effectiveUnitCost } : {}),
        },
      }),
      prisma.warehouseMovement.create({
        data: {
          tenantId,
          itemId: item.id,
          movementType: movType,
          quantity: qty,
          unitCost: effectiveUnitCost,
          totalCost,
          balanceStock: newStock,
          referenceDoc: documentNumber || (movType === 'ENTRADA' ? 'GR-S/N' : 'VALE-INT'),
          responsible: responsible || req.user?.fullName || 'Responsable Almacén',
          notes: `${destinationOrSupplier ? `[${destinationOrSupplier}] ` : ''}${notes || ''}`.trim(),
          date: movDate,
        },
      }),
    ]);

    res.json({
      success: true,
      message: 'Movimiento de Kardex registrado en PostgreSQL.',
      data: {
        item: {
          id: updatedItem.id,
          code: updatedItem.code,
          name: updatedItem.name,
          category: updatedItem.category,
          unit: updatedItem.unit,
          currentStock: updatedItem.currentStock,
          minStock: updatedItem.minimumStock,
          idealStock: updatedItem.salePrice || Math.max(20, updatedItem.minimumStock * 3),
          unitCost: updatedItem.costPrice,
          status: computeStockStatus(updatedItem.currentStock, updatedItem.minimumStock),
          updatedAt: updatedItem.updatedAt.toISOString().replace('T', ' ').substring(0, 16),
        },
        movement: {
          id: movement.id,
          itemId: updatedItem.id,
          itemCode: updatedItem.code,
          itemName: updatedItem.name,
          category: updatedItem.category,
          type: movement.movementType,
          date: movement.date.toISOString().split('T')[0],
          quantity: movement.quantity,
          unit: updatedItem.unit,
          unitCost: movement.unitCost,
          totalCost: movement.totalCost,
          balanceStock: movement.balanceStock,
          documentNumber: movement.referenceDoc || '',
          destinationOrSupplier: destinationOrSupplier || '',
          responsible: movement.responsible || '',
          notes: notes || '',
        },
      },
    });
  } catch (error: any) {
    console.error('Error al registrar movimiento de almacén:', error);
    res.status(500).json({ success: false, message: 'Error al registrar movimiento en Kardex.' });
  }
});

// ==================== MÓDULO DE CONTROL OPERATIVO (PARRILLAS, COCINA, BAR -> PostgreSQL + Cruce Almacén) ====================

// GET /api/v1/tenant/control-records (Listar todos los registros de control operativo reales desde PostgreSQL)
router.get('/control-records', requireModuleAccess('closing', 'READ'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const records = await getAllControlRecordsFromDb(tenantId);
    res.json({ success: true, data: records });
  } catch (error: any) {
    console.error('Error al listar registros de control operativo:', error);
    res.status(500).json({ success: false, message: 'Error al consultar registros de control.' });
  }
});

// GET /api/v1/tenant/control/:category (Obtener hoja de control por fecha y categoría + despachos de almacén)
router.get('/control/:category', requireModuleAccess('closing', 'READ'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { category } = req.params;
    const date = (req.query.date as string) || new Date().toISOString().split('T')[0];

    const result = await getDailyControlWithWarehouse(tenantId, category, date);
    res.json({
      success: true,
      date,
      category,
      data: result.data,
      warehouseDispatches: result.warehouseDispatches,
    });
  } catch (error: any) {
    console.error('Error al obtener control operativo:', error);
    res.status(500).json({ success: false, message: 'Error al consultar hoja de control.' });
  }
});

// POST /api/v1/tenant/control/:category/save (Guardar hoja de control diaria en PostgreSQL)
router.post('/control/:category/save', requireModuleAccess('closing', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { category } = req.params;
    const { date = new Date().toISOString().split('T')[0], items, notes, supervisor } = req.body;
    const cleanCat = category.toUpperCase();
    const targetDate = new Date(`${String(date).slice(0, 10)}T00:00:00.000Z`);

    const controlHeader = await prisma.dailyShiftControl.upsert({
      where: {
        tenantId_category_date_shiftType: {
          tenantId,
          category: cleanCat,
          date: targetDate,
          shiftType: 'AMBOS',
        },
      },
      create: {
        tenantId,
        category: cleanCat,
        date: targetDate,
        shiftType: 'AMBOS',
        status: 'CLOSED',
        supervisor: supervisor || req.user?.fullName || '',
        notes: notes || '',
      },
      update: {
        supervisor: supervisor || req.user?.fullName || '',
        notes: notes || '',
        status: 'CLOSED',
      },
    });

    await prisma.dailyShiftControlItem.deleteMany({
      where: { controlId: controlHeader.id },
    });

    const itemsList = Array.isArray(items) ? items : [];
    if (itemsList.length === 0) {
      await prisma.dailyShiftControl.delete({
        where: { id: controlHeader.id },
      });
    } else {
      await prisma.dailyShiftControlItem.createMany({
        data: itemsList.map((it: any) => ({
          controlId: controlHeader.id,
          productName: String(it.productName || 'PRODUCTO').toUpperCase(),
          shift: it.shift === 'NIGHT' ? 'NIGHT' : 'DAY',
          initialStock: Number(it.initialStock) || 0,
          incomingQty: Number(it.production) || 0,
          totalAvailable: Number(it.totalStock) || 0,
          salesShop: Number(it.salesStore) || 0,
          salesDelivery: Number(it.salesDelivery) || 0,
          salesTotal: Number(it.totalSales) || 0,
          reportedLoss: Number(it.physicalLoss) || 0,
          finalStock: Number(it.finalStock) || 0,
          calculatedStock: Number(it.realConsumption) || 0,
          difference: Number(it.difference) || 0,
          responsible: String(it.supervisor || supervisor || ''),
          notes: JSON.stringify({
            salesAmount: Number(it.salesAmount) || 0,
            textNotes: it.notes || '',
            salesBreakdown: it.salesBreakdown || undefined,
          }),
        })),
      });
    }

    const payload = {
      tenantId,
      category,
      date,
      items: itemsList,
      notes: notes || '',
      supervisor: supervisor || '',
      updatedAt: new Date().toISOString()
    };

    res.json({ success: true, message: `Hoja de control de ${category} guardada en PostgreSQL para la fecha ${date}.`, data: payload });
  } catch (error: any) {
    console.error('Error al guardar control operativo:', error);
    res.status(500).json({ success: false, message: 'Error al guardar hoja de control.' });
  }
});

// Guardar configuración del Marcador Workera
router.post('/attendance/workera/config', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { workeraToken, workeraCompanyId } = req.body;

    const updated = await (prisma.tenant as any).update({
      where: { id: tenantId },
      data: {
        workeraToken: workeraToken?.trim() || null,
        workeraCompanyId: workeraCompanyId?.trim() || null,
      }
    });

    res.json({
      success: true,
      message: 'Configuración de Workera guardada exitosamente.',
      data: {
        workeraConnected: Boolean(updated.workeraToken),
        workeraCompanyId: updated.workeraCompanyId,
        workeraLastSync: updated.workeraLastSync
      }
    });
  } catch (error: any) {
    console.error('Error al configurar Workera:', error);
    res.status(500).json({ success: false, message: 'Error al guardar configuración de Workera.' });
  }
});

// Sincronización / Actualización en vivo de marcaciones reales (NUNCA sobreescribe ni inventa marcaciones simuladas)
router.post('/attendance/workera/sync', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const tenant = await (prisma.tenant as any).findUnique({
      where: { id: tenantId },
      select: { id: true, workeraToken: true, workeraCompanyId: true }
    });

    if (!tenant) {
      res.status(404).json({ success: false, message: 'Empresa no encontrada.' });
      return;
    }

    const { utcDate } = getLimaDateInfo(new Date());
    const realTodayCount = await prisma.attendanceRecord.count({
      where: { tenantId, date: utcDate },
    });

    const now = new Date();
    await (prisma.tenant as any).update({
      where: { id: tenantId },
      data: { workeraLastSync: now }
    });

    res.json({
      success: true,
      message: realTodayCount > 0
        ? `Marcaciones reales actualizadas (${realTodayCount} registros sincronizados en vivo para hoy).`
        : 'Conectado en tiempo real. Aún no hay marcaciones registradas hoy en el Kiosko o huellero.',
      syncedCount: realTodayCount,
      lastSync: now.toISOString(),
    });
  } catch (error: any) {
    console.error('Error al actualizar marcaciones en vivo:', error);
    res.status(500).json({ success: false, message: 'Error al consultar marcaciones en vivo.' });
  }
});

// Importación de archivo de reporte de Asistencia / Huellero (ZKTeco, BioTime, Workera, Excel/CSV)
router.post('/attendance/workera/import', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { records, autoCreateEmployees = true } = req.body;
    if (!records || !Array.isArray(records) || records.length === 0) {
      res.status(400).json({ success: false, message: 'No se recibieron registros de marcación válidos para importar.' });
      return;
    }

    const [employees, settings, shifts, empShiftRows] = await Promise.all([
      prisma.employee.findMany({ where: { tenantId } }),
      getEffectiveTenantSettings(tenantId),
      ensureAndGetShifts(tenantId),
      prisma.employeeShift.findMany({ where: { tenantId }, orderBy: { createdAt: 'desc' } }),
    ]);

    const { lunchAllowedMin, lunchGraceMin, lunchExcessAsLate, entryGraceMin } = resolveLunchRules(settings);

    const empShiftMap = new Map<string, (typeof shifts)[0]>();
    for (const row of empShiftRows) {
      const sh = shifts.find(s => s.id === row.shiftId);
      if (sh && !empShiftMap.has(row.employeeId)) {
        empShiftMap.set(row.employeeId, sh);
      }
    }

    const employeeMap = new Map<string, typeof employees[0]>();
    employees.forEach(e => {
      const doc = e.documentNumber.trim();
      employeeMap.set(doc, e);
      employeeMap.set(doc.padStart(8, '0'), e);
      employeeMap.set(doc.replace(/^0+/, ''), e);
    });

    // 1. Identificar y registrar automáticamente nuevos colaboradores en nómina
    let defaultYear = 2026;
    let defaultMonth = 11;
    for (const r of records) {
      if (r.date && typeof r.date === 'string') {
        if (r.date.includes('/')) {
          const parts = r.date.split('/');
          if (parts.length === 3) {
            defaultMonth = parseInt(parts[1], 10) || 11;
            defaultYear = parseInt(parts[2], 10) || 2026;
            break;
          }
        } else if (r.date.includes('-')) {
          const parts = r.date.split('-');
          if (parts.length >= 3) {
            defaultYear = parseInt(parts[0], 10) || 2026;
            defaultMonth = parseInt(parts[1], 10) || 11;
            break;
          }
        }
      }
    }

    let createdEmployeesCount = 0;
    if (autoCreateEmployees) {
      const pendingEmployees = new Map<string, { rawName: string; department: string }>();
      for (const item of records) {
        const rawDoc = String(item.documentNumber || item.dni || item.rut || item.id || '').trim();
        if (!rawDoc) continue;
        const doc = /^\d+$/.test(rawDoc) ? rawDoc.padStart(8, '0') : rawDoc;
        if (!employeeMap.has(doc) && !employeeMap.has(rawDoc) && !pendingEmployees.has(doc) && doc.length >= 7) {
          const rawName = (item.fullName || item.name || `Colaborador ${doc}`).trim();
          pendingEmployees.set(doc, { rawName, department: item.department || 'Planta / Operaciones' });
        }
      }

      for (const [doc, info] of pendingEmployees.entries()) {
        const cleanDni = doc.replace(/\D/g, '');
        let firstName = '';
        let paternalSurname = '';
        let maternalSurname = '';
        let fullName = info.rawName;

        const paddedClean = cleanDni.padStart(8, '0');
        // Intentar enriquecer automáticamente con RENIEC oficial si tiene 7 u 8 dígitos
        if (paddedClean.length === 8) {
          try {
            const reniec = await SunatService.lookupDni(paddedClean, true);
            if (reniec && reniec.nombres) {
              firstName = reniec.nombres;
              paternalSurname = reniec.apellidoPaterno;
              maternalSurname = reniec.apellidoMaterno;
              fullName = reniec.nombreCompleto;
            }
          } catch {
            // Fallback a desglose de texto
          }
        }

        if (!firstName) {
          const nameParts = info.rawName.split(/\s+/).filter(Boolean);
          if (nameParts.length >= 3) {
            firstName = nameParts[0] || 'Colaborador';
            paternalSurname = nameParts[1] || '';
            maternalSurname = nameParts.slice(2).join(' ') || '';
          } else if (nameParts.length === 2) {
            firstName = nameParts[0];
            paternalSurname = nameParts[1];
            maternalSurname = '';
          } else {
            firstName = nameParts[0] || 'Colaborador';
            paternalSurname = '';
            maternalSurname = '';
          }

          const calculatedFullName = [paternalSurname, maternalSurname].filter(Boolean).length > 0
            ? `${[paternalSurname, maternalSurname].filter(Boolean).join(' ')}, ${firstName}`.toUpperCase()
            : (info.rawName || firstName).toUpperCase();
          fullName = calculatedFullName;
        }

        try {
          const emp = await prisma.employee.create({
            data: {
              tenantId,
              documentType: '01',
              documentNumber: doc,
              firstName,
              paternalSurname,
              maternalSurname,
              fullName,
              position: (!info.department || info.department === 'Empresa') ? 'Colaborador Operativo' : info.department,
              department: (!info.department || info.department === 'Empresa') ? 'Planta / Operaciones' : info.department,
              hireDate: new Date(Date.UTC(defaultYear, defaultMonth - 1, 1, 0, 0, 0, 0)),
              basicSalary: 1230.0,
              status: 'ACTIVE',
              regime: 'DL_728',
              contractType: '01',
              pensionSystem: 'ONP',
              healthSystem: 'ESSALUD',
              hasLifeInsurance: true,
            }
          });
          employeeMap.set(doc, emp);
          employeeMap.set(doc.replace(/^0+/, ''), emp);
          createdEmployeesCount++;
        } catch {
          const existing = await prisma.employee.findFirst({
            where: { tenantId, documentNumber: doc }
          });
          if (existing) {
            employeeMap.set(doc, existing);
            employeeMap.set(doc.replace(/^0+/, ''), existing);
          }
        }
      }
    }

    // 2. Procesar y estructurar todas las marcaciones en memoria
    const attendanceMap = new Map<string, any>();
    let ignoredCount = 0;

    for (const item of records) {
      try {
        const rawDoc = String(item.documentNumber || item.dni || item.rut || item.id || '').trim();
        if (!rawDoc) {
          ignoredCount++;
          continue;
        }

        const doc = /^\d+$/.test(rawDoc) ? rawDoc.padStart(8, '0') : rawDoc;
        const emp = employeeMap.get(doc) || employeeMap.get(rawDoc) || employeeMap.get(rawDoc.replace(/^0+/, ''));
        if (!emp) {
          ignoredCount++;
          continue;
        }

        let year = 2026;
        let month = 11;
        let day = 1;

        if (item.date) {
          if (typeof item.date === 'string') {
            if (item.date.includes('/')) {
              const parts = item.date.split('/');
              if (parts.length === 3) {
                day = parseInt(parts[0], 10) || 1;
                month = parseInt(parts[1], 10) || 11;
                year = parseInt(parts[2], 10) || 2026;
              }
            } else if (item.date.includes('-')) {
              const parts = item.date.split('-');
              if (parts.length >= 3) {
                year = parseInt(parts[0], 10) || 2026;
                month = parseInt(parts[1], 10) || 11;
                day = parseInt(parts[2].slice(0, 2), 10) || 1;
              }
            }
          } else if (item.date instanceof Date && !isNaN(item.date.getTime())) {
            year = item.date.getUTCFullYear();
            month = item.date.getUTCMonth() + 1;
            day = item.date.getUTCDate();
          }
        }

        const recordDate = new Date(Date.UTC(year, month - 1, day, 0, 0, 0, 0));
        const toLimaInstant = (hh: number, mm: number) => new Date(Date.UTC(year, month - 1, day, hh + 5, mm, 0, 0));

        let checkIn: Date | null = null;
        let lunchOut: Date | null = null;
        let expectedLunchReturn: Date | null = null;
        let lunchReturn: Date | null = null;
        let checkOut: Date | null = null;

        // 1ra marcación: Ingreso (hora local America/Lima UTC-5)
        if (item.checkIn && item.checkIn !== '--:--' && item.checkIn !== '-') {
          const parts = item.checkIn.split(':');
          const h = parseInt(parts[0], 10) || 0;
          const m = parseInt(parts[1], 10) || 0;
          checkIn = toLimaInstant(h, m);
        }

        // 2da marcación: Salida de refrigerio (hora local America/Lima UTC-5)
        if (item.lunchOut && item.lunchOut !== '--:--' && item.lunchOut !== '-') {
          const parts = item.lunchOut.split(':');
          const h = parseInt(parts[0], 10) || 0;
          const m = parseInt(parts[1], 10) || 0;
          lunchOut = toLimaInstant(h, m);
          if (checkIn && lunchOut.getTime() < checkIn.getTime()) {
            lunchOut = new Date(lunchOut.getTime() + 24 * 3600 * 1000);
          }
          expectedLunchReturn = new Date(lunchOut.getTime() + lunchAllowedMin * 60 * 1000);
        }

        // 3ra marcación: Vuelta de refrigerio (hora local America/Lima UTC-5)
        if (item.lunchReturn && item.lunchReturn !== '--:--' && item.lunchReturn !== '-') {
          const parts = item.lunchReturn.split(':');
          const h = parseInt(parts[0], 10) || 0;
          const m = parseInt(parts[1], 10) || 0;
          lunchReturn = toLimaInstant(h, m);
          const refBase = lunchOut || checkIn;
          if (refBase && lunchReturn.getTime() < refBase.getTime()) {
            lunchReturn = new Date(lunchReturn.getTime() + 24 * 3600 * 1000);
          }
        }

        // 4ta marcación: Salida de la jornada (hora local America/Lima UTC-5)
        if (item.checkOut && item.checkOut !== '--:--' && item.checkOut !== '-') {
          const parts = item.checkOut.split(':');
          const h = parseInt(parts[0], 10) || 0;
          const m = parseInt(parts[1], 10) || 0;
          checkOut = toLimaInstant(h, m);
          // Soporte para cruce de medianoche (Cross-midnight: ej. entra 16:15 y sale 00:30)
          if (checkIn && checkOut.getTime() <= checkIn.getTime()) {
            checkOut = new Date(checkOut.getTime() + 24 * 3600 * 1000);
          }
        }

        // Cálculo de minutos y exceso de refrigerio según Configuración del tenant
        let lunchDurationMinutes = 0;
        let lunchExcessMinutes = 0;
        if (lunchOut && lunchReturn) {
          const diffMs = lunchReturn.getTime() - lunchOut.getTime();
          lunchDurationMinutes = Math.max(0, Math.round(diffMs / (60 * 1000)));
          lunchExcessMinutes = lunchDurationMinutes > (lunchAllowedMin + lunchGraceMin)
            ? Math.max(0, lunchDurationMinutes - lunchAllowedMin)
            : 0;
        } else if (item.lunchDurationMinutes) {
          lunchDurationMinutes = parseInt(item.lunchDurationMinutes, 10) || 0;
          lunchExcessMinutes = lunchDurationMinutes > (lunchAllowedMin + lunchGraceMin)
            ? Math.max(0, lunchDurationMinutes - lunchAllowedMin)
            : 0;
        }

        let lateMinutes = item.lateMinutes !== undefined ? parseInt(item.lateMinutes, 10) : 0;
        if (isNaN(lateMinutes)) lateMinutes = 0;
        let overtimeHours = item.overtimeHours !== undefined ? parseFloat(item.overtimeHours) : 0.0;
        if (isNaN(overtimeHours)) overtimeHours = 0.0;

        // Turno asignado en PostgreSQL para esa fecha o coincidencia más cercana contra turnos oficiales del tenant
        const recDateYmd = recordDate.toISOString().slice(0, 10);
        const recDow = recordDate.getUTCDay();
        const empAssigns = empShiftRows.filter(s => s.employeeId === emp.id);
        const exactAssign = empAssigns.find(s => s.specificDate && s.specificDate.toISOString().slice(0, 10) === recDateYmd);
        const templateAssign = empAssigns.find(s => !s.specificDate && s.dayOfWeek === recDow) || empAssigns.find(s => !s.specificDate);
        const matchedAssign = exactAssign || templateAssign;
        const assignedShift = (matchedAssign ? shifts.find(s => s.id === matchedAssign.shiftId) : null) || empShiftMap.get(emp.id) || null;
        if (checkIn && item.lateMinutes === undefined) {
          const totalMinutes = getLimaDateInfo(checkIn).totalMinutes;

          let scheduledStartMin = 8 * 60;
          let shiftTol = entryGraceMin;

          if (assignedShift && assignedShift.startTime) {
            const [sh, sm] = assignedShift.startTime.split(':').map(n => parseInt(n, 10) || 0);
            scheduledStartMin = sh * 60 + sm;
            shiftTol = Number(settings.graceMinutes ?? assignedShift.toleranceMinutes ?? 15);
          } else {
            let minDiff = Infinity;
            for (const shObj of shifts) {
              const [sh, sm] = (shObj.startTime || '08:00').split(':').map(n => parseInt(n, 10) || 0);
              const candidateMin = sh * 60 + sm;
              const diff = Math.abs(totalMinutes - candidateMin);
              if (diff < minDiff) {
                minDiff = diff;
                scheduledStartMin = candidateMin;
                shiftTol = Number(settings.graceMinutes ?? shObj.toleranceMinutes ?? 15);
              }
            }
          }

          if (totalMinutes > scheduledStartMin + shiftTol) {
            lateMinutes = totalMinutes - scheduledStartMin;
          }
        }

        if (lunchExcessMinutes > 0 && lunchExcessAsLate) {
          lateMinutes += lunchExcessMinutes;
        }

        let status = 'PRESENT';
        if (item.status === 'EXCUSED' || item.status === 'DSO' || item.status === 'HOLIDAY' || item.status === 'VACATION' ||
            (item.notes && (item.notes.toLowerCase().includes('descanso') || item.notes.toLowerCase().includes('dso')))) {
          status = 'EXCUSED';
        } else if (checkIn || checkOut) {
          status = lateMinutes > 0 ? 'LATE' : 'PRESENT';
        } else if (item.isAbsence || item.status === 'ABSENT' || (item.absenceMinutes && parseFloat(item.absenceMinutes) >= 480)) {
          status = 'ABSENT';
        } else {
          status = 'EXCUSED';
        }

        const deviceSource = item.source || item.device || 'HUELLERO_ZKTECO';
        let earlyLeaveMinutes = item.earlyLeaveMinutes !== undefined ? parseInt(item.earlyLeaveMinutes, 10) : 0;
        if (isNaN(earlyLeaveMinutes)) earlyLeaveMinutes = 0;
        let effectiveHours = item.effectiveHours !== undefined ? parseFloat(item.effectiveHours) : 0.0;
        if (isNaN(effectiveHours)) effectiveHours = 0.0;
        if (effectiveHours === 0 && checkIn && checkOut) {
          const diffMs = checkOut.getTime() - checkIn.getTime();
          const effMin = Math.max(0, (diffMs / (60 * 1000)) - lunchDurationMinutes);
          effectiveHours = parseFloat((effMin / 60).toFixed(2));
        }
        let holidayOvertimeHours = item.holidayOvertimeHours !== undefined ? parseFloat(item.holidayOvertimeHours) : 0.0;
        if (isNaN(holidayOvertimeHours)) holidayOvertimeHours = 0.0;
        const notes = item.notes || item.rawException || null;

        const dateIso = recordDate.toISOString().slice(0, 10);
        const mapKey = `${emp.id}_${dateIso}`;

        attendanceMap.set(mapKey, {
          tenantId,
          employeeId: emp.id,
          shiftId: assignedShift?.id || shifts[0]?.id || null,
          date: recordDate,
          checkIn,
          lunchOut,
          expectedLunchReturn,
          lunchReturn,
          checkOut,
          lunchDurationMinutes,
          lunchExcessMinutes,
          lateMinutes,
          earlyLeaveMinutes,
          effectiveHours,
          overtimeHours,
          holidayOvertimeHours,
          notes,
          status,
          deviceSource,
        });
      } catch (itemError) {
        console.warn('Error al procesar registro individual de marcación:', itemError);
        ignoredCount++;
      }
    }

    const attendanceRecordsToInsert = Array.from(attendanceMap.values());
    const processedCount = attendanceRecordsToInsert.length;

    // 3. Inserción BULK ultrarrápida (en 1 sola operación a base de datos en menos de 1 segundo)
    if (attendanceRecordsToInsert.length > 0) {
      const empIds = Array.from(new Set(attendanceRecordsToInsert.map(a => a.employeeId)));
      let minDate = attendanceRecordsToInsert[0].date;
      let maxDate = attendanceRecordsToInsert[0].date;
      for (const a of attendanceRecordsToInsert) {
        if (a.date < minDate) minDate = a.date;
        if (a.date > maxDate) maxDate = a.date;
      }

      await prisma.attendanceRecord.deleteMany({
        where: {
          tenantId,
          employeeId: { in: empIds },
          date: { gte: minDate, lte: maxDate }
        }
      });

      await prisma.attendanceRecord.createMany({
        data: attendanceRecordsToInsert,
        skipDuplicates: true
      });
    }

    res.json({
      success: true,
      message: `Se importaron ${processedCount} marcaciones del huellero exitosamente.${createdEmployeesCount > 0 ? ` Se registraron automáticamente ${createdEmployeesCount} colaboradores en la nómina.` : ''}${ignoredCount > 0 ? ` (${ignoredCount} registros ignorados)` : ''}`,
      processedCount,
      createdEmployeesCount,
      ignoredCount
    });
  } catch (error: any) {
    console.error('Error al importar marcaciones del huellero:', error);
    res.status(500).json({ success: false, message: 'Error al procesar el archivo de reporte del huellero.' });
  }
});

// POST /api/v1/tenant/attendance/punch
// Helper compartido: validar contraseña de supervisor / administrador por bcrypt (SUNAFIL D.S. 004-2006-TR)
async function verifySupervisorPassword(
  tenantId: string,
  reqUser: AuthRequest['user'],
  rawPassword: string
): Promise<{ ok: boolean; authorizerName: string }> {
  const inputPassword = rawPassword.trim();
  if (!inputPassword) return { ok: false, authorizerName: '' };

  if (reqUser?.id) {
    const sessionUser = await prisma.user.findUnique({ where: { id: reqUser.id } });
    if (sessionUser && sessionUser.isActive && await bcrypt.compare(inputPassword, sessionUser.passwordHash)) {
      return { ok: true, authorizerName: sessionUser.fullName };
    }
  }

  const tenantManagers = await prisma.user.findMany({
    where: {
      tenantId,
      isActive: true,
      role: { in: ['TENANT_ADMIN', 'HR_MANAGER', 'ATTENDANCE_SUPERVISOR'] },
    },
  });
  for (const mgr of tenantManagers) {
    if (await bcrypt.compare(inputPassword, mgr.passwordHash)) {
      return { ok: true, authorizerName: mgr.fullName };
    }
  }

  const superAdmins = await prisma.user.findMany({
    where: { role: 'SUPER_ADMIN', isActive: true },
  });
  for (const sa of superAdmins) {
    if (await bcrypt.compare(inputPassword, sa.passwordHash)) {
      return { ok: true, authorizerName: `${sa.fullName} (SuperAdmin)` };
    }
  }

  return { ok: false, authorizerName: '' };
}

// Bloqueo en memoria para evitar doble marcación concurrente del mismo colaborador en Kiosko
const inFlightAttendancePunches = new Set<string>();
const KIOSK_PUNCH_COOLDOWN_MS = 5 * 60 * 1000;

// Lógica Secuencial de Marcaciones (1=Ingreso, 2=Salida Refrigerio, 3=Vuelta Refrigerio, 4=Salida Jornada)
router.post('/attendance/punch', async (req: AuthRequest, res: Response, next: NextFunction) => {
  if (req.user?.role === 'KIOSK_TERMINAL') {
    (req as any).modulePermission = 'KIOSK';
    next();
    return;
  }
  return requireModuleAccess('attendance', 'OWN')(req, res, next);
}, async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const permLevel = (req as any).modulePermission || 'NONE';
    const { employeeId, documentNumber, punchTime, device = 'PORTAL_HUELLERO_EN_VIVO', managerPassword, justification } = req.body;

    if ((permLevel === 'OWN' || req.user?.role === 'KIOSK_TERMINAL') && device === 'MANUAL_RRHH') {
      res.status(403).json({ success: false, message: 'No autorizado para registrar marcaciones manuales de RRHH.' });
      return;
    }

    // Validación de seguridad para Marcación Manual (RRHH)
    let auditNote: string | undefined = undefined;
    let manualAuthorizerName = '';
    if (device === 'MANUAL_RRHH') {
      if (!justification || String(justification).trim().length < 4) {
        res.status(400).json({
          success: false,
          message: 'Debe ingresar una justificación obligatoria para la marcación manual (mínimo 4 caracteres).'
        });
        return;
      }

      if (!managerPassword || !String(managerPassword).trim()) {
        res.status(400).json({
          success: false,
          message: 'Debe ingresar la contraseña del encargado/supervisor para autorizar la marcación manual.'
        });
        return;
      }

      const authCheck = await verifySupervisorPassword(tenantId, req.user, String(managerPassword));
      if (!authCheck.ok) {
        res.status(403).json({
          success: false,
          message: 'Contraseña de encargado incorrecta. Ingrese la clave de su usuario administrador o supervisor.'
        });
        return;
      }

      manualAuthorizerName = authCheck.authorizerName;
      auditNote = `[MANUAL RRHH] Autorizado por: ${manualAuthorizerName}. Motivo: ${String(justification).trim()}`;
    }

    let employee = null;
    if (employeeId) {
      employee = await prisma.employee.findFirst({ where: { id: employeeId, tenantId } });
    } else if (documentNumber) {
      const cleanDoc = String(documentNumber).trim().toUpperCase().replace(/\s+/g, '');
      if (!/^[A-Z0-9-]{6,20}$/.test(cleanDoc)) {
        res.status(400).json({
          success: false,
          message: `Documento incompleto o inválido (${cleanDoc.length} caracteres). El DNI tiene 8 dígitos y el Carné de Extranjería / Pasaporte entre 6 y 20 caracteres.`,
        });
        return;
      }
      employee = await prisma.employee.findFirst({
        where: {
          tenantId,
          documentNumber: cleanDoc,
        }
      });
      if (!employee) {
        if (/^\d{1,7}$/.test(cleanDoc)) {
          res.status(400).json({
            success: false,
            message: `Documento incompleto (${cleanDoc.length} ${cleanDoc.length === 1 ? 'dígito' : 'dígitos'}). El DNI peruano debe tener exactamente 8 dígitos numéricos.`,
          });
          return;
        }
        res.status(404).json({ success: false, message: 'Colaborador no encontrado con el documento proporcionado.' });
        return;
      }
      if (employee.status !== 'ACTIVE') {
        res.status(403).json({ success: false, message: 'El colaborador no se encuentra activo para registrar asistencia.' });
        return;
      }
      if (employee.documentType === '01' && !/^\d{8}$/.test(cleanDoc)) {
        res.status(400).json({
          success: false,
          message: `DNI inválido (${cleanDoc.length} caracteres). El DNI peruano debe tener exactamente 8 dígitos numéricos.`,
        });
        return;
      }
    }

    if (!employee) {
      res.status(404).json({ success: false, message: 'Colaborador no encontrado con el DNI o ID proporcionado.' });
      return;
    }

    if (req.user?.role !== 'KIOSK_TERMINAL' && permLevel === 'OWN' && req.user?.employeeId && employee.id !== req.user.employeeId) {
      res.status(403).json({ success: false, message: 'Como colaborador solo puedes registrar tu propia asistencia.' });
      return;
    }

    // En marcaciones en vivo del Kiosko/Portal siempre prevalece la hora oficial exacta del servidor (NTP);
    // solo las marcaciones manuales de RRHH o en cola offline conservan su punchTime específico.
    const isManualOrOffline = device === 'MANUAL_RRHH' || device === 'KIOSKO_TABLET_OFFLINE';
    const parsedPunch = punchTime ? new Date(punchTime) : null;
    const now = isManualOrOffline && parsedPunch && !isNaN(parsedPunch.getTime()) ? parsedPunch : new Date();
    const limaNow = getLimaDateInfo(now);
    const today = limaNow.utcDate;
    const yesterday = new Date(today.getTime() - 86400000);

    const lockKey = `${tenantId}:${employee.id}`;
    if (device !== 'MANUAL_RRHH' && inFlightAttendancePunches.has(lockKey)) {
      res.status(409).json({
        success: false,
        code: 'ATTENDANCE_DUPLICATE_IN_FLIGHT',
        message: `Ya se está procesando una marcación para ${employee.fullName}. Espere un momento.`,
      });
      return;
    }

    inFlightAttendancePunches.add(lockKey);
    try {
      let record = await prisma.attendanceRecord.findUnique({
        where: {
          employeeId_date: {
            employeeId: employee.id,
            date: today,
          }
        }
      });

      let orphanYesterdayCloseShift: Awaited<ReturnType<typeof ensureAndGetShifts>>[number] | null = null;

      // Soporte para turnos que cruzan medianoche (ej. 16:00 -> 01:00 AM):
      // Ventana de cierre de madrugada (00:00 a 04:59 AM) para no interferir con ingresos tempranos (05:00 AM+) del turno diurno siguiente
      if ((!record || !record.checkIn) && limaNow.hour < 5) {
        const yesterdayRecord = await prisma.attendanceRecord.findUnique({
          where: {
            employeeId_date: {
              employeeId: employee.id,
              date: yesterday,
            }
          }
        });
        const allShifts = await ensureAndGetShifts(tenantId);
        if (yesterdayRecord && yesterdayRecord.checkIn && !yesterdayRecord.checkOut) {
          const yShift =
            allShifts.find((s) => s.id === yesterdayRecord.shiftId) ||
            (await getEmployeeScheduleForDate(tenantId, employee.id, yesterday, allShifts, { isCalendarUtcDate: true })).shift;
          const yCheckInLima = getLimaDateInfo(yesterdayRecord.checkIn);
          if (yShift?.crossesMidnight || yCheckInLima.hour >= 13) {
            record = yesterdayRecord;
          }
        } else if (!record && (!yesterdayRecord || (!yesterdayRecord.checkIn && !yesterdayRecord.checkOut && yesterdayRecord.status !== 'ABSENT'))) {
          const [ySchedule, todaySchedule] = await Promise.all([
            getEmployeeScheduleForDate(tenantId, employee.id, yesterday, allShifts, { isCalendarUtcDate: true }),
            getEmployeeScheduleForDate(tenantId, employee.id, now, allShifts),
          ]);
          const todayStartHour = parseInt((todaySchedule.shift?.startTime || '08:00').split(':')[0], 10);
          const safeTodayStartHour = Number.isFinite(todayStartHour) ? todayStartHour : 8;
          if (!ySchedule.isRestDay && ySchedule.shift?.crossesMidnight && safeTodayStartHour >= 7) {
            orphanYesterdayCloseShift = ySchedule.shift;
          }
        }
      }

      // Protección Anti-Doble Marcación (5 minutos entre marcaciones en Kiosko/Portal)
      // Evita que un colaborador agote sus 4 marcaciones por tocar dos veces o no ver la confirmación
      if (device !== 'MANUAL_RRHH' && record && record.checkIn && !record.checkOut) {
        const lastPunchAt = record.lunchReturn || record.lunchOut || record.checkIn;
        const elapsedMs = now.getTime() - lastPunchAt.getTime();
        if (elapsedMs >= 0 && elapsedMs < KIOSK_PUNCH_COOLDOWN_MS) {
          const remainingSec = Math.ceil((KIOSK_PUNCH_COOLDOWN_MS - elapsedMs) / 1000);
          const remMin = Math.floor(remainingSec / 60);
          const remSec = remainingSec % 60;
          const lastTimeLima = lastPunchAt.toLocaleTimeString('es-PE', {
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
            hour12: false,
            timeZone: 'America/Lima',
          });
          const lastStepName = record.lunchReturn
            ? '3ra Marcación (Retorno de Refrigerio)'
            : record.lunchOut
              ? '2da Marcación (Salida a Refrigerio)'
              : '1ra Marcación (Ingreso)';

          res.status(400).json({
            success: false,
            code: 'ATTENDANCE_DUPLICATE_COOLDOWN',
            message: `${employee.fullName} ya registró su ${lastStepName} a las ${lastTimeLima}. Para evitar doble marcación, espera ${remMin}m ${remSec}s antes de registrar el siguiente paso.`,
            data: {
              cooldownRemainingSeconds: remainingSec,
              lastPunchAt: lastPunchAt.toISOString(),
              lastStepName,
              record,
              employee: {
                id: employee.id,
                fullName: employee.fullName,
                documentNumber: employee.documentNumber,
                position: employee.position,
                department: employee.department,
              },
            },
          });
          return;
        }
      }

    const beforePunchSnapshot = record
      ? {
          checkIn: record.checkIn,
          lunchOut: record.lunchOut,
          lunchReturn: record.lunchReturn,
          checkOut: record.checkOut,
          status: record.status,
          lateMinutes: record.lateMinutes,
        }
      : null;

    let punchStep = 1;
    let punchLabel = '1ra Marcación: Ingreso';
    let detailMessage = '';

    if (!record || !record.checkIn) {
      if (orphanYesterdayCloseShift && !record) {
        // Cierre en madrugada (00:00-06:59) correspondiente al turno nocturno del día anterior sin 1° ingreso previo
        punchStep = 4;
        punchLabel = '4ta Marcación: Salida (Cierre día anterior)';
        const prevYmd = yesterday.toISOString().slice(0, 10);
        const closeTag = `[Cierre nocturno (${prevYmd}) sin 1° ingreso previo — Regularizar en RRHH]`;
        const combinedCloseNote = [closeTag, auditNote].filter(Boolean).join(' | ');

        record = await prisma.attendanceRecord.upsert({
          where: { employeeId_date: { employeeId: employee.id, date: yesterday } },
          update: {
            shiftId: orphanYesterdayCloseShift.id,
            checkOut: now,
            status: 'PRESENT',
            lateMinutes: 0,
            deviceSource: device,
            notes: combinedCloseNote,
          },
          create: {
            tenantId,
            employeeId: employee.id,
            shiftId: orphanYesterdayCloseShift.id,
            date: yesterday,
            checkOut: now,
            status: 'PRESENT',
            lateMinutes: 0,
            deviceSource: device,
            notes: combinedCloseNote,
          },
        });

        const outTimeStr = now.toLocaleTimeString('es-PE', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'America/Lima' });
        detailMessage = `Salida de cierre del día anterior (${prevYmd}) registrada a las ${outTimeStr} [Turno: ${orphanYesterdayCloseShift.name} ${orphanYesterdayCloseShift.hours}]. ⚠️ No se encontró 1° ingreso previo; regularizar en RRHH.`;
      } else {
        // 1ra Marcación: Ingreso
        punchStep = 1;
        punchLabel = '1ra Marcación: Ingreso';

        // Resolver el turno programado para ESTA fecha/día específico (soporta rol semanal L-D)
        const [settings, shifts] = await Promise.all([
          getEffectiveTenantSettings(tenantId),
          ensureAndGetShifts(tenantId),
        ]);
        const schedule = await getEmployeeScheduleForDate(tenantId, employee.id, now, shifts);
        const shift = schedule.shift || shifts[0];

        const totalMin = limaNow.totalMinutes;

        // Horario programado de inicio y tolerancia desde Configuración/Turno
        const scheduledStartMinutes = parseHHMMToMinutes(shift.startTime, 7 * 60);

        // Evita marcar como "Ingreso Puntual" un toque de madrugada (00:00–04:59) cuando el turno de hoy inicia > 4h después
        if (device !== 'MANUAL_RRHH' && limaNow.hour < 5 && (scheduledStartMinutes - totalMin) > 240) {
          const nowStr = now.toLocaleTimeString('es-PE', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'America/Lima' });
          res.status(400).json({
            success: false,
            code: 'ATTENDANCE_OUT_OF_WINDOW',
            message: `Tu turno de hoy (${shift.name} ${shift.hours}) inicia a las ${shift.startTime}. No corresponde registrar 1° Ingreso a las ${nowStr}; si es cierre de una jornada previa, regulariza en RRHH.`,
          });
          return;
        }

        const rawGrace = Number(settings.graceMinutes);
        const toleranceMinutes = Number.isFinite(rawGrace) && rawGrace >= 0
          ? rawGrace
          : Math.max(0, Number(shift.toleranceMinutes ?? 15));
        const limitMin = scheduledStartMinutes + toleranceMinutes;

        // Si excede la tolerancia, la tardanza se computa desde la hora de inicio programada
        const lateMinutes = totalMin > limitMin ? (totalMin - scheduledStartMinutes) : 0;
        const status = lateMinutes > 0 ? 'LATE' : 'PRESENT';
        const dsoNote = schedule.isRestDay ? '[TRABAJO EN DSO]' : '';
        const combinedNote = [dsoNote, auditNote].filter(Boolean).join(' | ');

        record = await prisma.attendanceRecord.upsert({
          where: { employeeId_date: { employeeId: employee.id, date: today } },
          update: {
            shiftId: shift.id,
            checkIn: now,
            status,
            lateMinutes,
            deviceSource: device,
            ...(combinedNote ? { notes: record?.notes ? `${record.notes} | ${combinedNote}` : combinedNote } : {})
          },
          create: {
            tenantId,
            employeeId: employee.id,
            shiftId: shift.id,
            date: today,
            checkIn: now,
            status,
            lateMinutes,
            deviceSource: device,
            notes: combinedNote || null,
          }
        });

        detailMessage = `Ingreso laboral registrado a las ${now.toLocaleTimeString('es-PE', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'America/Lima' })} [Turno: ${shift.name} ${shift.hours}${schedule.isRestDay ? ' - DSO' : ''}]. ${lateMinutes > 0 ? `(Tardanza detectada: +${lateMinutes} min sobre tolerancia)` : '(✓ Marcación puntual)'}`;
      }
    } else if (!record.lunchOut) {
      // 2da Marcación: Salida a Refrigerio o Fin de Bloque 1 (si es Turno Partido)
      const activeRecord = record!;
      const [settings, shifts] = await Promise.all([
        getEffectiveTenantSettings(tenantId),
        ensureAndGetShifts(tenantId),
      ]);
      const shift =
        shifts.find((s) => s.id === activeRecord.shiftId) ||
        (await getEmployeeScheduleForDate(tenantId, employee.id, activeRecord.date, shifts, { isCalendarUtcDate: true })).shift ||
        shifts[0];

      punchStep = 2;
      if (shift?.isSplitShift && shift.startTime2) {
        punchLabel = '2da Marcación: Salida Bloque 1';
        const ymd = activeRecord.date.toISOString().slice(0, 10);
        const expectedReturn = new Date(`${ymd}T${shift.startTime2}:00-05:00`);
        const block1EndMin = parseHHMMToMinutes(shift.endTime, 17 * 60);
        const earlyBlock1 = limaNow.totalMinutes < block1EndMin ? (block1EndMin - limaNow.totalMinutes) : 0;

        record = await prisma.attendanceRecord.update({
          where: { id: activeRecord.id },
          data: {
            lunchOut: now,
            expectedLunchReturn: expectedReturn,
            earlyLeaveMinutes: (activeRecord.earlyLeaveMinutes || 0) + earlyBlock1,
            deviceSource: device,
            ...(auditNote ? { notes: activeRecord.notes ? `${activeRecord.notes} | ${auditNote}` : auditNote } : {})
          }
        });

        detailMessage = `Salida de Bloque 1 registrada a las ${now.toLocaleTimeString('es-PE', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'America/Lima' })}. Reingreso de Bloque 2 programado a las ${shift.startTime2}.${earlyBlock1 > 0 ? ` (Salida anticipada Bloque 1: -${earlyBlock1} min)` : ''}`;
      } else {
        punchLabel = '2da Marcación: Salida a Refrigerio';
        const { lunchAllowedMin } = resolveLunchRules(settings);
        const expectedReturn = new Date(now.getTime() + lunchAllowedMin * 60 * 1000);

        record = await prisma.attendanceRecord.update({
          where: { id: activeRecord.id },
          data: {
            lunchOut: now,
            expectedLunchReturn: expectedReturn,
            deviceSource: device,
            ...(auditNote ? { notes: activeRecord.notes ? `${activeRecord.notes} | ${auditNote}` : auditNote } : {})
          }
        });

        const expStr = expectedReturn.toLocaleTimeString('es-PE', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'America/Lima' });
        detailMessage = `Salida a refrigerio registrada a las ${now.toLocaleTimeString('es-PE', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'America/Lima' })}. Se computan ${lunchAllowedMin} minutos reglamentarios. Hora límite de retorno: ${expStr}.`;
      }
    } else if (!record.lunchReturn) {
      // 3ra Marcación: Vuelta de Refrigerio o Reingreso Bloque 2 (Turno Partido)
      const activeRecord = record!;
      const [settings, shifts] = await Promise.all([
        getEffectiveTenantSettings(tenantId),
        ensureAndGetShifts(tenantId),
      ]);
      const shift =
        shifts.find((s) => s.id === activeRecord.shiftId) ||
        (await getEmployeeScheduleForDate(tenantId, employee.id, activeRecord.date, shifts, { isCalendarUtcDate: true })).shift ||
        shifts[0];

      punchStep = 3;
      const diffMs = now.getTime() - activeRecord.lunchOut!.getTime();
      const lunchDurationMinutes = Math.max(0, Math.round(diffMs / (60 * 1000)));

      if (shift?.isSplitShift && shift.startTime2) {
        punchLabel = '3ra Marcación: Ingreso Bloque 2';
        const start2Min = parseHHMMToMinutes(shift.startTime2, 20 * 60);
        const rawGrace = Number(settings.graceMinutes);
        const toleranceMin = Number.isFinite(rawGrace) && rawGrace >= 0
          ? rawGrace
          : Math.max(0, Number(shift.toleranceMinutes ?? 15));
        const limit2Min = start2Min + toleranceMin;
        let effectiveNowMin = limaNow.totalMinutes;
        if (effectiveNowMin < start2Min - 360) effectiveNowMin += 24 * 60;
        const block2Late = effectiveNowMin > limit2Min ? (effectiveNowMin - start2Min) : 0;

        const newLate = (activeRecord.lateMinutes || 0) + block2Late;
        const status = newLate > 0 ? 'LATE' : activeRecord.status;

        record = await prisma.attendanceRecord.update({
          where: { id: activeRecord.id },
          data: {
            lunchReturn: now,
            lunchDurationMinutes,
            lunchExcessMinutes: 0,
            lateMinutes: newLate,
            status,
            deviceSource: device,
            ...(auditNote ? { notes: activeRecord.notes ? `${activeRecord.notes} | ${auditNote}` : auditNote } : {})
          }
        });

        detailMessage = `Reingreso de Bloque 2 registrado a las ${now.toLocaleTimeString('es-PE', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'America/Lima' })} [Inicio programado: ${shift.startTime2}]. ${block2Late > 0 ? `(Tardanza Bloque 2: +${block2Late} min)` : '(✓ Puntual)'}`;
      } else {
        punchLabel = '3ra Marcación: Vuelta de Refrigerio';
        const { lunchAllowedMin, lunchGraceMin, lunchExcessAsLate } = resolveLunchRules(settings);
        const lunchExcessMinutes = lunchDurationMinutes > (lunchAllowedMin + lunchGraceMin)
          ? Math.max(0, lunchDurationMinutes - lunchAllowedMin)
          : 0;

        const currentLate = activeRecord.lateMinutes || 0;
        const newLate = lunchExcessAsLate ? (currentLate + lunchExcessMinutes) : currentLate;
        const status = newLate > 0 ? 'LATE' : activeRecord.status;

        record = await prisma.attendanceRecord.update({
          where: { id: activeRecord.id },
          data: {
            lunchReturn: now,
            lunchDurationMinutes,
            lunchExcessMinutes,
            lateMinutes: newLate,
            status,
            deviceSource: device,
            ...(auditNote ? { notes: activeRecord.notes ? `${activeRecord.notes} | ${auditNote}` : auditNote } : {})
          }
        });

        detailMessage = `Vuelta de refrigerio registrada a las ${now.toLocaleTimeString('es-PE', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'America/Lima' })}. Duración: ${lunchDurationMinutes} min ${lunchExcessMinutes > 0 ? `(⚠️ Exceso de refrigerio: +${lunchExcessMinutes} min)` : `(✓ Cumplió los ${lunchAllowedMin} min reglamentarios)`}.`;
      }
    } else if (!record.checkOut) {
      // 4ta Marcación: Salida de la Jornada (o Salida Final Bloque 2)
      punchStep = 4;
      punchLabel = '4ta Marcación: Salida de la Jornada';

      // Usar el turno exacto asignado al iniciar la jornada (soporta cruce de medianoche y turno partido)
      const activeRecord = record!;
      const [settings, shifts] = await Promise.all([
        getEffectiveTenantSettings(tenantId),
        ensureAndGetShifts(tenantId),
      ]);
      const { lunchAllowedMin } = resolveLunchRules(settings);
      const shift =
        shifts.find((s) => s.id === activeRecord.shiftId) ||
        (await getEmployeeScheduleForDate(tenantId, employee.id, activeRecord.date, shifts, { isCalendarUtcDate: true })).shift ||
        shifts[0];

      const effectiveEndTime = shift.isSplitShift && shift.endTime2 ? shift.endTime2 : (shift.endTime || '15:00');
      const scheduledStartMin = parseHHMMToMinutes(shift.startTime, 7 * 60);
      let scheduledEndMin = parseHHMMToMinutes(effectiveEndTime, 15 * 60);
      let effectiveCurrentMin = limaNow.totalMinutes;

      if (scheduledEndMin <= scheduledStartMin) {
        scheduledEndMin += 24 * 60;
        if (effectiveCurrentMin < scheduledStartMin - 120) {
          effectiveCurrentMin += 24 * 60;
        }
      }

      // Salida antes de hora (earlyLeaveMinutes)
      const earlyBlockFinal = effectiveCurrentMin < scheduledEndMin ? (scheduledEndMin - effectiveCurrentMin) : 0;
      const earlyLeaveMinutes = (activeRecord.earlyLeaveMinutes || 0) + earlyBlockFinal;

      const totalMinutes = Math.round((now.getTime() - activeRecord.checkIn!.getTime()) / (60 * 1000));
      let effectiveWorkMinutes = 0;
      let normalDurationMinutes = 480;

      if (shift.isSplitShift) {
        const unpaidGapMinutes = activeRecord.lunchOut && activeRecord.lunchReturn
          ? Math.max(0, Math.round((activeRecord.lunchReturn.getTime() - activeRecord.lunchOut.getTime()) / (60 * 1000)))
          : 0;
        effectiveWorkMinutes = Math.max(0, totalMinutes - unpaidGapMinutes - (shift.breakMinutes || 0));
        normalDurationMinutes = Math.max(60, Math.round(((shift.durationHours || 8) * 60) - (shift.breakMinutes || 0)));
      } else {
        const defaultBreak = (shift.durationHours || 8) >= 6 ? (activeRecord.lunchDurationMinutes || shift.breakMinutes || lunchAllowedMin) : (activeRecord.lunchDurationMinutes || 0);
        effectiveWorkMinutes = Math.max(0, totalMinutes - defaultBreak);
        normalDurationMinutes = Math.max(60, ((shift.durationHours || 8) * 60) - ((shift.durationHours || 8) >= 6 ? (shift.breakMinutes || 0) : 0));
      }

      const overtimeMinutes = Math.max(0, effectiveWorkMinutes - normalDurationMinutes);
      const overtimeHours = parseFloat((overtimeMinutes / 60).toFixed(2));
      const isDsoWork = Boolean(activeRecord.notes?.includes('[TRABAJO EN DSO]'));
      const holidayOvertimeHours = isDsoWork ? parseFloat((effectiveWorkMinutes / 60).toFixed(2)) : (activeRecord.holidayOvertimeHours || 0);

      record = await prisma.attendanceRecord.update({
        where: { id: activeRecord.id },
        data: {
          checkOut: now,
          effectiveHours: parseFloat((effectiveWorkMinutes / 60).toFixed(2)),
          overtimeHours,
          holidayOvertimeHours,
          earlyLeaveMinutes,
          deviceSource: device,
          ...(auditNote ? { notes: activeRecord.notes ? `${activeRecord.notes} | ${auditNote}` : auditNote } : {})
        }
      });

      detailMessage = `Salida definitiva de la jornada registrada a las ${now.toLocaleTimeString('es-PE', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'America/Lima' })} [Turno: ${shift.name}]. ${overtimeHours > 0 ? `(+${overtimeHours} hrs extras computables)` : earlyLeaveMinutes > 0 ? `(⚠️ Salida anticipada: -${earlyLeaveMinutes} min)` : '(Jornada completada puntual)'}.`;
    } else {
      // 5ta Marcación: BLOQUEO POR LÍMITE DE 4 MARCACIONES
      res.status(400).json({
        success: false,
        code: 'ATTENDANCE_LIMIT_REACHED',
        message: `El colaborador ${employee.fullName} ya completó sus 4 marcaciones reglamentarias de hoy (1° Ingreso, 2° Salida Refrigerio, 3° Retorno Refrigerio y 4° Salida de Jornada). Jornada completada.`,
        data: {
          punchStep: 4,
          punchLabel: 'Jornada Completa (4/4)',
          isCompleted: true,
          record,
          employee: {
            id: employee.id,
            fullName: employee.fullName,
            documentNumber: employee.documentNumber,
            position: employee.position,
            department: employee.department
          }
        }
      });
      return;
    }

    // Log de auditoría inalterable en PostgreSQL para toda marcación real (Kiosko, Portal o Manual RRHH - D.S. N° 004-2006-TR)
    if (record) {
      await prisma.auditLog.create({
        data: {
          tenantId,
          userId: req.user?.id,
          userEmail: req.user?.email || manualAuthorizerName || req.user?.kioskDeviceName || 'kiosk-terminal',
          userRole: req.user?.role || 'HR_MANAGER',
          action: device === 'MANUAL_RRHH' ? 'ATTENDANCE_MANUAL_PUNCH' : 'ATTENDANCE_KIOSK_PUNCH',
          resource: 'ATTENDANCE',
          details: JSON.stringify({
            recordId: record.id,
            employeeId: employee.id,
            fullName: employee.fullName,
            documentNumber: employee.documentNumber,
            date: record.date.toISOString().slice(0, 10),
            punchStep,
            punchLabel,
            device,
            authorizerName: manualAuthorizerName || req.user?.kioskDeviceName || null,
            reason: device === 'MANUAL_RRHH' ? String(justification || '').trim() : `Marcación biométrica/kiosko (${device})`,
            before: beforePunchSnapshot,
            after: {
              checkIn: record.checkIn,
              lunchOut: record.lunchOut,
              lunchReturn: record.lunchReturn,
              checkOut: record.checkOut,
              status: record.status,
              lateMinutes: record.lateMinutes,
            },
          }),
        },
      }).catch(() => {});
    }

    res.json({
      success: true,
      message: `${punchLabel} para ${employee.fullName}: ${detailMessage}`,
      data: {
        punchStep,
        punchLabel,
        serverTime: now.toISOString(),
        record,
        employee: {
          id: employee.id,
          fullName: employee.fullName,
          documentNumber: employee.documentNumber,
          position: employee.position,
          department: employee.department,
        }
      }
    });
    } finally {
      inFlightAttendancePunches.delete(lockKey);
    }
  } catch (error: any) {
    console.error('Error al registrar marcación:', error);
    res.status(500).json({ success: false, message: 'Error interno al registrar marcación.' });
  }
});

// PATCH /api/v1/tenant/attendance/:recordId/correct - Corrección controlada con contraseña + Log de Auditoría SUNAFIL (D.S. 004-2006-TR)
router.patch('/attendance/:recordId/correct', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { recordId } = req.params;
    const { checkInTime, lunchOutTime, lunchReturnTime, checkOutTime, status, reason, managerPassword } = req.body || {};

    if (!reason || String(reason).trim().length < 5) {
      res.status(400).json({ success: false, message: 'Ingrese el motivo de la corrección (mínimo 5 caracteres).' });
      return;
    }
    if (!managerPassword || !String(managerPassword).trim()) {
      res.status(400).json({ success: false, message: 'Ingrese contraseña de supervisor para autorizar la corrección.' });
      return;
    }

    const authCheck = await verifySupervisorPassword(tenantId, req.user, String(managerPassword));
    if (!authCheck.ok) {
      res.status(403).json({ success: false, message: 'Contraseña de supervisor incorrecta.' });
      return;
    }

    const existing = await prisma.attendanceRecord.findFirst({
      where: { id: recordId, tenantId },
      include: { employee: { select: { id: true, fullName: true, documentNumber: true } } },
    });
    if (!existing) {
      res.status(404).json({ success: false, message: 'Registro de asistencia no encontrado.' });
      return;
    }

    const beforeSnapshot = {
      checkIn: existing.checkIn,
      lunchOut: existing.lunchOut,
      lunchReturn: existing.lunchReturn,
      checkOut: existing.checkOut,
      status: existing.status,
      lateMinutes: existing.lateMinutes,
      earlyLeaveMinutes: existing.earlyLeaveMinutes,
      effectiveHours: existing.effectiveHours,
      overtimeHours: existing.overtimeHours,
    };

    const baseUtc = new Date(existing.date);
    const y = baseUtc.getUTCFullYear();
    const m = baseUtc.getUTCMonth();
    const d = baseUtc.getUTCDate();

    const parseLimaTimeOnRecordDate = (hhmm: unknown, refStart?: Date | null): Date | null => {
      if (hhmm === null || hhmm === '') return null;
      if (typeof hhmm !== 'string') return undefined as any;
      const match = hhmm.trim().match(/^(\d{1,2}):(\d{2})$/);
      if (!match) return undefined as any;
      const hh = Math.min(23, Math.max(0, parseInt(match[1], 10)));
      const mm = Math.min(59, Math.max(0, parseInt(match[2], 10)));
      let dt = new Date(Date.UTC(y, m, d, hh + 5, mm, 0, 0));
      if (refStart && dt.getTime() < refStart.getTime()) {
        dt = new Date(dt.getTime() + 24 * 60 * 60 * 1000);
      }
      return dt;
    };

    const nextCheckIn = checkInTime !== undefined ? parseLimaTimeOnRecordDate(checkInTime) : existing.checkIn;
    const nextLunchOut = lunchOutTime !== undefined ? parseLimaTimeOnRecordDate(lunchOutTime, nextCheckIn) : existing.lunchOut;
    const nextLunchReturn = lunchReturnTime !== undefined ? parseLimaTimeOnRecordDate(lunchReturnTime, nextLunchOut || nextCheckIn) : existing.lunchReturn;
    const nextCheckOut = checkOutTime !== undefined ? parseLimaTimeOnRecordDate(checkOutTime, nextCheckIn) : existing.checkOut;

    if ([nextCheckIn, nextLunchOut, nextLunchReturn, nextCheckOut].some((v) => v === undefined)) {
      res.status(400).json({ success: false, message: 'Formato de hora inválido. Use HH:MM (24 horas).' });
      return;
    }

    const [settings, shifts, scheduledForDay] = await Promise.all([
      getEffectiveTenantSettings(tenantId),
      ensureAndGetShifts(tenantId),
      getEmployeeScheduleForDate(tenantId, existing.employeeId, existing.date, undefined, { isCalendarUtcDate: true }),
    ]);
    const shift =
      (scheduledForDay.source === 'SPECIFIC_DATE' && !scheduledForDay.isRestDay && scheduledForDay.shift)
        ? scheduledForDay.shift
        : (shifts.find((s) => s.id === existing.shiftId) || scheduledForDay.shift || shifts[0]);

    const { lunchAllowedMin, lunchGraceMin, lunchExcessAsLate } = resolveLunchRules(settings);

    let lunchDurationMinutes = existing.lunchDurationMinutes || 0;
    let lunchExcessMinutes = existing.lunchExcessMinutes || 0;
    if (nextLunchOut && nextLunchReturn) {
      lunchDurationMinutes = Math.max(0, Math.round((nextLunchReturn.getTime() - nextLunchOut.getTime()) / (60 * 1000)));
      lunchExcessMinutes = !shift?.isSplitShift && lunchDurationMinutes > (lunchAllowedMin + lunchGraceMin)
        ? Math.max(0, lunchDurationMinutes - lunchAllowedMin)
        : 0;
    }

    let lateMinutes = existing.lateMinutes || 0;
    let earlyLeaveMinutes = existing.earlyLeaveMinutes || 0;
    let effectiveHours = existing.effectiveHours || 0;
    let overtimeHours = existing.overtimeHours || 0;

    const rawGrace = Number(settings.graceMinutes);
    const tolMin = Number.isFinite(rawGrace) && rawGrace >= 0
      ? rawGrace
      : Math.max(0, Number(shift?.toleranceMinutes ?? 15));

    if (nextCheckIn && shift) {
      const ciLima = getLimaDateInfo(nextCheckIn);
      const schedStartMin = parseHHMMToMinutes(shift.startTime, 8 * 60);
      const entryLate = ciLima.totalMinutes > (schedStartMin + tolMin) ? (ciLima.totalMinutes - schedStartMin) : 0;
      let block2Late = 0;
      if (shift.isSplitShift && shift.startTime2 && nextLunchReturn) {
        const lrLima = getLimaDateInfo(nextLunchReturn);
        const start2Min = parseHHMMToMinutes(shift.startTime2, 20 * 60);
        let effLrMin = lrLima.totalMinutes;
        if (effLrMin < start2Min - 360) effLrMin += 24 * 60;
        block2Late = effLrMin > (start2Min + tolMin) ? (effLrMin - start2Min) : 0;
      }
      lateMinutes = entryLate + block2Late + (lunchExcessAsLate ? lunchExcessMinutes : 0);
    }

    if (nextCheckIn && nextCheckOut && shift) {
      const totalMin = Math.max(0, Math.round((nextCheckOut.getTime() - nextCheckIn.getTime()) / (60 * 1000)));
      let effMin = 0;
      let normalMin = 480;
      let earlyBlock1 = 0;

      if (shift.isSplitShift) {
        const unpaidGapMinutes = nextLunchOut && nextLunchReturn
          ? Math.max(0, Math.round((nextLunchReturn.getTime() - nextLunchOut.getTime()) / (60 * 1000)))
          : 0;
        effMin = Math.max(0, totalMin - unpaidGapMinutes - (shift.breakMinutes || 0));
        normalMin = Math.max(60, Math.round(((shift.durationHours || 8) * 60) - (shift.breakMinutes || 0)));
        if (nextLunchOut) {
          const loLima = getLimaDateInfo(nextLunchOut);
          const b1EndMin = parseHHMMToMinutes(shift.endTime, 17 * 60);
          earlyBlock1 = loLima.totalMinutes < b1EndMin ? (b1EndMin - loLima.totalMinutes) : 0;
        }
      } else {
        const breakDeduction = (shift.durationHours || 8) >= 6 ? (lunchDurationMinutes || shift.breakMinutes || lunchAllowedMin) : 0;
        effMin = Math.max(0, totalMin - breakDeduction);
        normalMin = Math.max(60, ((shift.durationHours || 8) * 60) - ((shift.durationHours || 8) >= 6 ? (shift.breakMinutes || 0) : 0));
      }
      effectiveHours = parseFloat((effMin / 60).toFixed(2));
      overtimeHours = parseFloat((Math.max(0, effMin - normalMin) / 60).toFixed(2));

      const coLima = getLimaDateInfo(nextCheckOut);
      const effEndStr = shift.isSplitShift && shift.endTime2 ? shift.endTime2 : (shift.endTime || '17:00');
      let schedEnd = parseHHMMToMinutes(effEndStr, 17 * 60);
      const schedStart = parseHHMMToMinutes(shift.startTime, 8 * 60);
      let actualEnd = coLima.totalMinutes;
      if (schedEnd <= schedStart) {
        schedEnd += 24 * 60;
        if (actualEnd < schedStart - 120) actualEnd += 24 * 60;
      }
      const earlyBlockFinal = actualEnd < schedEnd ? (schedEnd - actualEnd) : 0;
      earlyLeaveMinutes = earlyBlock1 + earlyBlockFinal;
    }

    const allowedStatuses = ['PRESENT', 'LATE', 'ABSENT', 'EXCUSED', 'HOLIDAY', 'VACATION'];
    const nextStatus = typeof status === 'string' && allowedStatuses.includes(status)
      ? status
      : (lateMinutes > 0 ? 'LATE' : (nextCheckIn ? 'PRESENT' : existing.status));

    const cleanReason = String(reason).trim();
    const auditTag = `[CORRECCIÓN SUNAFIL] Por: ${authCheck.authorizerName} • Motivo: ${cleanReason}`;
    const updated = await prisma.attendanceRecord.update({
      where: { id: existing.id },
      data: {
        shiftId: shift?.id || existing.shiftId,
        checkIn: nextCheckIn,
        lunchOut: nextLunchOut,
        lunchReturn: nextLunchReturn,
        checkOut: nextCheckOut,
        lunchDurationMinutes,
        lunchExcessMinutes,
        lateMinutes,
        earlyLeaveMinutes,
        effectiveHours,
        overtimeHours,
        status: nextStatus,
        deviceSource: 'MANUAL_RRHH',
        notes: existing.notes ? `${existing.notes} | ${auditTag}` : auditTag,
      },
      include: {
        employee: {
          select: { id: true, fullName: true, documentType: true, documentNumber: true, position: true, department: true, status: true },
        },
      },
    });

    await prisma.auditLog.create({
      data: {
        tenantId,
        userId: req.user?.id,
        userEmail: req.user?.email || authCheck.authorizerName,
        userRole: req.user?.role || 'HR_MANAGER',
        action: 'ATTENDANCE_CORRECTED',
        resource: 'ATTENDANCE',
        details: JSON.stringify({
          recordId: existing.id,
          employeeId: existing.employeeId,
          fullName: existing.employee?.fullName,
          documentNumber: existing.employee?.documentNumber,
          date: existing.date.toISOString().slice(0, 10),
          authorizerName: authCheck.authorizerName,
          reason: cleanReason,
          before: beforeSnapshot,
          after: {
            checkIn: updated.checkIn,
            lunchOut: updated.lunchOut,
            lunchReturn: updated.lunchReturn,
            checkOut: updated.checkOut,
            status: updated.status,
            lateMinutes: updated.lateMinutes,
            earlyLeaveMinutes: updated.earlyLeaveMinutes,
            effectiveHours: updated.effectiveHours,
            overtimeHours: updated.overtimeHours,
          },
        }),
      },
    }).catch(() => {});

    res.json({
      success: true,
      message: `Corrección registrada con traza de auditoría SUNAFIL para ${existing.employee?.fullName}.`,
      data: updated,
    });
  } catch (error: any) {
    console.error('Error al corregir marcación:', error);
    res.status(500).json({ success: false, message: 'Error al registrar la corrección de asistencia.' });
  }
});

// GET /api/v1/tenant/attendance/audit-logs - Historial inalterable de cambios en marcaciones (D.S. N° 004-2006-TR)
router.get('/attendance/audit-logs', requireModuleAccess('attendance', 'READ'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const logs = await prisma.auditLog.findMany({
      where: { tenantId, resource: 'ATTENDANCE' },
      orderBy: { createdAt: 'desc' },
      take: 300,
    });

    const formatted = logs.map((l) => {
      let parsed: any = null;
      try { parsed = l.details ? JSON.parse(l.details) : null; } catch {}
      return {
        id: l.id,
        action: l.action,
        userEmail: l.userEmail,
        userRole: l.userRole,
        createdAt: l.createdAt,
        details: parsed || l.details,
      };
    });

    res.json({ success: true, data: formatted });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al consultar historial de auditoría.' });
  }
});

// POST /api/v1/tenant/attendance/auto-detect-absences - Detectar faltas injustificadas de una fecha según programación semanal
router.post('/attendance/auto-detect-absences', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const limaNow = getLimaDateInfo(new Date());
    const dateIso = typeof req.body?.date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(req.body.date.trim())
      ? req.body.date.trim()
      : limaNow.dateStr;
    const targetUtc = new Date(`${dateIso}T00:00:00.000Z`);

    const [employees, shifts, existingRecords, vacRecords] = await Promise.all([
      prisma.employee.findMany({ where: { tenantId, status: 'ACTIVE' } }),
      ensureAndGetShifts(tenantId),
      prisma.attendanceRecord.findMany({ where: { tenantId, date: targetUtc } }),
      BenefitsService.getVacationRecords(tenantId).catch(() => []),
    ]);

    const existingEmpIds = new Set(existingRecords.map((r) => r.employeeId));
    let createdCount = 0;

    for (const emp of employees) {
      if (existingEmpIds.has(emp.id)) continue;
      const hireIso = new Date(emp.hireDate).toISOString().slice(0, 10);
      if (hireIso > dateIso) continue;

      const onVac = vacRecords.some((v) => v.employeeId === emp.id && v.grantType === 'GOCE_FISICO' && dateIso >= v.startDate && dateIso <= v.endDate);
      if (onVac) continue;

      const sched = await getEmployeeScheduleForDate(tenantId, emp.id, targetUtc, shifts, { isCalendarUtcDate: true });
      if (sched.isRestDay || !sched.shift) continue;

      await prisma.attendanceRecord.create({
        data: {
          tenantId,
          employeeId: emp.id,
          shiftId: sched.shift.id,
          date: targetUtc,
          status: 'ABSENT',
          deviceSource: 'MANUAL',
          notes: `Falta detectada automáticamente (${dateIso} - Sin marcación en turno ${sched.shift.name})`,
        },
      }).catch(() => {});
      createdCount++;
    }

    if (createdCount > 0) {
      await prisma.auditLog.create({
        data: {
          tenantId,
          userId: req.user?.id,
          userEmail: req.user?.email || 'system',
          userRole: req.user?.role || 'HR_MANAGER',
          action: 'ATTENDANCE_AUTO_ABSENCE_DETECTED',
          resource: 'ATTENDANCE',
          details: JSON.stringify({ date: dateIso, createdCount }),
        },
      }).catch(() => {});
    }

    res.json({
      success: true,
      message: createdCount > 0
        ? `Se detectaron ${createdCount} falta(s) injustificada(s) para el ${dateIso}.`
        : `No hay faltas pendientes por detectar para el ${dateIso}.`,
      data: { date: dateIso, createdCount },
    });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al detectar faltas injustificadas.' });
  }
});

// ==========================================
// 10. GESTIÓN DE USUARIOS Y ROLES (RBAC)
// ==========================================

const ROLE_ALIAS_MAP: Record<string, string> = {
  HR_ADMIN: 'TENANT_ADMIN',
  HR_ASSISTANT: 'ATTENDANCE_SUPERVISOR',
  ACCOUNTANT: 'PAYROLL_ANALYST',
};

function normalizeUserRoleInput(rawRole: unknown): unknown {
  if (typeof rawRole !== 'string') return rawRole;
  const upper = rawRole.trim().toUpperCase();
  return ROLE_ALIAS_MAP[upper] || upper;
}

const createUserSchema = z.object({
  email: z.string().email('Formato de correo inválido'),
  fullName: z.string().min(2, 'El nombre debe tener al menos 2 caracteres'),
  password: z.string().min(6, 'La contraseña debe tener al menos 6 caracteres'),
  role: z.enum(['TENANT_ADMIN', 'HR_MANAGER', 'PAYROLL_ANALYST', 'ATTENDANCE_SUPERVISOR', 'EMPLOYEE']),
  documentNumber: z.string().optional(),
});

const updateUserSchema = z.object({
  fullName: z.string().min(2).optional(),
  role: z.enum(['TENANT_ADMIN', 'HR_MANAGER', 'PAYROLL_ANALYST', 'ATTENDANCE_SUPERVISOR', 'EMPLOYEE']).optional(),
  isActive: z.boolean().optional(),
  password: z.string().min(6).optional(),
});

// GET /api/v1/tenant/users - Listar usuarios del tenant (respeta RBAC de Seguridad)
router.get('/users', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);

    if (!tenantId) {
      res.status(400).json({ success: false, message: 'No se pudo identificar la empresa asociada.' });
      return;
    }

    const permLevel = await getUserModulePermission(req.user?.role || 'EMPLOYEE', 'settings');
    const whereClause: any = { tenantId };
    if (req.user?.role !== 'SUPER_ADMIN' && permLevel !== 'TOTAL' && permLevel !== 'READ') {
      if (req.user?.role === 'HR_MANAGER') {
        whereClause.OR = [{ role: 'EMPLOYEE' }, { id: req.user?.id }];
      } else {
        whereClause.id = req.user?.id;
      }
    }

    const rawUsers = await prisma.user.findMany({
      where: whereClause,
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        isActive: true,
        lastLoginAt: true,
        createdAt: true,
        updatedAt: true,
        employee: { select: { documentNumber: true } },
      },
      orderBy: { createdAt: 'desc' },
    });

    const users = rawUsers.map((u) => ({
      id: u.id,
      email: u.email,
      fullName: u.fullName,
      role: u.role,
      documentNumber: u.employee?.documentNumber || null,
      isActive: u.isActive,
      lastLoginAt: u.lastLoginAt,
      createdAt: u.createdAt,
      updatedAt: u.updatedAt,
    }));

    res.json({ success: true, data: users });
  } catch (error: any) {
    console.error('Error al obtener usuarios del tenant:', error);
    res.status(500).json({ success: false, message: 'Error interno al obtener usuarios.' });
  }
});

// POST /api/v1/tenant/users - Crear nuevo usuario
router.post('/users', authenticate, requireRoles('SUPER_ADMIN', 'TENANT_ADMIN', 'HR_MANAGER'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const normalizedBody = {
      ...(req.body || {}),
      role: normalizeUserRoleInput(req.body?.role),
    };
    const parse = createUserSchema.safeParse(normalizedBody);
    if (!parse.success) {
      res.status(400).json({
        success: false,
        message: parse.error.errors[0]?.message || 'Datos de usuario inválidos.',
        errors: parse.error.errors,
      });
      return;
    }

    const tenantId =
      req.user?.role === 'SUPER_ADMIN' && (req.body?.tenantId || req.query?.tenantId)
        ? String(req.body?.tenantId || req.query?.tenantId)
        : getTenantId(req);

    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Empresa no especificada.' });
      return;
    }

    const { email, fullName, password, role, documentNumber } = parse.data;
    if (req.user?.role === 'HR_MANAGER' && role !== 'EMPLOYEE') {
      res.status(403).json({ success: false, message: 'El perfil Jefe de RRHH solo puede crear cuentas de Colaborador (EMPLOYEE).' });
      return;
    }
    const cleanEmail = email.trim().toLowerCase();

    const existing = await prisma.user.findUnique({
      where: { email: cleanEmail },
    });
    if (existing) {
      res.status(409).json({ success: false, message: `Ya existe un usuario registrado con el correo ${cleanEmail}.` });
      return;
    }

    let linkedEmployeeId: string | undefined;
    let linkedDocNum: string | null = null;
    if (role === 'EMPLOYEE') {
      const candidateDoc = (documentNumber || cleanEmail.split('@')[0] || '').trim();
      const matchedEmp = candidateDoc
        ? await prisma.employee.findFirst({
            where: { tenantId, documentNumber: candidateDoc },
            select: { id: true, documentNumber: true },
          })
        : null;
      if (matchedEmp) {
        const alreadyLinked = await prisma.user.findFirst({
          where: { employeeId: matchedEmp.id },
          select: { id: true },
        });
        if (!alreadyLinked) {
          linkedEmployeeId = matchedEmp.id;
          linkedDocNum = matchedEmp.documentNumber;
        }
      }
    }

    const passwordHash = await bcrypt.hash(password, 10);

    const newUser = await prisma.user.create({
      data: {
        email: cleanEmail,
        fullName: fullName.trim(),
        passwordHash,
        role,
        isActive: true,
        tenantId,
        employeeId: linkedEmployeeId || null,
      },
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        isActive: true,
        createdAt: true,
      },
    });

    // Auditoría
    try {
      await prisma.auditLog.create({
        data: {
          tenantId,
          userId: req.user?.id,
          userEmail: req.user?.email || 'system',
          userRole: req.user?.role || 'SYSTEM',
          action: 'USER_CREATE',
          resource: 'USERS',
          ipAddress: req.ip || null,
          userAgent: req.headers['user-agent'] || null,
          details: JSON.stringify({ createdUser: newUser.email, role: newUser.role }),
        },
      });
    } catch (auditErr) {
      console.warn('Audit log creation failed:', auditErr);
    }

    res.status(201).json({
      success: true,
      message: `Usuario ${newUser.fullName} creado exitosamente con el rol ${role}.`,
      data: { ...newUser, documentNumber: linkedDocNum },
    });
  } catch (error: any) {
    console.error('Error al crear usuario en tenant:', error);
    res.status(500).json({ success: false, message: 'Error interno al registrar usuario.' });
  }
});

// PUT /api/v1/tenant/users/:id - Actualizar usuario
router.put('/users/:id', authenticate, requireRoles('SUPER_ADMIN', 'TENANT_ADMIN', 'HR_MANAGER'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { id } = req.params;
    const normalizedBody = {
      ...(req.body || {}),
      ...(req.body?.role !== undefined ? { role: normalizeUserRoleInput(req.body.role) } : {}),
    };
    const parse = updateUserSchema.safeParse(normalizedBody);
    if (!parse.success) {
      res.status(400).json({ success: false, message: 'Datos de actualización inválidos.' });
      return;
    }

    const existing = await prisma.user.findUnique({ where: { id } });
    if (!existing) {
      res.status(404).json({ success: false, message: 'Usuario no encontrado.' });
      return;
    }

    if (req.user?.role !== 'SUPER_ADMIN' && existing.tenantId !== req.user?.tenantId) {
      res.status(403).json({ success: false, message: 'No tiene permisos para modificar este usuario.' });
      return;
    }
    if (req.user?.role === 'HR_MANAGER' && (existing.role !== 'EMPLOYEE' || (parse.data.role && parse.data.role !== 'EMPLOYEE'))) {
      res.status(403).json({ success: false, message: 'El perfil Jefe de RRHH solo puede gestionar cuentas de Colaboradores.' });
      return;
    }

    const dataToUpdate: any = {};
    if (parse.data.fullName) dataToUpdate.fullName = parse.data.fullName.trim();
    if (parse.data.role) dataToUpdate.role = parse.data.role;
    if (parse.data.isActive !== undefined) dataToUpdate.isActive = parse.data.isActive;
    if (parse.data.password && parse.data.password.trim().length >= 6) {
      dataToUpdate.passwordHash = await bcrypt.hash(parse.data.password.trim(), 10);
    }

    const updated = await prisma.user.update({
      where: { id },
      data: dataToUpdate,
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        isActive: true,
        updatedAt: true,
      },
    });

    res.json({
      success: true,
      message: 'Usuario actualizado correctamente.',
      data: updated,
    });
  } catch (error: any) {
    console.error('Error al actualizar usuario:', error);
    res.status(500).json({ success: false, message: 'Error interno al actualizar usuario.' });
  }
});

// PATCH /api/v1/tenant/users/:id/toggle-status - Alternar estado activo/inactivo
router.patch('/users/:id/toggle-status', authenticate, requireRoles('SUPER_ADMIN', 'TENANT_ADMIN'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { id } = req.params;
    if (id === req.user?.id) {
      res.status(400).json({ success: false, message: 'No puedes desactivar tu propia cuenta activa.' });
      return;
    }

    const user = await prisma.user.findUnique({ where: { id } });
    if (!user) {
      res.status(404).json({ success: false, message: 'Usuario no encontrado.' });
      return;
    }

    if (req.user?.role !== 'SUPER_ADMIN' && user.tenantId !== req.user?.tenantId) {
      res.status(403).json({ success: false, message: 'No autorizado para gestionar este usuario.' });
      return;
    }

    const updated = await prisma.user.update({
      where: { id },
      data: { isActive: !user.isActive },
      select: { id: true, email: true, fullName: true, isActive: true },
    });

    res.json({
      success: true,
      message: `El usuario ${updated.fullName} ahora está ${updated.isActive ? 'ACTIVO' : 'INACTIVO'}.`,
      data: updated,
    });
  } catch (error: any) {
    console.error('Error al cambiar estado del usuario:', error);
    res.status(500).json({ success: false, message: 'Error interno al cambiar estado.' });
  }
});

// DELETE /api/v1/tenant/users/:id - Eliminar usuario
router.delete('/users/:id', authenticate, requireRoles('SUPER_ADMIN', 'TENANT_ADMIN'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { id } = req.params;
    if (id === req.user?.id) {
      res.status(400).json({ success: false, message: 'No puedes eliminar tu propia cuenta.' });
      return;
    }

    const user = await prisma.user.findUnique({ where: { id } });
    if (!user) {
      res.status(404).json({ success: false, message: 'Usuario no encontrado.' });
      return;
    }

    if (req.user?.role !== 'SUPER_ADMIN' && user.tenantId !== req.user?.tenantId) {
      res.status(403).json({ success: false, message: 'No autorizado para eliminar este usuario.' });
      return;
    }

    await prisma.user.delete({ where: { id } });

    res.json({ success: true, message: `Usuario ${user.fullName} (${user.email}) eliminado correctamente.` });
  } catch (error: any) {
    console.error('Error al eliminar usuario:', error);
    res.status(500).json({ success: false, message: 'Error interno al eliminar usuario.' });
  }
});

// GET /api/v1/tenant/audit-logs - Historial global de auditoría de modificaciones por usuario (todos los módulos)
router.get('/audit-logs', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const role = String(req.user?.role || '').toUpperCase();
    const settingsPerm = await getUserModulePermission(role, 'settings');
    const isPrivileged = ['SUPER_ADMIN', 'TENANT_ADMIN', 'HR_MANAGER', 'PAYROLL_ANALYST'].includes(role) || settingsPerm !== 'NONE';
    if (!isPrivileged) {
      res.status(403).json({ success: false, message: 'No tienes permisos para auditar logs del sistema.' });
      return;
    }

    const data = await queryAuditLogs({
      tenantId,
      resource: typeof req.query.resource === 'string' ? req.query.resource : undefined,
      userEmail: typeof req.query.userEmail === 'string' ? req.query.userEmail : undefined,
      action: typeof req.query.action === 'string' ? req.query.action : undefined,
      from: typeof req.query.from === 'string' ? req.query.from : undefined,
      to: typeof req.query.to === 'string' ? req.query.to : undefined,
      q: typeof req.query.q === 'string' ? req.query.q : undefined,
      limit: req.query.limit ? Number(req.query.limit) : 300,
    });

    res.json({ success: true, data });
  } catch (error: any) {
    console.error('Error al consultar logs globales de auditoría:', error);
    res.status(500).json({ success: false, message: 'Error al consultar los logs de auditoría.' });
  }
});

// ==========================================
// MODO KIOSKO EXCLUSIVO (PWA + APROVISIONAMIENTO DE TABLETS / MÓVILES)
// ==========================================

const KIOSK_ONLINE_WINDOW_MS = 95 * 1000;

function enrichKioskDevicesForResponse(devices: any[], nowMs = Date.now()) {
  return (Array.isArray(devices) ? devices : []).map((d) => {
    const lastSeenMs = d?.lastSeenAt ? new Date(d.lastSeenAt).getTime() : 0;
    const disconnectedAtMs = d?.disconnectedAt ? new Date(d.disconnectedAt).getTime() : 0;
    const validLastSeen = Number.isFinite(lastSeenMs) && lastSeenMs > 0;
    const seenAfterDisconnect = !disconnectedAtMs || (validLastSeen && lastSeenMs > disconnectedAtMs);
    const lastSeenSeconds = validLastSeen ? Math.max(0, Math.floor((nowMs - lastSeenMs) / 1000)) : null;
    const isOnlineNow =
      d?.status === 'ACTIVE' &&
      d?.isConnected !== false &&
      validLastSeen &&
      seenAfterDisconnect &&
      nowMs - lastSeenMs <= KIOSK_ONLINE_WINDOW_MS;
    return {
      ...d,
      lastSeenSeconds,
      isOnlineNow,
    };
  });
}

// GET /api/v1/tenant/kiosk/devices - Listar terminales vinculadas, enlaces pendientes y PIN de supervisor
router.get('/kiosk/devices', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const settings = await ensureKioskDeviceSecret(tenantId);
    const nowMs = Date.now();
    const devices = enrichKioskDevicesForResponse(settings.kioskAuthorizedDevices || [], nowMs);
    const pending = (Array.isArray(settings.kioskPendingEnrollments) ? settings.kioskPendingEnrollments : [])
      .filter((p) => new Date(p.expiresAt).getTime() > nowMs);

    res.json({
      success: true,
      data: {
        devices,
        pendingCount: pending.length,
        pendingEnrollments: pending,
        exitPin: settings.kioskExitPin || '1234',
      },
    });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al consultar terminales autorizadas.' });
  }
});

// POST /api/v1/tenant/kiosk/provisioning-link - Generar enlace único de 1 SOLO USO para vincular 1 Tablet / Móvil específico
router.post('/kiosk/provisioning-link', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const rawName = String(req.body?.deviceName || '').trim();
    const rawModel = String(req.body?.deviceModel || '').trim();
    const rawSerial = String(req.body?.hardwareSerial || '').trim();
    const requireHardwareSpecs = req.body?.requireHardwareSpecs === true;

    if (requireHardwareSpecs && (!rawName || !rawModel || !rawSerial)) {
      res.status(400).json({
        success: false,
        message: 'Ingresa nombre del dispositivo, modelo y N° de serie para evitar vinculaciones no autorizadas.',
      });
      return;
    }

    const deviceName = rawName ? rawName.slice(0, 60) : 'Tablet / Móvil Kiosko';
    const deviceModel = rawModel ? rawModel.slice(0, 80) : undefined;
    const hardwareSerial = rawSerial ? rawSerial.slice(0, 60) : undefined;

    const settings = await ensureKioskDeviceSecret(tenantId);
    const now = new Date();
    const existingDevices = Array.isArray(settings.kioskAuthorizedDevices) ? settings.kioskAuthorizedDevices : [];
    const activePending = (Array.isArray(settings.kioskPendingEnrollments) ? settings.kioskPendingEnrollments : [])
      .filter((p) => new Date(p.expiresAt).getTime() > now.getTime())
      .slice(-19);

    if (hardwareSerial) {
      const normalizedSerial = hardwareSerial.trim().toUpperCase();
      const conflictDevice = existingDevices.find(
        (d) => (d.hardwareSerial || '').trim().toUpperCase() === normalizedSerial
      );
      if (conflictDevice) {
        res.status(409).json({
          success: false,
          message: `El N° de Serie "${hardwareSerial}" ya pertenece al equipo "${conflictDevice.name}". Usa Conectar en ese equipo o edítalo sin duplicar.`,
        });
        return;
      }
      const conflictPending = activePending.find(
        (p) => (p.hardwareSerial || '').trim().toUpperCase() === normalizedSerial
      );
      if (conflictPending) {
        res.status(409).json({
          success: false,
          message: `Ya existe una solicitud pendiente con el N° de Serie "${hardwareSerial}". Usa "Ver QR" o elimínala antes de crear otra.`,
        });
        return;
      }
    }

    const nonce = crypto.randomBytes(12).toString('hex');
    const shortCode = crypto.randomBytes(5).toString('hex').toUpperCase();
    const expiresAt = new Date(now.getTime() + 48 * 60 * 60 * 1000).toISOString();

    activePending.push({
      nonce,
      shortCode,
      name: deviceName,
      deviceModel,
      hardwareSerial,
      createdAt: now.toISOString(),
      expiresAt,
    });

    const saved = await saveTenantOperationalSettings(tenantId, {
      kioskPendingEnrollments: activePending,
    });

    const kioskToken = jwt.sign(
      {
        type: 'KIOSK_TERMINAL',
        role: 'KIOSK_TERMINAL',
        tenantId,
        secret: saved.kioskDeviceSecret,
        nonce,
      },
      config.jwtSecret,
      { expiresIn: '365d' }
    );

    res.json({
      success: true,
      data: {
        tenantId,
        kioskToken,
        shortCode,
        nonce,
        deviceName,
        deviceModel: deviceModel || null,
        hardwareSerial: hardwareSerial || null,
        activationPath: `/kiosko?k=${shortCode}`,
        enrollPath: `/kiosko?enroll=${encodeURIComponent(kioskToken)}`,
        exitPin: saved.kioskExitPin || '1234',
        devices: enrichKioskDevicesForResponse(saved.kioskAuthorizedDevices || []),
        pendingCount: activePending.length,
        pendingEnrollments: activePending,
      },
    });
  } catch (error: any) {
    console.error('Error al generar enlace Kiosko:', error);
    res.status(500).json({ success: false, message: 'Error interno al generar enlace de Kiosko.' });
  }
});

// POST /api/v1/tenant/kiosk/devices/:deviceId/reconnect-link - Reconectar una terminal YA REGISTRADA sin generar duplicados ni nuevo cupo pendiente
router.post('/kiosk/devices/:deviceId/reconnect-link', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { deviceId } = req.params;

    const settings = await ensureKioskDeviceSecret(tenantId);
    const devices = Array.isArray(settings.kioskAuthorizedDevices) ? [...settings.kioskAuthorizedDevices] : [];
    const target = devices.find((d) => d.deviceId === deviceId || d.id === deviceId);

    if (!target) {
      res.status(404).json({ success: false, message: 'Terminal Kiosko no encontrada.' });
      return;
    }

    let modified = false;
    if (target.status !== 'ACTIVE') {
      target.status = 'ACTIVE';
      modified = true;
    }
    if (target.isConnected !== true) {
      target.isConnected = true;
      modified = true;
    }
    if (!target.nonce) {
      target.nonce = crypto.randomBytes(12).toString('hex');
      modified = true;
    }
    const reconnectCode = crypto.randomBytes(5).toString('hex').toUpperCase();
    target.reconnectCode = reconnectCode;
    modified = true;

    // Si un administrador autenticado hace clic en "Conectar" directamente desde la misma tablet/móvil, adoptar su ID y huella V2 estable sin duplicar equipo
    let nextDevicesList = devices;
    if (req.body?.adoptCurrentDevice === true) {
      const headerDeviceId = String(req.headers['x-kiosk-device-id'] || '').trim();
      const headerFp = String(req.headers['x-kiosk-device-fingerprint'] || '').trim();
      const headerPlatform = String(req.headers['x-kiosk-device-platform'] || '').trim().slice(0, 80);
      const rawHeaderModel = String(req.headers['x-kiosk-device-model'] || '').trim().slice(0, 80);
      const headerModel = rawHeaderModel && rawHeaderModel !== 'K' ? rawHeaderModel : '';
      if (headerDeviceId.length >= 12 && headerFp.length >= 12) {
        if (target.deviceId !== headerDeviceId || target.fingerprintHash !== headerFp || (headerModel && !target.detectedModel)) {
          target.deviceId = headerDeviceId;
          target.fingerprintHash = headerFp;
          if (headerPlatform) target.platformLabel = headerPlatform;
          if (headerModel) {
            target.detectedModel = headerModel;
            if (!target.deviceModel) target.deviceModel = headerModel;
          }
          target.lastSeenAt = new Date().toISOString();
          delete target.disconnectedAt;
          modified = true;
        }
        const deduped = devices.filter((d) => d === target || d.deviceId !== headerDeviceId);
        if (deduped.length !== devices.length) {
          nextDevicesList = deduped;
          modified = true;
        }
      }
    }

    const saved = modified
      ? await saveTenantOperationalSettings(tenantId, { kioskAuthorizedDevices: nextDevicesList })
      : settings;

    const kioskToken = jwt.sign(
      {
        type: 'KIOSK_TERMINAL',
        role: 'KIOSK_TERMINAL',
        tenantId,
        secret: saved.kioskDeviceSecret,
        nonce: target.nonce,
        boundDeviceId: target.deviceId,
      },
      config.jwtSecret,
      { expiresIn: '365d' }
    );

    await prisma.auditLog.create({
      data: {
        tenantId,
        userId: req.user?.id,
        userEmail: req.user?.email || 'system',
        userRole: req.user?.role || 'SYSTEM',
        action: 'KIOSK_DEVICE_RECONNECT_ENABLED',
        resource: 'KIOSK_TERMINAL',
        details: JSON.stringify({ terminalCode: target.id, name: target.name }),
      },
    }).catch(() => {});

    const enrichedDevices = enrichKioskDevicesForResponse(saved.kioskAuthorizedDevices || []);
    const enrichedTarget = enrichedDevices.find((d) => d.deviceId === target.deviceId) || target;

    res.json({
      success: true,
      message: `Buscando "${target.name}" (${target.id}) para reconectar automáticamente.`,
      data: {
        tenantId,
        device: enrichedTarget,
        kioskToken,
        shortCode: reconnectCode,
        activationPath: `/kiosko?k=${reconnectCode}`,
        enrollPath: `/kiosko?enroll=${encodeURIComponent(kioskToken)}`,
        exitPin: saved.kioskExitPin || '1234',
        devices: enrichedDevices,
      },
    });
  } catch (error: any) {
    console.error('Error al generar enlace de reconexión Kiosko:', error);
    res.status(500).json({ success: false, message: 'Error interno al generar reconexión del dispositivo.' });
  }
});

// POST /api/v1/tenant/kiosk/devices/:deviceId/disconnect - Desconectar sesión activa de una terminal sin bloquearla
router.post('/kiosk/devices/:deviceId/disconnect', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { deviceId } = req.params;

    const settings = await getEffectiveTenantSettings(tenantId);
    const devices = Array.isArray(settings.kioskAuthorizedDevices) ? [...settings.kioskAuthorizedDevices] : [];
    const target = devices.find((d) => d.deviceId === deviceId || d.id === deviceId);

    if (!target) {
      res.status(404).json({ success: false, message: 'Terminal Kiosko no encontrada.' });
      return;
    }

    target.isConnected = false;
    target.disconnectedAt = new Date().toISOString();
    target.nonce = crypto.randomBytes(12).toString('hex');
    delete target.reconnectCode;

    await saveTenantOperationalSettings(tenantId, { kioskAuthorizedDevices: devices });

    res.json({
      success: true,
      message: `Dispositivo "${target.name}" desconectado correctamente.`,
      data: { devices: enrichKioskDevicesForResponse(devices) },
    });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al desconectar dispositivo Kiosko.' });
  }
});

// DELETE /api/v1/tenant/kiosk/pending/:nonce - Eliminar una solicitud pendiente (o 'ALL' para limpiar todas)
router.delete('/kiosk/pending/:nonce', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { nonce } = req.params;
    const settings = await getEffectiveTenantSettings(tenantId);
    const currentPending = Array.isArray(settings.kioskPendingEnrollments) ? settings.kioskPendingEnrollments : [];
    const nowMs = Date.now();
    const nextPending =
      nonce === 'ALL'
        ? []
        : currentPending.filter((p) => p.nonce !== nonce && new Date(p.expiresAt).getTime() > nowMs);

    await saveTenantOperationalSettings(tenantId, { kioskPendingEnrollments: nextPending });
    res.json({
      success: true,
      message: nonce === 'ALL' ? 'Solicitudes pendientes eliminadas.' : 'Solicitud pendiente eliminada.',
      data: { pendingCount: nextPending.length, pendingEnrollments: nextPending },
    });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al eliminar solicitud pendiente.' });
  }
});

// PATCH /api/v1/tenant/kiosk/devices/:deviceId - Bloquear, desbloquear o editar alias/serie de una terminal específica
router.patch('/kiosk/devices/:deviceId', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { deviceId } = req.params;
    const { status, name, deviceModel, hardwareSerial } = req.body || {};

    const settings = await getEffectiveTenantSettings(tenantId);
    const devices = Array.isArray(settings.kioskAuthorizedDevices) ? [...settings.kioskAuthorizedDevices] : [];
    const target = devices.find((d) => d.deviceId === deviceId || d.id === deviceId);

    if (!target) {
      res.status(404).json({ success: false, message: 'Terminal Kiosko no encontrada.' });
      return;
    }

    if (typeof hardwareSerial === 'string' && hardwareSerial.trim()) {
      const normalizedSn = hardwareSerial.trim().toUpperCase();
      const conflict = devices.find(
        (d) => d.deviceId !== target.deviceId && (d.hardwareSerial || '').trim().toUpperCase() === normalizedSn
      );
      if (conflict) {
        res.status(409).json({
          success: false,
          message: `El N° de Serie "${hardwareSerial.trim()}" ya está asignado a "${conflict.name}".`,
        });
        return;
      }
    }

    if (status === 'ACTIVE' || status === 'REVOKED') {
      target.status = status;
      target.disconnectedAt = new Date().toISOString();
      if (status === 'REVOKED') {
        target.isConnected = false;
        delete target.reconnectCode;
      } else {
        target.isConnected = false;
      }
    }
    if (typeof name === 'string' && name.trim()) target.name = name.trim().slice(0, 60);
    if (typeof deviceModel === 'string') {
      const cleanModel = deviceModel.trim().slice(0, 80);
      target.deviceModel = cleanModel || undefined;
    }
    if (typeof hardwareSerial === 'string') {
      const cleanSn = hardwareSerial.trim().slice(0, 60);
      target.hardwareSerial = cleanSn || undefined;
    }

    await saveTenantOperationalSettings(tenantId, { kioskAuthorizedDevices: devices });

    await prisma.auditLog.create({
      data: {
        tenantId,
        userId: req.user?.id,
        userEmail: req.user?.email || 'system',
        userRole: req.user?.role || 'SYSTEM',
        action: status === 'REVOKED' ? 'KIOSK_DEVICE_REVOKED' : 'KIOSK_DEVICE_UPDATED',
        resource: 'KIOSK_TERMINAL',
        details: JSON.stringify({ terminalCode: target.id, status: target.status, name: target.name, deviceModel: target.deviceModel, hardwareSerial: target.hardwareSerial }),
      },
    }).catch(() => {});

    res.json({
      success: true,
      message: status === 'REVOKED'
        ? `Dispositivo "${target.name}" bloqueado. Ya no podrá acceder al sistema.`
        : `Dispositivo "${target.name}" actualizado.`,
      data: { devices: enrichKioskDevicesForResponse(devices) },
    });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al actualizar estado de terminal.' });
  }
});

// DELETE /api/v1/tenant/kiosk/devices/:deviceId - Eliminar registro de una terminal revocada/descartada
router.delete('/kiosk/devices/:deviceId', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const { deviceId } = req.params;

    const settings = await getEffectiveTenantSettings(tenantId);
    const devices = Array.isArray(settings.kioskAuthorizedDevices) ? settings.kioskAuthorizedDevices : [];
    const filtered = devices.filter((d) => d.deviceId !== deviceId && d.id !== deviceId);

    await saveTenantOperationalSettings(tenantId, { kioskAuthorizedDevices: filtered });
    res.json({ success: true, message: 'Terminal eliminada de la lista de dispositivos.', data: { devices: enrichKioskDevicesForResponse(filtered) } });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al eliminar terminal.' });
  }
});

// POST /api/v1/tenant/kiosk/rotate-secret - Rotar secreto global (revoca TODAS las tablets/enlaces previos) y opcionalmente actualizar PIN
router.post('/kiosk/rotate-secret', requireModuleAccess('attendance', 'TOTAL'), async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    if (!tenantId) {
      res.status(400).json({ success: false, message: 'Se requiere X-Tenant-Id.' });
      return;
    }

    const { exitPin, rotateToken = true } = req.body || {};
    const current = await ensureKioskDeviceSecret(tenantId);
    const newSecret = rotateToken ? crypto.randomBytes(16).toString('hex') : current.kioskDeviceSecret;
    const cleanPin =
      typeof exitPin === 'string' && exitPin.trim().length >= 4 && exitPin.trim().length <= 12
        ? exitPin.trim()
        : (current.kioskExitPin || '1234');

    const currentDevices = Array.isArray(current.kioskAuthorizedDevices) ? current.kioskAuthorizedDevices : [];
    const updatedDevices = rotateToken
      ? currentDevices.map((d) => ({ ...d, status: 'REVOKED' as const }))
      : currentDevices;

    let newNonce = '';
    const nextPending = rotateToken ? [] : (Array.isArray(current.kioskPendingEnrollments) ? [...current.kioskPendingEnrollments] : []);
    if (rotateToken) {
      newNonce = crypto.randomBytes(12).toString('hex');
      const now = new Date();
      nextPending.push({
        nonce: newNonce,
        name: 'Nueva Terminal Kiosko',
        createdAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + 48 * 60 * 60 * 1000).toISOString(),
      });
    }

    const saved = await saveTenantOperationalSettings(tenantId, {
      kioskDeviceSecret: newSecret,
      kioskExitPin: cleanPin,
      kioskAuthorizedDevices: updatedDevices,
      kioskPendingEnrollments: nextPending,
    });

    await prisma.auditLog.create({
      data: {
        tenantId,
        userId: req.user?.id,
        userEmail: req.user?.email || 'system',
        userRole: req.user?.role || 'SYSTEM',
        action: rotateToken ? 'KIOSK_SECRET_ROTATED' : 'KIOSK_PIN_UPDATED',
        resource: 'KIOSK_TERMINAL',
        details: JSON.stringify({ rotateToken, pinUpdated: !!exitPin }),
      },
    }).catch(() => {});

    const kioskToken = rotateToken
      ? jwt.sign(
          {
            type: 'KIOSK_TERMINAL',
            role: 'KIOSK_TERMINAL',
            tenantId,
            secret: saved.kioskDeviceSecret,
            nonce: newNonce,
          },
          config.jwtSecret,
          { expiresIn: '365d' }
        )
      : '';

    res.json({
      success: true,
      message: rotateToken
        ? 'Todas las terminales anteriores fueron revocadas. Se generó un nuevo enlace único.'
        : 'PIN de supervisor del Kiosko actualizado.',
      data: {
        tenantId,
        kioskToken,
        activationPath: kioskToken ? `/kiosko?enroll=${encodeURIComponent(kioskToken)}` : '',
        exitPin: saved.kioskExitPin,
        devices: saved.kioskAuthorizedDevices,
      },
    });
  } catch (error: any) {
    console.error('Error al rotar secreto Kiosko:', error);
    res.status(500).json({ success: false, message: 'Error interno al actualizar seguridad de Kiosko.' });
  }
});

// Helper seguro: datos operativos reales para el Kiosko (colaboradores activos, marcaciones reales del día y turnos configurados)
async function buildKioskLiveData(tenantId: string) {
  const { utcDate } = getLimaDateInfo(new Date());
  const [settings, shifts, activeEmployees, todayRecords] = await Promise.all([
    getEffectiveTenantSettings(tenantId),
    ensureAndGetShifts(tenantId),
    prisma.employee.findMany({
      where: { tenantId, status: 'ACTIVE' },
      select: {
        id: true,
        fullName: true,
        documentType: true,
        documentNumber: true,
        position: true,
        department: true,
        birthDate: true,
        biometric: {
          select: {
            faceDescriptor: true,
            isActive: true,
            deviceSyncDate: true,
          },
        },
      },
      orderBy: { fullName: 'asc' },
    }),
    prisma.attendanceRecord.findMany({
      where: { tenantId, date: utcDate },
      include: {
        employee: {
          select: { id: true, fullName: true, documentNumber: true, position: true },
        },
      },
    }),
  ]);

  const formatLimaTime = (dt: Date) =>
    dt.toLocaleTimeString('es-PE', {
      timeZone: 'America/Lima',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    });

  type KioskFeedItem = {
    ts: number;
    employeeName: string;
    documentNumber: string;
    step: string;
    time: string;
    status: 'on_time' | 'late' | 'break' | 'checkout';
    statusLabel: string;
  };
  const events: KioskFeedItem[] = [];

  for (const r of todayRecords) {
    const empName = r.employee?.fullName || 'Colaborador';
    const docNum = r.employee?.documentNumber || '';
    if (r.checkIn) {
      const lateMin = Number(r.lateMinutes || 0);
      events.push({
        ts: r.checkIn.getTime(),
        employeeName: empName,
        documentNumber: docNum,
        step: 'Ingreso',
        time: formatLimaTime(r.checkIn),
        status: lateMin > 0 ? 'late' : 'on_time',
        statusLabel: lateMin > 0 ? `Tardanza (+${lateMin}m)` : 'Puntual',
      });
    }
    if (r.lunchOut) {
      events.push({
        ts: r.lunchOut.getTime(),
        employeeName: empName,
        documentNumber: docNum,
        step: 'Salida Intermedia',
        time: formatLimaTime(r.lunchOut),
        status: 'break',
        statusLabel: 'Pausa / Corte',
      });
    }
    if (r.lunchReturn) {
      const excMin = Number(r.lunchExcessMinutes || 0);
      events.push({
        ts: r.lunchReturn.getTime(),
        employeeName: empName,
        documentNumber: docNum,
        step: 'Reingreso',
        time: formatLimaTime(r.lunchReturn),
        status: excMin > 0 ? 'late' : 'on_time',
        statusLabel: excMin > 0 ? `Exceso (+${excMin}m)` : 'Retorno puntual',
      });
    }
    if (r.checkOut) {
      const ot = Number(r.overtimeHours || 0);
      events.push({
        ts: r.checkOut.getTime(),
        employeeName: empName,
        documentNumber: docNum,
        step: 'Salida Final',
        time: formatLimaTime(r.checkOut),
        status: 'checkout',
        statusLabel: ot > 0 ? `+${ot}h extra` : 'Salida',
      });
    }
  }

  events.sort((a, b) => b.ts - a.ts);
  const recentPunches = events.slice(0, 12).map(({ ts: _ts, ...rest }) => rest);

  return {
    employees: activeEmployees.map((e) => {
      const bioPhoto = e.biometric?.isActive && e.biometric?.faceDescriptor ? e.biometric.faceDescriptor : undefined;
      return {
        id: e.id,
        fullName: e.fullName,
        documentType: e.documentType || '01',
        documentNumber: e.documentNumber,
        position: e.position,
        department: e.department,
        birthDate: e.birthDate ? e.birthDate.toISOString() : null,
        photoUrl: bioPhoto,
        biometricEnrolled: Boolean(bioPhoto),
        enrolledAt: e.biometric?.deviceSyncDate ? e.biometric.deviceSyncDate.toISOString() : null,
      };
    }),
    recentPunches,
    shifts: shifts.map((s) => ({
      id: s.id,
      code: s.code,
      name: s.name,
      hours: s.hours,
      isSplitShift: Boolean(s.isSplitShift),
      toleranceMinutes: s.toleranceMinutes,
      breakMinutes: s.breakMinutes,
      type: s.type,
    })),
    kioskRules: (() => {
      const rules = resolveLunchRules(settings);
      return {
        toleranceMinutes: rules.entryGraceMin,
        lunchMinutes: rules.lunchAllowedMin,
        lunchGraceMinutes: rules.lunchGraceMin,
      };
    })(),
    summary: {
      totalActiveEmployees: activeEmployees.length,
      markedTodayCount: todayRecords.length,
      totalEventsToday: events.length,
    },
  };
}

// GET /api/v1/tenant/kiosk/live-data - Obtener marcaciones reales del día y colaboradores activos en el Kiosko
router.get('/kiosk/live-data', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const role = req.user?.role || '';
    const isKioskRole = role === 'KIOSK_TERMINAL';
    const isSupervisorRole = ['SUPER_ADMIN', 'TENANT_ADMIN', 'HR_MANAGER', 'ATTENDANCE_SUPERVISOR'].includes(role);
    const hasAttendanceTotal = (await getUserModulePermission(role, 'attendance')) === 'TOTAL';

    if (!isKioskRole && !isSupervisorRole && !hasAttendanceTotal) {
      res.status(403).json({ success: false, message: 'No autorizado para consultar datos del Kiosko.' });
      return;
    }

    const tenantId = getTenantId(req);
    const liveData = await buildKioskLiveData(tenantId);
    res.json({ success: true, data: liveData });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al obtener datos en vivo del Kiosko.' });
  }
});

// GET /api/v1/tenant/kiosk/verify - Verifica si la terminal/sesión está autorizada para operar e instalar el Kiosko PWA
router.get('/kiosk/verify', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const role = req.user?.role || '';
    const isKioskRole = role === 'KIOSK_TERMINAL';
    const isSupervisorRole = ['SUPER_ADMIN', 'TENANT_ADMIN', 'HR_MANAGER', 'ATTENDANCE_SUPERVISOR'].includes(role);
    const hasAttendanceTotal = (await getUserModulePermission(role, 'attendance')) === 'TOTAL';

    if (!isKioskRole && !isSupervisorRole && !hasAttendanceTotal) {
      res.status(403).json({
        success: false,
        message: 'Esta cuenta no tiene permisos para operar o instalar una Terminal Kiosko.',
      });
      return;
    }

    const tenantId = getTenantId(req);
    const tenant = await prisma.tenant.findUnique({
      where: { id: tenantId },
      select: { id: true, businessName: true, tradeName: true, status: true },
    });

    if (!tenant || tenant.status === 'SUSPENDED') {
      res.status(403).json({ success: false, message: 'Empresa suspendida o no encontrada.' });
      return;
    }

    const liveData = await buildKioskLiveData(tenantId);

    res.json({
      success: true,
      data: {
        valid: true,
        mode: isKioskRole ? 'KIOSK_TERMINAL' : 'SUPERVISOR_SESSION',
        tenantId: tenant.id,
        businessName: tenant.businessName,
        tradeName: tenant.tradeName,
        deviceSerialCode: req.user?.kioskDeviceSerialCode || null,
        deviceName: req.user?.kioskDeviceName || null,
        hardwareSerial: req.user?.kioskHardwareSerial || null,
        resolvedDeviceId: req.user?.kioskDeviceId || null,
        liveData,
      },
    });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al verificar autorización de Kiosko.' });
  }
});

// POST /api/v1/tenant/kiosk/unlock - Valida el PIN de supervisor para desbloquear acciones del Kiosko
router.post('/kiosk/unlock', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const tenantId = getTenantId(req);
    const pin = String(req.body?.pin || '').trim();
    if (!pin) {
      res.status(400).json({ success: false, message: 'Debe ingresar el PIN de supervisor.' });
      return;
    }

    const settings = await getEffectiveTenantSettings(tenantId);
    const expectedPin = (settings.kioskExitPin || '1234').trim();

    if (pin !== expectedPin) {
      res.status(403).json({ success: false, valid: false, message: 'PIN de supervisor incorrecto.' });
      return;
    }

    res.json({ success: true, valid: true, message: 'PIN de supervisor verificado.' });
  } catch (error: any) {
    res.status(500).json({ success: false, message: 'Error al verificar PIN de supervisor.' });
  }
});

// POST /api/v1/tenant/kiosk/employees/enroll - Registrar nuevo colaborador y/o guardar enrolamiento facial desde la tablet Kiosko
router.post('/kiosk/employees/enroll', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const role = req.user?.role || '';
    const isKioskRole = role === 'KIOSK_TERMINAL';
    const isSupervisorRole = ['SUPER_ADMIN', 'TENANT_ADMIN', 'HR_MANAGER', 'ATTENDANCE_SUPERVISOR'].includes(role);
    const hasAttendanceTotal = (await getUserModulePermission(role, 'attendance')) === 'TOTAL';

    if (!isKioskRole && !isSupervisorRole && !hasAttendanceTotal) {
      res.status(403).json({ success: false, message: 'No autorizado para registrar o enrolar colaboradores desde el Kiosko.' });
      return;
    }

    const tenantId = getTenantId(req);
    const body = req.body || {};
    const mode: 'NEW' | 'EXISTING' = body.mode === 'EXISTING' ? 'EXISTING' : 'NEW';
    const cleanDoc = String(body.documentNumber || '').trim().replace(/\s+/g, '').toUpperCase();

    if (!cleanDoc && mode === 'NEW') {
      res.status(400).json({ success: false, message: 'Ingrese el DNI / documento del colaborador.' });
      return;
    }

    const rawPhoto = typeof body.photoDataUrl === 'string' ? body.photoDataUrl.trim() : '';
    const hasPhoto = Boolean(rawPhoto);
    if (hasPhoto) {
      if (!rawPhoto.startsWith('data:image/')) {
        res.status(400).json({ success: false, message: 'Formato de captura facial inválido.' });
        return;
      }
      if (rawPhoto.length > 1_800_000) {
        res.status(400).json({ success: false, message: 'La fotografía facial supera el tamaño máximo permitido.' });
        return;
      }
    }

    let employee: { id: string; fullName: string; documentNumber: string; position: string; department: string | null } | null = null;

    if (mode === 'EXISTING') {
      const empId = typeof body.employeeId === 'string' ? body.employeeId.trim() : '';
      if (empId) {
        employee = await prisma.employee.findFirst({
          where: { id: empId, tenantId, status: 'ACTIVE' },
          select: { id: true, fullName: true, documentNumber: true, position: true, department: true },
        });
      }
      if (!employee && cleanDoc) {
        employee = await prisma.employee.findFirst({
          where: { tenantId, documentNumber: cleanDoc, status: 'ACTIVE' },
          select: { id: true, fullName: true, documentNumber: true, position: true, department: true },
        });
      }
      if (!employee) {
        res.status(404).json({ success: false, message: 'Colaborador activo no encontrado.' });
        return;
      }
      if (!hasPhoto) {
        res.status(400).json({ success: false, message: 'Capture la fotografía facial antes de guardar el enrolamiento.' });
        return;
      }
    } else {
      const documentType = normalizeEmployeeDocType(body.documentType);
      if (documentType === '01') {
        if (!/^\d{8}$/.test(cleanDoc)) {
          res.status(400).json({
            success: false,
            message: `DNI inválido (ingresó ${cleanDoc.length} ${cleanDoc.length === 1 ? 'carácter' : 'caracteres'}). El DNI peruano debe tener exactamente 8 dígitos numéricos.`,
          });
          return;
        }
      } else if (!/^[A-Z0-9-]{6,20}$/.test(cleanDoc)) {
        res.status(400).json({
          success: false,
          message: 'El Carné de Extranjería / Pasaporte debe tener entre 6 y 20 caracteres alfanuméricos.',
        });
        return;
      }

      const firstName = String(body.firstName || '').trim();
      const paternalSurname = String(body.paternalSurname || '').trim();
      const maternalSurname = String(body.maternalSurname || '').trim();
      const position = String(body.position || '').trim();
      const department = String(body.department || '').trim() || 'Operaciones';
      const parsedSalary = Number(body.basicSalary);
      const basicSalary = Number.isFinite(parsedSalary) && parsedSalary >= 1230 ? parsedSalary : 1230;

      if (!firstName || !paternalSurname || !position) {
        res.status(400).json({
          success: false,
          message: 'Complete nombres, apellido paterno y cargo del colaborador.',
        });
        return;
      }

      const existing = await prisma.employee.findUnique({
        where: { tenantId_documentNumber: { tenantId, documentNumber: cleanDoc } },
        select: { id: true },
      });

      if (!existing) {
        const [tenant, activeCount] = await Promise.all([
          prisma.tenant.findUnique({ where: { id: tenantId }, select: { maxEmployees: true, status: true } }),
          prisma.employee.count({ where: { tenantId, status: { not: 'TERMINATED' } } }),
        ]);
        if (!tenant || tenant.status === 'SUSPENDED') {
          res.status(403).json({ success: false, message: 'Empresa suspendida o no encontrada.' });
          return;
        }
        if (activeCount >= tenant.maxEmployees) {
          res.status(400).json({
            success: false,
            message: `Límite máximo de colaboradores alcanzado (${tenant.maxEmployees}).`,
          });
          return;
        }
      }

      const kioskSurnameParts = [paternalSurname, maternalSurname].filter((s) => s && s.trim() !== '' && s !== '-');
      const fullName =
        kioskSurnameParts.length > 0
          ? `${kioskSurnameParts.join(' ')}, ${firstName}`.toUpperCase()
          : firstName.toUpperCase();
      employee = await prisma.employee.upsert({
        where: { tenantId_documentNumber: { tenantId, documentNumber: cleanDoc } },
        update: {
          documentType,
          firstName: firstName.toUpperCase(),
          paternalSurname: paternalSurname.toUpperCase(),
          maternalSurname: maternalSurname.toUpperCase(),
          fullName,
          position,
          department,
          basicSalary,
          status: 'ACTIVE',
          terminationDate: null,
          terminationReason: null,
        },
        create: {
          tenantId,
          documentType,
          documentNumber: cleanDoc,
          firstName: firstName.toUpperCase(),
          paternalSurname: paternalSurname.toUpperCase(),
          maternalSurname: maternalSurname.toUpperCase(),
          fullName,
          position,
          department,
          basicSalary,
          hireDate: new Date(),
          regime: 'DL_728',
          pensionSystem: 'ONP',
          status: 'ACTIVE',
        },
        select: { id: true, fullName: true, documentNumber: true, position: true, department: true },
      });

      const shiftId = typeof body.shiftId === 'string' ? body.shiftId.trim() : '';
      const restDay = typeof body.restDay === 'string' && body.restDay.trim() ? body.restDay.trim() : 'Domingo';
      if (shiftId) {
        await assignEmployeeShiftInDb(tenantId, employee.id, shiftId, restDay).catch(() => {});
      }
    }

    if (hasPhoto && employee) {
      await prisma.employeeBiometric.upsert({
        where: { employeeId: employee.id },
        update: {
          faceDescriptor: rawPhoto,
          deviceSyncDate: new Date(),
          isActive: true,
        },
        create: {
          employeeId: employee.id,
          faceDescriptor: rawPhoto,
          deviceSyncDate: new Date(),
          isActive: true,
        },
      });
    }

    await prisma.auditLog.create({
      data: {
        tenantId,
        userId: req.user?.id,
        userEmail: req.user?.email || req.user?.kioskDeviceName || 'kiosk-tablet',
        userRole: role || 'KIOSK_TERMINAL',
        action: 'KIOSK_EMPLOYEE_ENROLLED',
        resource: 'EMPLOYEE',
        details: JSON.stringify({
          mode,
          employeeId: employee.id,
          documentNumber: employee.documentNumber,
          fullName: employee.fullName,
          biometricCaptured: hasPhoto,
          kioskDeviceId: req.user?.kioskDeviceId || null,
        }),
      },
    }).catch(() => {});

    const liveData = await buildKioskLiveData(tenantId);

    res.status(mode === 'NEW' ? 201 : 200).json({
      success: true,
      message:
        mode === 'NEW'
          ? hasPhoto
            ? `Colaborador ${employee.fullName} registrado y enrolado biométricamente.`
            : `Colaborador ${employee.fullName} registrado correctamente.`
          : `Rostro de ${employee.fullName} enrolado en esta terminal.`,
      data: {
        employee: {
          ...employee,
          photoUrl: hasPhoto ? rawPhoto : undefined,
          biometricEnrolled: hasPhoto,
        },
        liveData,
      },
    });
  } catch (error: any) {
    console.error('Error al enrolar colaborador desde Kiosko:', error);
    res.status(500).json({ success: false, message: 'Error interno al guardar colaborador o enrolamiento biométrico.' });
  }
});

export default router;
