import { Router, Request, Response, NextFunction } from 'express';
import bcrypt from 'bcrypt';
import crypto from 'crypto';
import { z } from 'zod';
import { prisma } from '../../lib/prisma.js';
import { AuthRequest, authenticate, requireRoles } from '../../middleware/auth.js';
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
  getPensionRatesDecimalMap,
  TenantOperationalSettings,
} from '../../lib/system-config.js';
import { createAuditMiddleware, queryAuditLogs } from '../../lib/audit-trail.js';
import { getTenantId, normalizeEmployeeDocType } from './tenant-context.js';
import { kitchenWarehouseRouter } from './kitchen-warehouse.routes.js';
import { kioskPublicRouter, kioskProtectedRouter } from './kiosk.routes.js';
import { advancesValesRouter } from './advances-vales.routes.js';
import { attendanceRouter } from './attendance.routes.js';

const router = Router();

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

router.use(kioskPublicRouter);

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

// Sub-routers modulares de dominio (Almacén/Control Operativo y Kiosko)
router.use(kitchenWarehouseRouter);
router.use(kioskProtectedRouter);
router.use(advancesValesRouter);
router.use(attendanceRouter);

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

export default router;
