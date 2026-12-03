import { Router, Response } from 'express';
import { z } from 'zod';
import { prisma } from '../../lib/prisma.js';
import { AuthRequest, authenticate, requireSuperAdmin } from '../../middleware/auth.js';
import { queryAuditLogs } from '../../lib/audit-trail.js';

const router = Router();

// Todas las rutas de este módulo requieren explícitamente SUPER_ADMIN
router.use(authenticate, requireSuperAdmin);

// GET /api/v1/superadmin/metrics (Estadísticas globales del SaaS)
router.get('/metrics', async (_req: AuthRequest, res: Response): Promise<void> => {
  try {
    const [totalTenants, activeTenants, totalEmployees, planCounts] = await Promise.all([
      prisma.tenant.count(),
      prisma.tenant.count({ where: { status: 'ACTIVE' } }),
      prisma.employee.count({ where: { status: 'ACTIVE' } }),
      prisma.tenant.groupBy({
        by: ['plan'],
        _count: { id: true },
      }),
    ]);

    res.json({
      success: true,
      data: {
        totalTenants,
        activeTenants,
        totalUsers: totalEmployees,
        plansDistribution: planCounts.map((p) => ({
          plan: p.plan,
          count: p._count.id,
        })),
        systemHealth: 'OPERATIONAL',
        platformVersion: '1.0.0-PE',
      },
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Error al consultar métricas del SaaS.' });
  }
});

// GET /api/v1/superadmin/tenants (Listado de empresas suscritas)
router.get('/tenants', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { status, search } = req.query;

    const whereClause: any = {};
    if (status && typeof status === 'string') {
      whereClause.status = status;
    }
    if (search && typeof search === 'string') {
      whereClause.OR = [
        { businessName: { contains: search } },
        { ruc: { contains: search } },
      ];
    }

    const tenants = await prisma.tenant.findMany({
      where: whereClause,
      include: {
        _count: { select: { users: true, employees: true } },
      },
      orderBy: { createdAt: 'desc' },
    });

    res.json({
      success: true,
      data: tenants.map((t) => ({
        id: t.id,
        ruc: t.ruc,
        businessName: t.businessName,
        tradeName: t.tradeName,
        plan: t.plan,
        status: t.status,
        maxEmployees: t.maxEmployees,
        usersCount: t._count.employees,
        contactEmail: t.contactEmail,
        subdomain: (t as any).subdomain || null,
        customDomain: (t as any).customDomain || null,
        domainStatus: (t as any).domainStatus || 'ACTIVE',
        createdAt: t.createdAt,
      })),
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Error al listar clientes/tenants.' });
  }
});

function slugify(text: string): string {
  return text
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 30);
}

const createTenantSchema = z.object({
  ruc: z.string().length(11, 'El RUC debe tener exactamente 11 dígitos'),
  businessName: z.string().min(2, 'Razón Social requerida'),
  tradeName: z.string().optional().nullable(),
  plan: z.enum(['STARTER', 'PRO', 'ENTERPRISE']).default('PRO'),
  maxEmployees: z.coerce.number().int().positive().default(100),
  contactEmail: z.string().optional().nullable(),
  contactPhone: z.string().optional().nullable(),
  address: z.string().optional().nullable(),
  ubigeo: z.string().optional().nullable(),
  subdomain: z.string().optional().nullable(),
  customDomain: z.string().optional().nullable(),
});

// POST /api/v1/superadmin/tenants (Crear o actualizar empresa cliente en el SaaS)
router.post('/tenants', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const parse = createTenantSchema.safeParse(req.body);
    if (!parse.success) {
      res.status(400).json({ success: false, errors: parse.error.errors, message: 'Datos incompletos o inválidos' });
      return;
    }

    const data = parse.data;
    const suggestedSubdomain = data.subdomain ? slugify(data.subdomain) : slugify(data.tradeName || data.businessName);

    // Verificar si el RUC ya está registrado
    const existing = await prisma.tenant.findUnique({ where: { ruc: data.ruc } });
    if (existing) {
      // Si ya existe, actualizamos sus datos con la información de SUNAT
      const updated = await prisma.tenant.update({
        where: { ruc: data.ruc },
        data: {
          businessName: data.businessName,
          tradeName: data.tradeName || existing.tradeName,
          plan: data.plan || existing.plan,
          maxEmployees: data.maxEmployees || existing.maxEmployees,
          contactEmail: data.contactEmail || existing.contactEmail,
          contactPhone: data.contactPhone || existing.contactPhone,
          address: data.address || existing.address,
          ubigeo: data.ubigeo || existing.ubigeo,
          status: 'ACTIVE',
        },
      });

      if (data.subdomain || data.customDomain) {
        await prisma.$executeRawUnsafe(
          `UPDATE "Tenant" SET "subdomain" = COALESCE($1, "subdomain"), "customDomain" = COALESCE($2, "customDomain") WHERE "id" = $3`,
          data.subdomain ? slugify(data.subdomain) : null,
          data.customDomain ? data.customDomain.trim().toLowerCase() : null,
          existing.id
        );
      }

      res.status(200).json({
        success: true,
        message: 'Empresa actualizada exitosamente.',
        data: updated,
      });
      return;
    }

    const tenant = await prisma.tenant.create({
      data: {
        ruc: data.ruc,
        businessName: data.businessName,
        tradeName: data.tradeName || null,
        plan: data.plan,
        maxEmployees: data.maxEmployees,
        contactEmail: data.contactEmail || null,
        contactPhone: data.contactPhone || null,
        address: data.address || null,
        ubigeo: data.ubigeo || null,
        status: 'ACTIVE',
      },
    });

    // Guardar subdominio y dominio personalizado si aplica
    await prisma.$executeRawUnsafe(
      `UPDATE "Tenant" SET "subdomain" = $1, "customDomain" = $2, "domainStatus" = 'ACTIVE' WHERE "id" = $3`,
      suggestedSubdomain,
      data.customDomain ? data.customDomain.trim().toLowerCase() : null,
      tenant.id
    );

    if (req.user) {
      await prisma.auditLog.create({
        data: {
          tenantId: tenant.id,
          userId: req.user.id,
          userEmail: req.user.email,
          userRole: req.user.role,
          action: 'TENANT_CREATE',
          resource: 'TENANT',
          details: JSON.stringify({ ruc: tenant.ruc, businessName: tenant.businessName }),
        },
      });
    }

    res.status(201).json({
      success: true,
      message: 'Empresa creada exitosamente.',
      data: tenant,
    });
  } catch (error: any) {
    console.error('Error al registrar tenant:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al registrar nueva empresa.' });
  }
});

// PATCH /api/v1/superadmin/tenants/:id/status (Suspender / Activar Tenant)
router.patch('/tenants/:id/status', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { id } = req.params;
    const { status } = req.body;

    if (!['ACTIVE', 'TRIAL', 'SUSPENDED', 'CANCELLED'].includes(status)) {
      res.status(400).json({ success: false, message: 'Estado de suscripción inválido.' });
      return;
    }

    const tenant = await prisma.tenant.update({
      where: { id },
      data: { status },
    });

    await prisma.auditLog.create({
      data: {
        tenantId: tenant.id,
        userId: req.user!.id,
        userEmail: req.user!.email,
        userRole: req.user!.role,
        action: `TENANT_STATUS_${status}`,
        resource: 'TENANT',
        details: JSON.stringify({ ruc: tenant.ruc, newStatus: status }),
      },
    });

    res.json({
      success: true,
      message: `Estado del tenant actualizado a ${status}.`,
      data: tenant,
    });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Error al actualizar estado del tenant.' });
  }
});

const updateDomainSchema = z.object({
  subdomain: z.string().min(2, 'El subdominio debe tener al menos 2 caracteres').regex(/^[a-z0-9-]+$/, 'El subdominio solo debe contener minúsculas, números y guiones'),
  customDomain: z.string().optional().nullable(),
  domainStatus: z.enum(['ACTIVE', 'PENDING_DNS', 'VERIFIED']).optional(),
});

// PATCH /api/v1/superadmin/tenants/:id/domain (Configurar subdominio y dominio personalizado)
router.patch('/tenants/:id/domain', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { id } = req.params;
    const parse = updateDomainSchema.safeParse(req.body);
    if (!parse.success) {
      res.status(400).json({ success: false, errors: parse.error.errors, message: parse.error.errors[0]?.message || 'Datos de dominio inválidos.' });
      return;
    }

    const { subdomain, customDomain, domainStatus } = parse.data;
    const cleanSubdomain = slugify(subdomain);
    const cleanCustomDomain = customDomain && customDomain.trim().length > 0 ? customDomain.trim().toLowerCase() : null;

    // Verificar colisión de subdominio con otro tenant
    const collisionSubdomain: any[] = await prisma.$queryRawUnsafe(
      `SELECT id, "businessName" FROM "Tenant" WHERE "subdomain" = $1 AND id != $2 LIMIT 1`,
      cleanSubdomain,
      id
    );
    if (collisionSubdomain && collisionSubdomain.length > 0) {
      res.status(409).json({ success: false, message: `El subdominio "${cleanSubdomain}.payroll.pe" ya está siendo utilizado por otra empresa.` });
      return;
    }

    // Verificar colisión de dominio personalizado
    if (cleanCustomDomain) {
      const collisionCustom: any[] = await prisma.$queryRawUnsafe(
        `SELECT id, "businessName" FROM "Tenant" WHERE "customDomain" = $1 AND id != $2 LIMIT 1`,
        cleanCustomDomain,
        id
      );
      if (collisionCustom && collisionCustom.length > 0) {
        res.status(409).json({ success: false, message: `El dominio personalizado "${cleanCustomDomain}" ya está registrado por otra empresa.` });
        return;
      }
    }

    const currentStatus = domainStatus || 'ACTIVE';

    await prisma.$executeRawUnsafe(
      `UPDATE "Tenant" SET "subdomain" = $1, "customDomain" = $2, "domainStatus" = $3 WHERE "id" = $4`,
      cleanSubdomain,
      cleanCustomDomain,
      currentStatus,
      id
    );

    const updated = await prisma.tenant.findUnique({
      where: { id },
      include: { _count: { select: { users: true } } }
    });

    if (req.user) {
      await prisma.auditLog.create({
        data: {
          tenantId: id,
          userId: req.user.id,
          userEmail: req.user.email,
          userRole: req.user.role,
          action: 'TENANT_DOMAIN_UPDATE',
          resource: 'TENANT',
          details: JSON.stringify({
            subdomain: cleanSubdomain,
            customDomain: cleanCustomDomain,
            domainStatus: currentStatus,
          }),
        },
      });
    }

    res.json({
      success: true,
      message: 'Configuración de dominio actualizada correctamente.',
      data: {
        ...updated,
        subdomain: cleanSubdomain,
        customDomain: cleanCustomDomain,
        domainStatus: currentStatus,
        saasDomain: `${cleanSubdomain}.payroll.pe`,
      },
    });
  } catch (error: any) {
    console.error('Error al actualizar dominio del tenant:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al actualizar dominio del tenant.' });
  }
});

const PLAN_TIERS: Record<string, { maxEmployees: number; name: string; rank: number }> = {
  STARTER: { maxEmployees: 50, name: 'Starter (Micro/Pequeña Empresa)', rank: 1 },
  PRO: { maxEmployees: 200, name: 'Pro (Mediana Empresa / Régimen General)', rank: 2 },
  ENTERPRISE: { maxEmployees: 1000, name: 'Enterprise (Corporativo Ilimitado)', rank: 3 },
};

const migratePlanSchema = z.object({
  plan: z.enum(['STARTER', 'PRO', 'ENTERPRISE']),
  reason: z.string().optional().nullable(),
  customMaxEmployees: z.coerce.number().int().positive().optional(),
});

// PATCH /api/v1/superadmin/tenants/:id/plan (Migrar Plan SaaS: Upgrade / Downgrade)
router.patch('/tenants/:id/plan', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { id } = req.params;
    const parse = migratePlanSchema.safeParse(req.body);
    if (!parse.success) {
      res.status(400).json({ success: false, errors: parse.error.errors, message: 'Datos de plan inválidos.' });
      return;
    }

    const { plan: targetPlan, reason, customMaxEmployees } = parse.data;

    const tenant = await prisma.tenant.findUnique({
      where: { id },
      include: {
        _count: { select: { users: true, employees: true } },
      },
    });

    if (!tenant) {
      res.status(404).json({ success: false, message: 'Empresa inquilina no encontrada.' });
      return;
    }

    const currentTier = PLAN_TIERS[tenant.plan] || { maxEmployees: tenant.maxEmployees, rank: 2, name: tenant.plan };
    const targetTier = PLAN_TIERS[targetPlan];

    const newMaxEmployees = customMaxEmployees || targetTier.maxEmployees;

    const isUpgrade = targetTier.rank > currentTier.rank;
    const isDowngrade = targetTier.rank < currentTier.rank;
    const migrationType = isUpgrade ? 'UPGRADE' : isDowngrade ? 'DOWNGRADE' : 'SAME_TIER';

    const currentEmployees = tenant._count.employees;
    let warning: string | null = null;

    if (isDowngrade && currentEmployees > newMaxEmployees) {
      warning = `Aviso de Downgrade: La empresa registra ${currentEmployees} trabajadores en nómina y el plan ${targetPlan} tiene un límite de ${newMaxEmployees}. Deberá regularizar la plantilla antes del siguiente periodo de cierre.`;
    }

    const updated = await prisma.tenant.update({
      where: { id },
      data: {
        plan: targetPlan,
        maxEmployees: newMaxEmployees,
      },
    });

    if (req.user) {
      await prisma.auditLog.create({
        data: {
          tenantId: tenant.id,
          userId: req.user.id,
          userEmail: req.user.email,
          userRole: req.user.role,
          action: `PLAN_MIGRATION_${migrationType}`,
          resource: 'TENANT',
          details: JSON.stringify({
            ruc: tenant.ruc,
            businessName: tenant.businessName,
            previousPlan: tenant.plan,
            newPlan: targetPlan,
            previousMaxEmployees: tenant.maxEmployees,
            newMaxEmployees,
            migrationType,
            currentEmployees,
            reason: reason || 'Migración de plan solicitada y aprobada por administración SaaS',
          }),
        },
      });
    }

    res.json({
      success: true,
      message: `Plan migrado con éxito a ${targetPlan} (${isUpgrade ? 'Upgrade' : isDowngrade ? 'Downgrade' : 'Mismo Nivel'}).`,
      data: {
        ...updated,
        usersCount: currentEmployees,
        migrationType,
        warning,
      },
    });
  } catch (error: any) {
    console.error('Error al migrar plan:', error);
    res.status(500).json({ success: false, message: error.message || 'Error al ejecutar migración de plan.' });
  }
});

// GET /api/v1/superadmin/audit-logs - Visor global de eventos AuditLog de toda la plataforma
router.get('/audit-logs', async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const data = await queryAuditLogs({
      tenantId: typeof req.query.tenantId === 'string' && req.query.tenantId !== 'ALL' ? req.query.tenantId : undefined,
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
    console.error('Error al consultar logs globales SaaS:', error);
    res.status(500).json({ success: false, message: 'Error al consultar logs de auditoría.' });
  }
});

export default router;
