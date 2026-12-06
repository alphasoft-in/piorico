import fs from 'fs';
import path from 'path';
import { Response, NextFunction } from 'express';
import { prisma } from './prisma.js';
import { AuthRequest } from '../middleware/auth.js';

export type PermissionLevel = 'TOTAL' | 'READ' | 'OWN' | 'NONE';
export type TenantRoleKey = 'TENANT_ADMIN' | 'HR_MANAGER' | 'PAYROLL_ANALYST' | 'ATTENDANCE_SUPERVISOR' | 'EMPLOYEE';

export interface ModulePermissionRow {
  id: string;
  moduleName: string;
  description: string;
  permissions: Record<TenantRoleKey, PermissionLevel>;
}

export const DEFAULT_RBAC_MATRIX: ModulePermissionRow[] = [
  {
    id: 'directory',
    moduleName: 'Directorio y Alta T-Registro',
    description: 'Legajos, contratos laborales, altas SUNAT y derechohabientes',
    permissions: {
      TENANT_ADMIN: 'TOTAL',
      HR_MANAGER: 'TOTAL',
      PAYROLL_ANALYST: 'READ',
      ATTENDANCE_SUPERVISOR: 'READ',
      EMPLOYEE: 'NONE',
    },
  },
  {
    id: 'payroll',
    moduleName: 'Procesar Planillas y Liquidaciones',
    description: 'Cálculo de quincenas, sobretiempos, descuentos y aportes de ley',
    permissions: {
      TENANT_ADMIN: 'TOTAL',
      HR_MANAGER: 'READ',
      PAYROLL_ANALYST: 'TOTAL',
      ATTENDANCE_SUPERVISOR: 'NONE',
      EMPLOYEE: 'NONE',
    },
  },
  {
    id: 'plame_afp',
    moduleName: 'Exportación PDT PLAME (.rem, .jor) y AFPnet',
    description: 'Archivos planos normativos validados para SUNAT y portales previsionales',
    permissions: {
      TENANT_ADMIN: 'TOTAL',
      HR_MANAGER: 'READ',
      PAYROLL_ANALYST: 'TOTAL',
      ATTENDANCE_SUPERVISOR: 'NONE',
      EMPLOYEE: 'NONE',
    },
  },
  {
    id: 'payslips',
    moduleName: 'Boletas de Pago Oficiales y Firmas',
    description: 'Emisión masiva, firmas digitales, despacho por email y descarga PDF',
    permissions: {
      TENANT_ADMIN: 'TOTAL',
      HR_MANAGER: 'TOTAL',
      PAYROLL_ANALYST: 'TOTAL',
      ATTENDANCE_SUPERVISOR: 'READ',
      EMPLOYEE: 'OWN',
    },
  },
  {
    id: 'attendance',
    moduleName: 'Asistencia, Tareo y Biometría',
    description: 'Huellero digital, cámara IA, incidencias, tardanzas y sobretiempos',
    permissions: {
      TENANT_ADMIN: 'TOTAL',
      HR_MANAGER: 'TOTAL',
      PAYROLL_ANALYST: 'READ',
      ATTENDANCE_SUPERVISOR: 'TOTAL',
      EMPLOYEE: 'OWN',
    },
  },
  {
    id: 'closing',
    moduleName: 'Cuadre Operativo Diario (Parrilla/Cocina/Bar)',
    description: 'Control de producción en cocina, asignación por área y cierre diario',
    permissions: {
      TENANT_ADMIN: 'TOTAL',
      HR_MANAGER: 'NONE',
      PAYROLL_ANALYST: 'NONE',
      ATTENDANCE_SUPERVISOR: 'TOTAL',
      EMPLOYEE: 'NONE',
    },
  },
  {
    id: 'advances_vales',
    moduleName: 'Adelantos de Sueldo y Vales de Consumo',
    description: 'Emisión de vales de restaurante, anticipos quincenales y deducción en boleta',
    permissions: {
      TENANT_ADMIN: 'TOTAL',
      HR_MANAGER: 'TOTAL',
      PAYROLL_ANALYST: 'TOTAL',
      ATTENDANCE_SUPERVISOR: 'READ',
      EMPLOYEE: 'OWN',
    },
  },
  {
    id: 'warehouse',
    moduleName: 'Almacén e Inventario de Insumos',
    description: 'Kardex, stock mínimo de pollos/insumos, proveedores y mermas',
    permissions: {
      TENANT_ADMIN: 'TOTAL',
      HR_MANAGER: 'NONE',
      PAYROLL_ANALYST: 'NONE',
      ATTENDANCE_SUPERVISOR: 'TOTAL',
      EMPLOYEE: 'NONE',
    },
  },
  {
    id: 'settings',
    moduleName: 'Configuración y Seguridad del Sistema',
    description: 'RUC institucional, parámetros legales SUNAT, cuentas de acceso y copias',
    permissions: {
      TENANT_ADMIN: 'TOTAL',
      HR_MANAGER: 'READ',
      PAYROLL_ANALYST: 'NONE',
      ATTENDANCE_SUPERVISOR: 'NONE',
      EMPLOYEE: 'NONE',
    },
  },
];

let cachedRbacMatrix: ModulePermissionRow[] | null = null;
let cachedRbacTimestamp = 0;

export async function getRbacMatrix(): Promise<ModulePermissionRow[]> {
  const now = Date.now();
  if (cachedRbacMatrix && now - cachedRbacTimestamp < 15000) {
    return cachedRbacMatrix;
  }

  const base: ModulePermissionRow[] = JSON.parse(JSON.stringify(DEFAULT_RBAC_MATRIX));
  try {
    const dbRows = await prisma.rolePermission.findMany();
    if (dbRows && dbRows.length > 0) {
      for (const row of base) {
        const roles: TenantRoleKey[] = ['TENANT_ADMIN', 'HR_MANAGER', 'PAYROLL_ANALYST', 'ATTENDANCE_SUPERVISOR', 'EMPLOYEE'];
        for (const r of roles) {
          if (r === 'TENANT_ADMIN') {
            row.permissions.TENANT_ADMIN = 'TOTAL';
            continue;
          }
          const match = dbRows.find((d) => d.module === row.id && d.role === r);
          if (match) {
            if (match.canCreate || match.canUpdate || match.canDelete) {
              row.permissions[r] = 'TOTAL';
            } else if (match.permissionKey === `${row.id.toUpperCase()}_OWN`) {
              row.permissions[r] = 'OWN';
            } else if (match.canRead) {
              row.permissions[r] = 'READ';
            } else {
              row.permissions[r] = 'NONE';
            }
          }
        }
      }
    }
  } catch {
    // Fallback a defaults si hay error de BD
  }

  cachedRbacMatrix = base;
  cachedRbacTimestamp = now;
  return base;
}

export async function saveRbacMatrixToDb(rows: ModulePermissionRow[]): Promise<ModulePermissionRow[]> {
  const roles: TenantRoleKey[] = ['TENANT_ADMIN', 'HR_MANAGER', 'PAYROLL_ANALYST', 'ATTENDANCE_SUPERVISOR', 'EMPLOYEE'];
  const sanitized = DEFAULT_RBAC_MATRIX.map((def) => {
    const incoming = rows.find((r) => r.id === def.id);
    const perms = { ...def.permissions };
    if (incoming?.permissions) {
      for (const r of roles) {
        if (r === 'TENANT_ADMIN') {
          perms.TENANT_ADMIN = 'TOTAL';
        } else if (['TOTAL', 'READ', 'OWN', 'NONE'].includes(incoming.permissions[r])) {
          perms[r] = incoming.permissions[r];
        }
      }
    }
    return { ...def, permissions: perms };
  });

  for (const row of sanitized) {
    for (const r of roles) {
      const level = row.permissions[r];
      const permissionKey = `${row.id.toUpperCase()}_${level === 'OWN' ? 'OWN' : 'ACCESS'}`;
      const canRead = level === 'TOTAL' || level === 'READ' || level === 'OWN';
      const canWrite = level === 'TOTAL';

      await prisma.rolePermission.deleteMany({
        where: { role: r, module: row.id },
      });

      await prisma.rolePermission.create({
        data: {
          role: r,
          module: row.id,
          permissionKey,
          canRead,
          canCreate: canWrite,
          canUpdate: canWrite,
          canDelete: canWrite,
        },
      });
    }
  }

  cachedRbacMatrix = sanitized;
  cachedRbacTimestamp = Date.now();
  return sanitized;
}

export async function resetRbacMatrixInDb(): Promise<ModulePermissionRow[]> {
  await prisma.rolePermission.deleteMany({});
  cachedRbacMatrix = JSON.parse(JSON.stringify(DEFAULT_RBAC_MATRIX));
  cachedRbacTimestamp = Date.now();
  return cachedRbacMatrix!;
}

export async function getUserModulePermission(role: string, moduleId: string): Promise<PermissionLevel> {
  if (role === 'SUPER_ADMIN' || role === 'TENANT_ADMIN') return 'TOTAL';
  const matrix = await getRbacMatrix();
  const row = matrix.find((m) => m.id === moduleId);
  if (!row) return 'NONE';
  return row.permissions[role as TenantRoleKey] || 'NONE';
}

export function requireModuleAccess(moduleId: string, minLevel: 'TOTAL' | 'READ' | 'OWN') {
  return async (req: AuthRequest, res: Response, next: NextFunction): Promise<void> => {
    if (!req.user) {
      res.status(401).json({ success: false, message: 'No autenticado.' });
      return;
    }

    const level = await getUserModulePermission(req.user.role, moduleId);
    const rank: Record<PermissionLevel, number> = { NONE: 0, OWN: 1, READ: 2, TOTAL: 3 };

    if (rank[level] < rank[minLevel]) {
      res.status(403).json({
        success: false,
        message: `Acceso denegado (403 Forbidden). Su rol (${req.user.role}) no tiene permiso "${minLevel}" sobre el módulo "${moduleId}".`,
      });
      return;
    }

    (req as any).modulePermissionLevel = level;
    next();
  };
}

export interface KioskAuthorizedDevice {
  id: string;
  name: string;
  deviceModel?: string;
  detectedModel?: string;
  hardwareSerial?: string;
  deviceId: string;
  fingerprintHash: string;
  platformLabel: string;
  status: 'ACTIVE' | 'REVOKED';
  isConnected?: boolean;
  nonce: string;
  reconnectCode?: string;
  boundAt: string;
  lastSeenAt: string;
  disconnectedAt?: string;
  lastIp?: string;
}

export interface KioskPendingEnrollment {
  nonce: string;
  shortCode?: string;
  name: string;
  deviceModel?: string;
  hardwareSerial?: string;
  createdAt: string;
  expiresAt: string;
}

export interface AfpRateItem {
  fondo: number;    // % ej. 10.0
  seguro: number;   // % ej. 1.37
  comision: number; // % flujo ej. 1.55
}

export type AfpRatesMap = Record<'INTEGRA' | 'PRIMA' | 'PROFUTURO' | 'HABITAT', AfpRateItem>;

export const DEFAULT_AFP_RATES: AfpRatesMap = {
  INTEGRA: { fondo: 10.0, seguro: 1.37, comision: 1.55 },
  PRIMA: { fondo: 10.0, seguro: 1.37, comision: 1.60 },
  PROFUTURO: { fondo: 10.0, seguro: 1.37, comision: 1.69 },
  HABITAT: { fondo: 10.0, seguro: 1.37, comision: 1.47 },
};

export interface TenantOperationalSettings {
  logoUrl: string;
  legalRepName: string;
  legalRepDni: string;
  regime: string;
  rmv: number;
  asigFam: number;
  uit: number;
  essaludPct: number;
  epsCreditPct: number;
  essaludAgrarioPct: number;
  agrarianBetaPct: number;
  onpPct: number;
  vidaLeyPct: number;
  sctrPct: number;
  afpRates: AfpRatesMap;
  workingDays: number;
  weeklyHours: number;
  graceMinutes: number;
  lunchMinutes: number;
  lunchGraceMinutes: number;
  deductLateFromPayroll: boolean;
  lunchExcessAsLate: boolean;
  autoOvertime: boolean;
  biometricType: string;
  biometricIp: string;
  biometricPort: number;
  biometricPassword: string;
  payslipFormat: string;
  employerSealUrl: string;
  payslipFooterText: string;
  autoEmailPayslips: boolean;
  sessionTimeoutMinutes: number;
  kioskDeviceSecret: string;
  kioskExitPin: string;
  kioskAuthorizedDevices: KioskAuthorizedDevice[];
  kioskPendingEnrollments: KioskPendingEnrollment[];
}

export const DEFAULT_TENANT_SETTINGS: TenantOperationalSettings = {
  logoUrl: '',
  legalRepName: 'Roberto Tipiani',
  legalRepDni: '09876543',
  regime: 'DL_728',
  rmv: 1230.0,
  asigFam: 123.0,
  uit: 5500.0,
  essaludPct: 9.0,
  epsCreditPct: 2.25,
  essaludAgrarioPct: 6.0,
  agrarianBetaPct: 30.0,
  onpPct: 13.0,
  vidaLeyPct: 0.7,
  sctrPct: 1.23,
  afpRates: {
    INTEGRA: { ...DEFAULT_AFP_RATES.INTEGRA },
    PRIMA: { ...DEFAULT_AFP_RATES.PRIMA },
    PROFUTURO: { ...DEFAULT_AFP_RATES.PROFUTURO },
    HABITAT: { ...DEFAULT_AFP_RATES.HABITAT },
  },
  workingDays: 30,
  weeklyHours: 48,
  graceMinutes: 15,
  lunchMinutes: 45,
  lunchGraceMinutes: 5,
  deductLateFromPayroll: true,
  lunchExcessAsLate: true,
  autoOvertime: true,
  biometricType: 'kiosk_tablet',
  biometricIp: '192.168.1.201',
  biometricPort: 4370,
  biometricPassword: '0',
  payslipFormat: 'A4_SUNAT',
  employerSealUrl: '',
  payslipFooterText: 'Boleta oficial de remuneraciones emitida de conformidad con el D.S. N° 001-98-TR, R.M. N° 020-2008-TR y D.S. N° 009-2011-TR.',
  autoEmailPayslips: false,
  sessionTimeoutMinutes: 1440,
  kioskDeviceSecret: '',
  kioskExitPin: '1234',
  kioskAuthorizedDevices: [],
  kioskPendingEnrollments: [],
};

export async function ensureKioskDeviceSecret(tenantId: string): Promise<TenantOperationalSettings> {
  const settings = await getEffectiveTenantSettings(tenantId);
  if (!settings.kioskDeviceSecret || settings.kioskDeviceSecret.trim().length < 16) {
    const crypto = await import('crypto');
    const generatedSecret = crypto.randomBytes(16).toString('hex');
    return saveTenantOperationalSettings(tenantId, {
      kioskDeviceSecret: generatedSecret,
      kioskExitPin: settings.kioskExitPin || '1234',
    });
  }
  if (settings.lunchMinutes === undefined || settings.lunchMinutes === null || isNaN(Number(settings.lunchMinutes)) || Number(settings.lunchMinutes) < 0) {
    settings.lunchMinutes = 45;
  }

  return settings;
}

/** Resuelve reglas efectivas de refrigerio y tolerancias respetando valores asignados (incluido 0 o < 45 min). */
export function resolveLunchRules(settings?: Partial<TenantOperationalSettings> | null): {
  lunchAllowedMin: number;
  lunchGraceMin: number;
  lunchExcessAsLate: boolean;
  entryGraceMin: number;
} {
  const rawLunch = Number(settings?.lunchMinutes);
  const rawLunchGrace = Number(settings?.lunchGraceMinutes);
  const rawEntryGrace = Number(settings?.graceMinutes);
  return {
    lunchAllowedMin: settings?.lunchMinutes !== undefined && settings?.lunchMinutes !== null && Number.isFinite(rawLunch) && rawLunch >= 0 ? rawLunch : 45,
    lunchGraceMin: settings?.lunchGraceMinutes !== undefined && settings?.lunchGraceMinutes !== null && Number.isFinite(rawLunchGrace) && rawLunchGrace >= 0 ? rawLunchGrace : 5,
    lunchExcessAsLate: settings?.lunchExcessAsLate !== false,
    entryGraceMin: settings?.graceMinutes !== undefined && settings?.graceMinutes !== null && Number.isFinite(rawEntryGrace) && rawEntryGrace >= 0 ? rawEntryGrace : 15,
  };
}

function getExistingSettingsFilePath(tenantId: string): string | null {
  try {
    const candidates = [
      path.join(process.cwd(), 'data', 'settings', `tenant_${tenantId}.json`),
      path.join(process.cwd(), 'backend', 'data', 'settings', `tenant_${tenantId}.json`),
    ];
    for (const c of candidates) {
      if (fs.existsSync(c)) return c;
    }
  } catch {
    // Entorno sin acceso al sistema de archivos
  }
  return null;
}

export function getPensionRatesDecimalMap(settings: Pick<TenantOperationalSettings, 'onpPct' | 'afpRates'>): Record<string, { fondo: number; seguro: number; comision: number }> {
  const onpDecimal = (Number(settings.onpPct) || 13.0) / 100;
  const src = settings.afpRates || DEFAULT_AFP_RATES;
  const norm = (k: keyof AfpRatesMap) => ({
    fondo: (Number(src[k]?.fondo ?? DEFAULT_AFP_RATES[k].fondo) || 10.0) / 100,
    seguro: (Number(src[k]?.seguro ?? DEFAULT_AFP_RATES[k].seguro) || 1.37) / 100,
    comision: (Number(src[k]?.comision ?? DEFAULT_AFP_RATES[k].comision) || 0) / 100,
  });
  return {
    ONP: { fondo: onpDecimal, seguro: 0, comision: 0 },
    INTEGRA: norm('INTEGRA'),
    PRIMA: norm('PRIMA'),
    PROFUTURO: norm('PROFUTURO'),
    HABITAT: norm('HABITAT'),
  };
}

export async function getEffectiveTenantSettings(tenantId: string): Promise<TenantOperationalSettings> {
  const settings: TenantOperationalSettings = {
    ...DEFAULT_TENANT_SETTINGS,
    afpRates: {
      INTEGRA: { ...DEFAULT_AFP_RATES.INTEGRA },
      PRIMA: { ...DEFAULT_AFP_RATES.PRIMA },
      PROFUTURO: { ...DEFAULT_AFP_RATES.PROFUTURO },
      HABITAT: { ...DEFAULT_AFP_RATES.HABITAT },
    },
  };
  const dbSettingsKey = `TENANT_SETTINGS_${tenantId}`;
  let hasSavedSettings = false;

  // 1. Leer configuración operativa persistida en PostgreSQL (Neon / Producción Serverless)
  try {
    const dbRecord = await prisma.legalParameter.findFirst({
      where: { parameterKey: dbSettingsKey, category: 'SYSTEM_SETTINGS' },
      orderBy: { updatedAt: 'desc' },
    });
    if (dbRecord?.stringValue) {
      const parsed = JSON.parse(dbRecord.stringValue);
      Object.assign(settings, parsed);
      if (parsed.afpRates && typeof parsed.afpRates === 'object') {
        settings.afpRates = {
          INTEGRA: { ...DEFAULT_AFP_RATES.INTEGRA, ...(parsed.afpRates.INTEGRA || {}) },
          PRIMA: { ...DEFAULT_AFP_RATES.PRIMA, ...(parsed.afpRates.PRIMA || {}) },
          PROFUTURO: { ...DEFAULT_AFP_RATES.PROFUTURO, ...(parsed.afpRates.PROFUTURO || {}) },
          HABITAT: { ...DEFAULT_AFP_RATES.HABITAT, ...(parsed.afpRates.HABITAT || {}) },
        };
      }
      hasSavedSettings = true;
    }
  } catch {
    // Fallback a almacenamiento local si BD no tiene registro o falla conexión
  }

  // 2. Fallback automático desde JSON local legado (si existiera en entorno local) y migración silenciosa
  if (!hasSavedSettings) {
    try {
      const legacyFile = getExistingSettingsFilePath(tenantId);
      if (legacyFile) {
        const parsed = JSON.parse(fs.readFileSync(legacyFile, 'utf8'));
        Object.assign(settings, parsed);
        hasSavedSettings = true;
      }
    } catch {
      // Ignorar errores de disco en entornos de solo lectura
    }
  }

  // 3. Completar parámetros legales SUNAT desde LegalParameter si aún no hay override del tenant
  try {
    const params = await prisma.legalParameter.findMany({
      where: { category: { notIn: ['SYSTEM_SETTINGS', 'SETTLEMENT_RECORD'] } },
      orderBy: { effectiveStartDate: 'desc' },
    });
    const getVal = (key: string): number | null => {
      const found = params.find((p) => p.parameterKey === key);
      return found ? Number(found.numericValue) : null;
    };
    const rmv = getVal('RMV');
    const uit = getVal('UIT');
    const essalud = getVal('ESSALUD_REGULAR');
    const onp = getVal('ONP_PERCENTAGE');
    const asigPct = getVal('ASIGNACION_FAMILIAR_PCT');

    if (!hasSavedSettings) {
      if (rmv) settings.rmv = rmv;
      if (uit) settings.uit = uit;
      if (essalud) settings.essaludPct = Math.round(essalud * 10000) / 100;
      if (onp) settings.onpPct = Math.round(onp * 10000) / 100;
      if (rmv && asigPct) settings.asigFam = Math.round(rmv * asigPct * 100) / 100;
    }
  } catch {
    // Fallback
  }

  if (settings.lunchMinutes === undefined || settings.lunchMinutes === null || isNaN(Number(settings.lunchMinutes)) || Number(settings.lunchMinutes) < 0) {
    settings.lunchMinutes = 45;
  }

  return settings;
}

export async function saveTenantOperationalSettings(
  tenantId: string,
  partial: Partial<TenantOperationalSettings>
): Promise<TenantOperationalSettings> {
  const current = await getEffectiveTenantSettings(tenantId);
  const updated: TenantOperationalSettings = {
    ...current,
    ...partial,
    afpRates: partial.afpRates
      ? {
          INTEGRA: { ...current.afpRates.INTEGRA, ...(partial.afpRates.INTEGRA || {}) },
          PRIMA: { ...current.afpRates.PRIMA, ...(partial.afpRates.PRIMA || {}) },
          PROFUTURO: { ...current.afpRates.PROFUTURO, ...(partial.afpRates.PROFUTURO || {}) },
          HABITAT: { ...current.afpRates.HABITAT, ...(partial.afpRates.HABITAT || {}) },
        }
      : current.afpRates,
  };
  const dbSettingsKey = `TENANT_SETTINGS_${tenantId}`;

  // 1. Persistir configuración integral en PostgreSQL (seguro para Render/Vercel/Cloud)
  try {
    const existingRow = await prisma.legalParameter.findFirst({
      where: { parameterKey: dbSettingsKey, category: 'SYSTEM_SETTINGS' },
    });
    const serialized = JSON.stringify(updated);
    if (existingRow) {
      await prisma.legalParameter.update({
        where: { id: existingRow.id },
        data: {
          stringValue: serialized,
          referenceLaw: tenantId,
        },
      });
    } else {
      await prisma.legalParameter.create({
        data: {
          parameterKey: dbSettingsKey,
          category: 'SYSTEM_SETTINGS',
          name: `Configuración Operativa (${tenantId})`,
          numericValue: 0,
          stringValue: serialized,
          effectiveStartDate: new Date(),
          referenceLaw: tenantId,
          description: 'Configuración operativa de empresa, asistencias y formato de boletas',
        },
      });
    }
  } catch (e) {
    console.warn('Error guardando settings en PostgreSQL:', e);
  }

  // 2. Sincronizar también en LegalParameter de PostgreSQL si cambiaron RMV/UIT/EsSalud/ONP
  try {
    const syncParam = async (key: string, val: number) => {
      const existing = await prisma.legalParameter.findFirst({
        where: { parameterKey: key, category: { notIn: ['SYSTEM_SETTINGS', 'SETTLEMENT_RECORD'] } },
      });
      if (existing) {
        await prisma.legalParameter.update({
          where: { id: existing.id },
          data: { numericValue: val },
        });
      }
    };
    if (partial.rmv !== undefined) await syncParam('RMV', Number(partial.rmv));
    if (partial.uit !== undefined) await syncParam('UIT', Number(partial.uit));
    if (partial.essaludPct !== undefined) await syncParam('ESSALUD_REGULAR', Number(partial.essaludPct) / 100);
    if (partial.onpPct !== undefined) await syncParam('ONP_PERCENTAGE', Number(partial.onpPct) / 100);
  } catch (e) {
    console.warn('No se pudo sincronizar LegalParameter:', e);
  }

  // 3. Respaldo opcional en disco local (ignorado silenciosamente en entornos de solo lectura)
  try {
    const dir = path.join(process.cwd(), 'data', 'settings');
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, `tenant_${tenantId}.json`), JSON.stringify(updated, null, 2), 'utf8');
  } catch {
    // Normal en Vercel/contenedores de solo lectura
  }

  return updated;
}
