import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { config } from '../config/index.js';
import { prisma } from '../lib/prisma.js';

import { getEffectiveTenantSettings } from '../lib/system-config.js';

export interface AuthenticatedUser {
  id: string;
  email: string;
  role: 'SUPER_ADMIN' | 'TENANT_ADMIN' | 'HR_MANAGER' | 'PAYROLL_ANALYST' | 'ATTENDANCE_SUPERVISOR' | 'EMPLOYEE' | 'KIOSK_TERMINAL';
  tenantId: string | null;
  employeeId: string | null;
  fullName: string;
}

export interface AuthRequest extends Request {
  user?: AuthenticatedUser;
}

// Control deslizante de inactividad por usuario (Sliding Inactivity Window: 30 min sin actividad)
const userLastActivityMap = new Map<string, number>();

export function recordUserActivity(userId: string): void {
  userLastActivityMap.set(userId, Date.now());
}

export function clearUserActivity(userId: string): void {
  userLastActivityMap.delete(userId);
}

export const authenticate = async (req: AuthRequest, res: Response, next: NextFunction): Promise<void> => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ success: false, message: 'Token de autorización requerido.' });
    return;
  }

  const token = authHeader.split(' ')[1];
  if (!token || token === 'default-token' || token === 'jwt-default-superadmin-token') {
    res.status(401).json({ success: false, message: 'Sesión inválida o no autenticada.' });
    return;
  }

  try {
    const decoded = jwt.verify(token, config.jwtSecret) as {
      userId?: string;
      role: string;
      type?: string;
      tenantId?: string;
      secret?: string;
    };

    // Modo Terminal Kiosko (JWT persistente revocable por empresa; no expira por inactividad)
    if (decoded.role === 'KIOSK_TERMINAL' && decoded.type === 'KIOSK_TERMINAL') {
      if (!decoded.tenantId || !decoded.secret) {
        res.status(401).json({ success: false, message: 'Token de terminal Kiosko inválido.' });
        return;
      }
      const tenant = await prisma.tenant.findUnique({ where: { id: decoded.tenantId } });
      if (!tenant || tenant.status === 'SUSPENDED') {
        res.status(401).json({ success: false, message: 'Empresa inactiva o terminal deshabilitada.' });
        return;
      }
      const settings = await getEffectiveTenantSettings(tenant.id);
      if (!settings.kioskDeviceSecret || decoded.secret !== settings.kioskDeviceSecret) {
        res.status(401).json({ success: false, message: 'Vínculo de terminal Kiosko revocado por administrador. Solicite un nuevo enlace.' });
        return;
      }
      req.user = {
        id: `kiosk:${tenant.id}`,
        email: `kiosk@${tenant.id}`,
        role: 'KIOSK_TERMINAL',
        tenantId: tenant.id,
        employeeId: null,
        fullName: 'Terminal Kiosko Autorizada',
      };
      next();
      return;
    }

    if (!decoded.userId) {
      res.status(401).json({ success: false, message: 'Sesión inválida o no autenticada.' });
      return;
    }

    const user = await prisma.user.findUnique({
      where: { id: decoded.userId },
      include: { tenant: true },
    });

    if (!user || !user.isActive) {
      res.status(401).json({ success: false, message: 'Usuario no autorizado o inactivo.' });
      return;
    }

    // Si no es SUPER_ADMIN, validar que la empresa/tenant esté activa
    if (user.role !== 'SUPER_ADMIN' && user.tenant && user.tenant.status === 'SUSPENDED') {
      res.status(403).json({ success: false, message: 'La suscripción de la empresa se encuentra suspendida.' });
      return;
    }

    req.user = {
      id: user.id,
      email: user.email,
      role: user.role as AuthenticatedUser['role'],
      tenantId: user.tenantId,
      employeeId: user.employeeId ?? null,
      fullName: user.fullName,
    };

    // Control de inactividad deslizante: solo expira tras 30 min sin ninguna actividad
    const now = Date.now();
    const lastActivity = userLastActivityMap.get(user.id);
    const maxInactivityMs = 30 * 60 * 1000; // 30 minutos

    if (lastActivity && (now - lastActivity > maxInactivityMs)) {
      userLastActivityMap.delete(user.id);
      res.status(401).json({
        success: false,
        message: 'Tu sesión ha expirado por inactividad (30 min). Por favor, ingresa de nuevo.',
        code: 'TOKEN_EXPIRED',
      });
      return;
    }

    // Actualizar última actividad del usuario
    userLastActivityMap.set(user.id, now);

    next();
  } catch (error: any) {
    if (error && error.name === 'TokenExpiredError') {
      res.status(401).json({
        success: false,
        message: 'Tu sesión ha expirado por inactividad (30 min). Por favor, ingresa de nuevo.',
        code: 'TOKEN_EXPIRED',
      });
      return;
    }
    res.status(401).json({ success: false, message: 'Token inválido o expirado.' });
    return;
  }
};

export const requireRoles = (...roles: string[]) => {
  return (req: AuthRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ success: false, message: 'No autenticado.' });
      return;
    }

    if (!roles.includes(req.user.role)) {
      res.status(403).json({
        success: false,
        message: `Acceso denegado. Se requiere uno de los siguientes roles: ${roles.join(', ')}.`,
      });
      return;
    }

    next();
  };
};

export const requireSuperAdmin = requireRoles('SUPER_ADMIN');
