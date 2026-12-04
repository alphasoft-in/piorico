import fs from 'fs';
import path from 'path';
import { prisma } from './prisma.js';

export interface TenantWorkShift {
  id: string;
  code: string;
  name: string;
  startTime: string;
  endTime: string;
  isSplitShift?: boolean;
  startTime2?: string;
  endTime2?: string;
  hours: string;
  durationHours: number;
  nightHours?: number;
  crossesMidnight?: boolean;
  type: 'DIURNO' | 'MIXTO' | 'NOCTURNO';
  surchargePct: number;
  toleranceMinutes: number;
  breakMinutes: number;
  description: string;
  isDefault?: boolean;
}

export interface SplitShiftMeta {
  isSplitShift: boolean;
  startTime2: string;
  endTime2: string;
}

export async function getTenantSplitShiftsMap(tenantId: string): Promise<Record<string, SplitShiftMeta>> {
  try {
    const rec = await prisma.legalParameter.findFirst({
      where: { parameterKey: `TENANT_SHIFT_SPLITS_${tenantId}`, category: 'SYSTEM_SETTINGS' },
      orderBy: { updatedAt: 'desc' },
    });
    if (rec?.stringValue) {
      const parsed = JSON.parse(rec.stringValue);
      if (parsed && typeof parsed === 'object') return parsed;
    }
  } catch {
    // fallback vacío
  }
  return {};
}

export async function saveShiftSplitMeta(
  tenantId: string,
  shiftId: string,
  meta: SplitShiftMeta | null
): Promise<void> {
  const key = `TENANT_SHIFT_SPLITS_${tenantId}`;
  const current = await getTenantSplitShiftsMap(tenantId);
  if (meta && meta.isSplitShift && meta.startTime2 && meta.endTime2) {
    current[shiftId] = {
      isSplitShift: true,
      startTime2: meta.startTime2,
      endTime2: meta.endTime2,
    };
  } else {
    delete current[shiftId];
  }
  const serialized = JSON.stringify(current);
  const existing = await prisma.legalParameter.findFirst({
    where: { parameterKey: key, category: 'SYSTEM_SETTINGS' },
  });
  if (existing) {
    await prisma.legalParameter.update({
      where: { id: existing.id },
      data: { stringValue: serialized, referenceLaw: tenantId },
    });
  } else {
    await prisma.legalParameter.create({
      data: {
        parameterKey: key,
        category: 'SYSTEM_SETTINGS',
        name: `Turnos Partidos (${tenantId})`,
        numericValue: 0,
        stringValue: serialized,
        effectiveStartDate: new Date(),
        referenceLaw: tenantId,
        description: 'Configuración de segundo bloque horario para turnos partidos',
      },
    });
  }
}

export const DEFAULT_OFFICIAL_SHIFTS: Omit<TenantWorkShift, 'id'>[] = [
  {
    code: 'TM',
    name: 'Turno Mañana',
    startTime: '07:00',
    endTime: '15:00',
    hours: '07:00 - 15:00',
    durationHours: 8,
    type: 'DIURNO',
    surchargePct: 0,
    toleranceMinutes: 15,
    breakMinutes: 45,
    description: 'Jornada ordinaria sin sobretasa. Cumple 48 horas semanales.',
    isDefault: true,
  },
  {
    code: 'TT',
    name: 'Turno Tarde',
    startTime: '15:00',
    endTime: '23:00',
    hours: '15:00 - 23:00',
    durationHours: 8,
    type: 'MIXTO',
    surchargePct: 0,
    toleranceMinutes: 15,
    breakMinutes: 45,
    description: 'Jornada vespertina con empalme operativo. Cumple 48 horas semanales.',
    isDefault: true,
  },
  {
    code: 'TN',
    name: 'Turno Noche',
    startTime: '23:00',
    endTime: '07:00',
    hours: '23:00 - 07:00',
    durationHours: 8,
    type: 'NOCTURNO',
    surchargePct: 35,
    toleranceMinutes: 15,
    breakMinutes: 45,
    description: 'Horario entre 22:00 y 06:00 sujeto a piso salarial legal D.S. 007-2002-TR.',
    isDefault: true,
  },
];

export const VALID_REST_DAYS = ['Lunes', 'Martes', 'Miércoles', 'Jueves', 'Viernes', 'Sábado', 'Domingo'];

export function computeNightOverlapMinutes(startMin: number, endMin: number): number {
  const nightWindows: [number, number][] = [
    [0, 360],      // 00:00 - 06:00
    [1320, 1800],  // 22:00 - 06:00 (+1d)
    [2760, 3240],  // 22:00 (+1d) - 06:00 (+2d)
  ];
  let nightMin = 0;
  for (const [wStart, wEnd] of nightWindows) {
    const overlap = Math.min(endMin, wEnd) - Math.max(startMin, wStart);
    if (overlap > 0) nightMin += overlap;
  }
  return nightMin;
}

function mapDbShift(s: any, splitMeta?: SplitShiftMeta): TenantWorkShift {
  const [sh, sm] = (s.startTime || '07:00').split(':').map(Number);
  const [eh, em] = (s.endTime || '15:00').split(':').map(Number);
  const startTotalMin = (sh || 0) * 60 + (sm || 0);
  let endTotalMin = (eh || 0) * 60 + (em || 0);
  const crossesMidnight1 = endTotalMin <= startTotalMin;
  if (crossesMidnight1) endTotalMin += 24 * 60;

  let totalBlockMin = endTotalMin - startTotalMin;
  let nightMinutes = computeNightOverlapMinutes(startTotalMin, endTotalMin);
  let crossesMidnight = crossesMidnight1;
  let hoursLabel = `${s.startTime} - ${s.endTime}`;

  const isSplit = Boolean(splitMeta?.isSplitShift && splitMeta.startTime2 && splitMeta.endTime2);
  if (isSplit && splitMeta) {
    const [s2h, s2m] = splitMeta.startTime2.split(':').map(Number);
    const [e2h, e2m] = splitMeta.endTime2.split(':').map(Number);
    let start2Min = (s2h || 0) * 60 + (s2m || 0);
    let end2Min = (e2h || 0) * 60 + (e2m || 0);
    if (start2Min < endTotalMin - 60) start2Min += 24 * 60;
    if (end2Min <= start2Min) end2Min += 24 * 60;
    if (end2Min >= 24 * 60) crossesMidnight = true;

    totalBlockMin += Math.max(0, end2Min - start2Min);
    nightMinutes += computeNightOverlapMinutes(start2Min, end2Min);
    hoursLabel = `${s.startTime}-${s.endTime} / ${splitMeta.startTime2}-${splitMeta.endTime2}`;
  }

  const durationHours = parseFloat((totalBlockMin / 60).toFixed(2)) || 8;
  const nightHours = parseFloat((nightMinutes / 60).toFixed(2));

  const isNight = nightMinutes >= 240 || (!isSplit && (sh >= 22 || (eh <= 7 && crossesMidnight && sh >= 20)));
  const isMixed = !isNight && (isSplit || nightMinutes > 0 || (eh >= 20 || sh >= 14));
  const type: 'DIURNO' | 'MIXTO' | 'NOCTURNO' = isNight ? 'NOCTURNO' : isMixed ? 'MIXTO' : 'DIURNO';

  return {
    id: s.id,
    code: s.code,
    name: s.name,
    startTime: s.startTime,
    endTime: s.endTime,
    isSplitShift: isSplit,
    startTime2: isSplit ? splitMeta?.startTime2 : undefined,
    endTime2: isSplit ? splitMeta?.endTime2 : undefined,
    hours: hoursLabel,
    durationHours,
    nightHours,
    crossesMidnight,
    type,
    surchargePct: isNight ? 35 : 0,
    toleranceMinutes: s.graceMinutes ?? 15,
    breakMinutes: s.breakMinutes ?? (isSplit ? 0 : 45),
    description: isSplit
      ? `Turno partido en 2 bloques (${hoursLabel})${nightHours > 0 ? ` · ${nightHours}h nocturnas` : ''}.`
      : isNight
        ? 'Horario nocturno sujeto a sobretasa legal del 35% (D.S. 007-2002-TR).'
        : nightHours > 0
          ? `Jornada ${type.toLowerCase()} con ${nightHours}h en franja nocturna (${s.startTime} - ${s.endTime}).`
          : `Jornada ${type.toLowerCase()} (${s.startTime} - ${s.endTime}).`,
    isDefault: ['TM', 'TT', 'TN'].includes(s.code),
  };
}

export async function ensureAndGetShifts(tenantId: string): Promise<TenantWorkShift[]> {
  let [dbShifts, splitMap] = await Promise.all([
    prisma.shift.findMany({
      where: { tenantId, isActive: true },
      orderBy: { code: 'asc' },
    }),
    getTenantSplitShiftsMap(tenantId),
  ]);

  if (dbShifts.length === 0) {
    for (const def of DEFAULT_OFFICIAL_SHIFTS) {
      await prisma.shift.upsert({
        where: { tenantId_code: { tenantId, code: def.code } },
        create: {
          tenantId,
          code: def.code,
          name: def.name,
          startTime: def.startTime,
          endTime: def.endTime,
          breakMinutes: def.breakMinutes,
          graceMinutes: def.toleranceMinutes,
          isActive: true,
        },
        update: { isActive: true },
      });
    }
    dbShifts = await prisma.shift.findMany({
      where: { tenantId, isActive: true },
      orderBy: { code: 'asc' },
    });
  }

  return dbShifts.map((s) => mapDbShift(s, splitMap[s.id]));
}

export async function getEmployeeAssignedShift(
  tenantId: string,
  employeeId: string,
  shifts?: TenantWorkShift[]
): Promise<{ shift: TenantWorkShift; restDay: string; rotationCycle: string }> {
  const allShifts = shifts || (await ensureAndGetShifts(tenantId));
  const empShift = await prisma.employeeShift.findFirst({
    where: { tenantId, employeeId },
    orderBy: { createdAt: 'desc' },
    include: { shift: true },
  });

  const restDayIdx = empShift?.dayOfWeek ?? 0; // 0 = Domingo
  const dayNames = ['Domingo', 'Lunes', 'Martes', 'Miércoles', 'Jueves', 'Viernes', 'Sábado'];
  const restDay = dayNames[restDayIdx] || 'Domingo';

  if (empShift?.shift && empShift.shift.isActive) {
    const mapped = allShifts.find((s) => s.id === empShift.shiftId) || mapDbShift(empShift.shift);
    return { shift: mapped, restDay, rotationCycle: 'SEMANAL' };
  }

  return { shift: allShifts[0], restDay, rotationCycle: 'SEMANAL' };
}

export function getLimaDateInfo(dateInput: Date = new Date()): {
  dateStr: string;
  utcDate: Date;
  dayOfWeek: number;
  hour: number;
  minute: number;
  totalMinutes: number;
} {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'America/Lima',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).formatToParts(dateInput);

  const get = (type: string) => parts.find((p) => p.type === type)?.value || '00';
  const y = get('year');
  const m = get('month');
  const d = get('day');
  let hour = parseInt(get('hour'), 10);
  if (hour === 24) hour = 0;
  const minute = parseInt(get('minute'), 10) || 0;
  const dateStr = `${y}-${m}-${d}`;
  const utcDate = new Date(`${dateStr}T00:00:00.000Z`);
  const dayOfWeek = utcDate.getUTCDay();

  return { dateStr, utcDate, dayOfWeek, hour, minute, totalMinutes: hour * 60 + minute };
}

export async function getEmployeeScheduleForDate(
  tenantId: string,
  employeeId: string,
  targetDate: Date,
  shifts?: TenantWorkShift[]
): Promise<{ shift: TenantWorkShift; isRestDay: boolean; source: 'SPECIFIC_DATE' | 'WEEKLY_TEMPLATE' | 'DEFAULT' }> {
  const allShifts = shifts || (await ensureAndGetShifts(tenantId));
  const { utcDate, dayOfWeek } = getLimaDateInfo(targetDate);

  const empShifts = await prisma.employeeShift.findMany({
    where: { tenantId, employeeId },
    orderBy: { createdAt: 'desc' },
    include: { shift: true },
  });

  // 1. Prioridad máxima: asignación puntual para la fecha calendario exacta
  const exactMatch = empShifts.find(
    (s) => s.specificDate && s.specificDate.toISOString().slice(0, 10) === utcDate.toISOString().slice(0, 10)
  );
  if (exactMatch) {
    const mapped = allShifts.find((sh) => sh.id === exactMatch.shiftId) || mapDbShift(exactMatch.shift) || allShifts[0];
    return { shift: mapped, isRestDay: Boolean(exactMatch.isRestDay), source: 'SPECIFIC_DATE' };
  }

  // 2. Segunda prioridad: plantilla recurrente por día de la semana (specificDate === null && dayOfWeek)
  const templateRows = empShifts.filter((s) => !s.specificDate);
  if (templateRows.length > 1) {
    const dayTemplate = templateRows.find((s) => s.dayOfWeek === dayOfWeek);
    if (dayTemplate) {
      const mapped = allShifts.find((sh) => sh.id === dayTemplate.shiftId) || mapDbShift(dayTemplate.shift) || allShifts[0];
      return { shift: mapped, isRestDay: Boolean(dayTemplate.isRestDay), source: 'WEEKLY_TEMPLATE' };
    }
  } else if (templateRows.length === 1) {
    const single = templateRows[0];
    const mapped = allShifts.find((sh) => sh.id === single.shiftId) || mapDbShift(single.shift) || allShifts[0];
    // Compatibilidad con formato legado donde dayOfWeek almacenaba el día de DSO
    const isLegacyRest = !single.isRestDay && single.dayOfWeek === dayOfWeek && templateRows.length === 1;
    return { shift: mapped, isRestDay: Boolean(single.isRestDay || isLegacyRest), source: 'DEFAULT' };
  }

  return { shift: allShifts[0], isRestDay: dayOfWeek === 0, source: 'DEFAULT' };
}

export async function assignEmployeeShiftInDb(
  tenantId: string,
  employeeId: string,
  shiftIdOrCode: string,
  restDayName: string
) {
  const shifts = await ensureAndGetShifts(tenantId);
  const targetShift =
    shifts.find((s) => s.id === shiftIdOrCode || s.code === shiftIdOrCode) ||
    (shiftIdOrCode === 'TURNO_TARDE'
      ? shifts.find((s) => s.code === 'TT')
      : shiftIdOrCode === 'TURNO_NOCHE'
        ? shifts.find((s) => s.code === 'TN')
        : shifts.find((s) => s.code === 'TM')) ||
    shifts[0];

  const dayNames = ['Domingo', 'Lunes', 'Martes', 'Miércoles', 'Jueves', 'Viernes', 'Sábado'];
  const dayIdx = dayNames.findIndex((d) => d.toLowerCase() === (restDayName || 'Domingo').toLowerCase());
  const dayOfWeek = dayIdx >= 0 ? dayIdx : 0;

  await prisma.employeeShift.deleteMany({
    where: { tenantId, employeeId, specificDate: null },
  });

  return prisma.employeeShift.create({
    data: {
      tenantId,
      employeeId,
      shiftId: targetShift.id,
      dayOfWeek,
      isRestDay: false,
    },
  });
}

// ==================== ALMACÉN & KARDEX (PostgreSQL) ====================

const DEFAULT_WAREHOUSE_CATALOG = [
  { code: 'INS-001', name: 'Pollo Entero Eviscerado (1.8 - 2.0 kg)', category: 'carnes', unit: 'Unid', currentStock: 85, minimumStock: 30, costPrice: 17.5, salePrice: 120 },
  { code: 'INS-002', name: 'Molleja de Pollo Fresca', category: 'carnes', unit: 'Kg', currentStock: 14, minimumStock: 10, costPrice: 12.0, salePrice: 35 },
  { code: 'INS-003', name: 'Corazón de Pollo / Res (Anticuchera)', category: 'carnes', unit: 'Kg', currentStock: 18, minimumStock: 12, costPrice: 22.0, salePrice: 40 },
  { code: 'INS-004', name: 'Filete de Pechuga de Pollo', category: 'carnes', unit: 'Kg', currentStock: 25, minimumStock: 15, costPrice: 19.8, salePrice: 50 },
  { code: 'INS-005', name: 'Chuleta Parrillera de Cerdo', category: 'carnes', unit: 'Kg', currentStock: 12, minimumStock: 10, costPrice: 18.5, salePrice: 30 },
  { code: 'INS-006', name: 'Lomo Fino / Bife Parrillero', category: 'carnes', unit: 'Kg', currentStock: 8, minimumStock: 10, costPrice: 38.0, salePrice: 25 },
  { code: 'INS-007', name: 'Chorizo Parrillero Ahumado', category: 'carnes', unit: 'Kg', currentStock: 16, minimumStock: 8, costPrice: 24.0, salePrice: 30 },
  { code: 'INS-008', name: 'Papa Canchán / Yungay Seleccionada', category: 'verduras', unit: 'Saco 50kg', currentStock: 12, minimumStock: 5, costPrice: 95.0, salePrice: 20 },
  { code: 'INS-009', name: 'Lechuga Criolla e Hidropónica Fresca', category: 'verduras', unit: 'Docena', currentStock: 6, minimumStock: 8, costPrice: 14.0, salePrice: 25 },
  { code: 'INS-010', name: 'Limón Sutil Seleccionado', category: 'verduras', unit: 'Malla 20kg', currentStock: 5, minimumStock: 3, costPrice: 75.0, salePrice: 10 },
  { code: 'INS-011', name: 'Cebolla Roja Calidad A', category: 'verduras', unit: 'Saco 50kg', currentStock: 4, minimumStock: 2, costPrice: 80.0, salePrice: 8 },
  { code: 'INS-012', name: 'Carbón Vegetal de Algarrobo', category: 'abarrotes', unit: 'Saco 40kg', currentStock: 35, minimumStock: 15, costPrice: 65.0, salePrice: 60 },
  { code: 'INS-013', name: 'Aceite Vegetal Gran Cocina', category: 'abarrotes', unit: 'Bidón 20L', currentStock: 14, minimumStock: 6, costPrice: 135.0, salePrice: 25 },
  { code: 'INS-014', name: 'Ají Panca Especial Molido Puro', category: 'abarrotes', unit: 'Balde 10kg', currentStock: 3, minimumStock: 4, costPrice: 68.0, salePrice: 12 },
  { code: 'INS-018', name: 'Inca Kola 1.5L No Retornable', category: 'bebidas', unit: 'Paq. 6u', currentStock: 28, minimumStock: 10, costPrice: 32.5, salePrice: 45 },
  { code: 'INS-020', name: 'Coca Cola 1.5L No Retornable', category: 'bebidas', unit: 'Paq. 6u', currentStock: 24, minimumStock: 10, costPrice: 33.0, salePrice: 40 },
  { code: 'INS-021', name: 'Cerveza Cusqueña Trigo / Dorada 330ml', category: 'bebidas', unit: 'Caja 24u', currentStock: 15, minimumStock: 8, costPrice: 88.0, salePrice: 30 },
  { code: 'INS-024', name: 'Caja Pollo a la Brasa Térmica Pío Rico', category: 'descartables', unit: 'Millar', currentStock: 4, minimumStock: 2, costPrice: 380.0, salePrice: 8 },
  { code: 'INS-028', name: 'Desengrasante Industrial Horno Parrillero', category: 'limpieza', unit: 'Galón 4L', currentStock: 6, minimumStock: 3, costPrice: 48.0, salePrice: 12 },
];

export function computeStockStatus(currentStock: number, minimumStock: number): 'OPTIMO' | 'POR_AGOTAR' | 'CRITICO' {
  if (currentStock <= minimumStock) return 'CRITICO';
  if (currentStock <= minimumStock * 1.5) return 'POR_AGOTAR';
  return 'OPTIMO';
}

export async function ensureAndGetWarehouse(tenantId: string) {
  const items = await prisma.warehouseItem.findMany({
    where: { tenantId, isActive: true },
    orderBy: { code: 'asc' },
  });

  const movements = await prisma.warehouseMovement.findMany({
    where: { tenantId },
    include: { item: true },
    orderBy: { date: 'desc' },
    take: 500,
  });

  const formattedItems = items.map((i) => ({
    id: i.id,
    code: i.code,
    name: i.name,
    category: i.category,
    unit: i.unit,
    currentStock: i.currentStock,
    minStock: i.minimumStock,
    idealStock: i.salePrice && i.salePrice > 0 ? i.salePrice : Math.max(20, i.minimumStock * 3),
    unitCost: i.costPrice,
    lastSupplier: i.category === 'carnes' ? 'San Fernando S.A.' : i.category === 'bebidas' ? 'Arca Continental Lindley S.A.' : 'Proveedor Local',
    status: computeStockStatus(i.currentStock, i.minimumStock),
    updatedAt: i.updatedAt.toISOString().replace('T', ' ').substring(0, 16),
  }));

  const formattedMovements = movements.map((m) => ({
    id: m.id,
    itemId: m.itemId,
    itemCode: m.item?.code || '',
    itemName: m.item?.name || 'Insumo',
    category: m.item?.category || 'abarrotes',
    type: m.movementType,
    date: m.date.toISOString().split('T')[0],
    quantity: m.quantity,
    unit: m.item?.unit || 'Unid',
    unitCost: m.unitCost,
    totalCost: m.totalCost,
    balanceStock: m.balanceStock,
    documentNumber: m.referenceDoc || 'DOC-INT',
    destinationOrSupplier: m.movementType.startsWith('SALIDA_')
      ? `Área ${m.movementType.replace('SALIDA_', '')}`
      : m.movementType === 'MERMA'
        ? 'Baja Operativa / Merma'
        : 'Almacén / Proveedor',
    responsible: m.responsible || 'Responsable Almacén',
    notes: m.notes || '',
  }));

  return { items: formattedItems, movements: formattedMovements };
}

// ==================== CONTROL OPERATIVO DIARIO (PostgreSQL + Legacy JSON Fallback) ====================

export async function getDailyControlWithWarehouse(tenantId: string, category: string, dateStr: string) {
  const cleanCat = category.toUpperCase();
  const targetDate = new Date(`${dateStr.slice(0, 10)}T00:00:00.000Z`);

  const dbControl = await prisma.dailyShiftControl.findFirst({
    where: {
      tenantId,
      category: cleanCat,
      date: targetDate,
    },
    include: { items: { orderBy: { createdAt: 'asc' } } },
  });

  // Consultar despachos de almacén para esta fecha y área (Cruce Almacén -> Control Diario)
  const movementTypeMap: Record<string, string> = {
    PARRILLAS: 'SALIDA_PARRILLAS',
    COCINA: 'SALIDA_COCINA',
    BAR: 'SALIDA_BAR',
  };
  const targetMovementType = movementTypeMap[cleanCat];
  const dayStart = new Date(`${dateStr.slice(0, 10)}T00:00:00.000Z`);
  const dayEnd = new Date(`${dateStr.slice(0, 10)}T23:59:59.999Z`);

  const warehouseDispatches = targetMovementType
    ? await prisma.warehouseMovement.findMany({
        where: {
          tenantId,
          movementType: targetMovementType,
          date: { gte: dayStart, lte: dayEnd },
        },
        include: { item: true },
      })
    : [];

  if (dbControl && dbControl.items.length > 0) {
    const mappedItems = dbControl.items.map((it) => {
      let extra: any = {};
      try {
        if (it.notes && it.notes.startsWith('{')) {
          extra = JSON.parse(it.notes);
        }
      } catch {
        extra = { textNotes: it.notes };
      }
      return {
        id: it.id,
        category: category.toLowerCase(),
        date: dateStr,
        productName: it.productName,
        shift: it.shift === 'NIGHT' || it.shift === 'NOCHE' ? 'NIGHT' : 'DAY',
        initialStock: it.initialStock,
        production: it.incomingQty,
        totalStock: it.totalAvailable,
        finalStock: it.finalStock,
        realConsumption: it.calculatedStock,
        salesStore: it.salesShop,
        salesDelivery: it.salesDelivery,
        totalSales: it.salesTotal,
        salesAmount: extra.salesAmount ?? 0,
        physicalLoss: it.reportedLoss ?? 0,
        difference: it.difference,
        notes: extra.textNotes ?? (it.notes && !it.notes.startsWith('{') ? it.notes : ''),
        supervisor: it.responsible || dbControl.supervisor || '',
        createdAt: it.createdAt.toISOString(),
      };
    });

    return {
      data: {
        tenantId,
        category: category.toLowerCase(),
        date: dateStr,
        items: mappedItems,
        notes: dbControl.notes || '',
        supervisor: dbControl.supervisor || '',
        updatedAt: dbControl.updatedAt.toISOString(),
      },
      warehouseDispatches: warehouseDispatches.map((d) => ({
        id: d.id,
        itemName: d.item?.name,
        quantity: d.quantity,
        unit: d.item?.unit,
        responsible: d.responsible,
        documentNumber: d.referenceDoc,
      })),
    };
  }

  return {
    data: null,
    warehouseDispatches: warehouseDispatches.map((d) => ({
      id: d.id,
      itemName: d.item?.name,
      quantity: d.quantity,
      unit: d.item?.unit,
      responsible: d.responsible,
      documentNumber: d.referenceDoc,
    })),
  };
}

export async function getAllControlRecordsFromDb(tenantId: string) {
  const controls = await prisma.dailyShiftControl.findMany({
    where: { tenantId },
    include: { items: { orderBy: { createdAt: 'asc' } } },
    orderBy: { date: 'desc' },
  });

  const flat: any[] = [];
  for (const ctrl of controls) {
    const dateStr = ctrl.date.toISOString().split('T')[0];
    const cat = ctrl.category.toLowerCase();
    for (const it of ctrl.items) {
      let extra: any = {};
      try {
        if (it.notes && it.notes.startsWith('{')) {
          extra = JSON.parse(it.notes);
        }
      } catch {
        extra = { textNotes: it.notes };
      }
      flat.push({
        id: it.id,
        category: cat,
        date: dateStr,
        productName: it.productName,
        shift: it.shift === 'NIGHT' || it.shift === 'NOCHE' ? 'NIGHT' : 'DAY',
        initialStock: it.initialStock,
        production: it.incomingQty,
        totalStock: it.totalAvailable,
        finalStock: it.finalStock,
        realConsumption: it.calculatedStock,
        salesStore: it.salesShop,
        salesDelivery: it.salesDelivery,
        totalSales: it.salesTotal,
        salesAmount: extra.salesAmount ?? 0,
        physicalLoss: it.reportedLoss ?? 0,
        difference: it.difference,
        notes: extra.textNotes ?? (it.notes && !it.notes.startsWith('{') ? it.notes : ''),
        supervisor: it.responsible || ctrl.supervisor || '',
        createdAt: it.createdAt.toISOString(),
      });
    }
  }
  return flat;
}
