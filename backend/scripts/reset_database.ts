import { PrismaClient } from '@prisma/client';
import * as bcrypt from 'bcrypt';
import * as fs from 'fs';
import * as path from 'path';
import dotenv from 'dotenv';
dotenv.config();

const prisma = new PrismaClient();

async function main() {
  console.log('🔄 ==========================================');
  console.log('🔄 RESTABLECIMIENTO TOTAL DE LA BASE DE DATOS');
  console.log('🔄 ==========================================\n');

  // 1. BACKUP DE SEGURIDAD PREVIO
  console.log('📦 Paso 1: Generando backup de seguridad previo...');
  try {
    const backupDir = path.resolve(process.cwd(), 'backend/data/backups');
    if (!fs.existsSync(backupDir)) {
      fs.mkdirSync(backupDir, { recursive: true });
    }
    const currentData = {
      timestamp: new Date().toISOString(),
      tenants: await prisma.tenant.findMany(),
      users: await prisma.user.findMany(),
      employees: await prisma.employee.findMany(),
      attendanceRecords: await prisma.attendanceRecord.findMany(),
      payrollPeriods: await prisma.payrollPeriod.findMany(),
      payrollDetails: await prisma.payrollDetail.findMany(),
      auditLogs: await prisma.auditLog.findMany(),
    };
    const backupPath = path.join(backupDir, `pre_reset_backup_${Date.now()}.json`);
    fs.writeFileSync(backupPath, JSON.stringify(currentData, null, 2), 'utf-8');
    console.log(`✅ Backup preventivo guardado en: ${backupPath}\n`);
  } catch (err) {
    console.warn('⚠️ Advertencia al generar backup preventivo:', err);
  }

  // 2. ELIMINACIÓN DE REGISTROS TRANSACCIONALES Y OPERATIVOS
  console.log('🧹 Paso 2: Eliminando datos transaccionales de prueba...');
  
  const delPayrollDetails = await prisma.payrollDetail.deleteMany();
  console.log(`   - Boletas / Detalles de planilla eliminados: ${delPayrollDetails.count}`);

  const delPayrollPeriods = await prisma.payrollPeriod.deleteMany();
  console.log(`   - Periodos de nómina eliminados: ${delPayrollPeriods.count}`);

  const delAttendances = await prisma.attendanceRecord.deleteMany();
  console.log(`   - Marcaciones y asistencias eliminadas: ${delAttendances.count}`);

  const delAudit = await prisma.auditLog.deleteMany();
  console.log(`   - Registros de auditoría eliminados: ${delAudit.count}`);

  const delEmployees = await prisma.employee.deleteMany();
  console.log(`   - Colaboradores (T-Registro) eliminados: ${delEmployees.count}`);

  try {
    const delCache = await prisma.sunatCompanyCache.deleteMany();
    console.log(`   - Caché SUNAT limpiada: ${delCache.count}`);
  } catch (_) { }

  // 3. LIMPIEZA DE ARCHIVOS DE CONTROL OPERATIVO LOCAL
  console.log('\n📁 Paso 3: Limpiando hojas de control operativo local...');
  const controlDirs = [
    path.resolve(process.cwd(), 'data/control/piorico-rrhh-id'),
    path.resolve(process.cwd(), 'backend/data/control/piorico-rrhh-id')
  ];
  for (const dir of controlDirs) {
    if (fs.existsSync(dir)) {
      const files = fs.readdirSync(dir);
      for (const f of files) {
        if (f.endsWith('.json')) {
          try {
            fs.unlinkSync(path.join(dir, f));
          } catch (_) { }
        }
      }
      console.log(`   - Archivos eliminados en ${dir}: ${files.length}`);
    }
  }

  // 4. ASEGURAR TENANT OFICIAL (PÍO RICO)
  console.log('\n🏢 Paso 4: Verificando y configurando Empresa Inquilina (Tenant Pío Rico)...');
  const tenantId = 'piorico-rrhh-id';
  const tenant = await prisma.tenant.upsert({
    where: { id: tenantId },
    update: {
      ruc: '20611418605',
      businessName: 'INVERSIONES DORMANDU E.I.R.L.',
      tradeName: 'Pío Rico',
      plan: 'ENTERPRISE',
      status: 'ACTIVE',
      maxEmployees: 500,
      contactEmail: 'rtipiani@gmail.com',
      contactPhone: '+51 984512390',
      address: 'Av. Nicolás de Piérola 450, Lima',
      ubigeo: '150101',
    },
    create: {
      id: tenantId,
      ruc: '20611418605',
      businessName: 'INVERSIONES DORMANDU E.I.R.L.',
      tradeName: 'Pío Rico',
      plan: 'ENTERPRISE',
      status: 'ACTIVE',
      maxEmployees: 500,
      contactEmail: 'rtipiani@gmail.com',
      contactPhone: '+51 984512390',
      address: 'Av. Nicolás de Piérola 450, Lima',
      ubigeo: '150101',
    },
  });
  console.log(`✅ Tenant activo: ${tenant.tradeName} - ${tenant.businessName} (RUC: ${tenant.ruc})`);

  // 5. CONFIGURAR USUARIOS DEL SISTEMA
  console.log('\n👤 Paso 5: Configurando usuarios del sistema...');
  const saltRounds = 10;
  const hash123 = await bcrypt.hash('password123', saltRounds);

  const adminEmail = 'rtipiani@gmail.com';
  const adminUser = await prisma.user.upsert({
    where: { email: adminEmail },
    update: {
      fullName: 'Roberto Tipiani (Administrador)',
      role: 'SUPER_ADMIN',
      isActive: true,
      tenantId: tenant.id,
      passwordHash: hash123,
    },
    create: {
      email: adminEmail,
      fullName: 'Roberto Tipiani (Administrador)',
      passwordHash: hash123,
      role: 'SUPER_ADMIN',
      isActive: true,
      tenantId: tenant.id,
    },
  });
  console.log(`✅ Administrador Principal configurado:`);
  console.log(`   - Email: ${adminUser.email}`);
  console.log(`   - Rol: ${adminUser.role}`);
  console.log(`   - Contraseña: password123`);

  // 6. ASEGURAR PARÁMETROS LEGALES PERÚ (RMV, UIT, ESSALUD, ONP, AFP)
  console.log('\n🇵🇪 Paso 6: Verificando parámetros de ley vigentes 2026...');
  const legalParametersData = [
    {
      parameterKey: 'RMV',
      category: 'LABOR_BENEFIT',
      name: 'Remuneración Mínima Vital',
      numericValue: 1230.00,
      referenceLaw: 'D.S. 015-2026-TR',
      effectiveStartDate: new Date('2026-01-01'),
      description: 'Piso salarial legal para jornada completa de 48 horas y base para Asignación Familiar (10%)',
    },
    {
      parameterKey: 'UIT',
      category: 'TAX',
      name: 'Unidad Impositiva Tributaria 2026',
      numericValue: 5500.00,
      referenceLaw: 'D.S. MEF 2026',
      effectiveStartDate: new Date('2026-01-01'),
      description: 'Base para la deducción de 7 UIT (S/ 38,500) y tramos progresivos de 5ta Categoría',
    },
    {
      parameterKey: 'ESSALUD_REGULAR',
      category: 'HEALTH',
      name: 'Aporte Empleador EsSalud',
      numericValue: 0.09,
      referenceLaw: 'Ley N° 26790',
      effectiveStartDate: new Date('2020-01-01'),
      description: '9% sobre la remuneración asegurable del mes',
    },
    {
      parameterKey: 'ONP_PERCENTAGE',
      category: 'PENSION',
      name: 'Aporte Trabajador ONP (D.L. 19990)',
      numericValue: 0.13,
      referenceLaw: 'D.L. 19990',
      effectiveStartDate: new Date('2020-01-01'),
      description: '13% de retención directa al sueldo asegurable',
    },
    {
      parameterKey: 'AFP_PRIMA_SEGURO_RATE',
      category: 'PENSION',
      name: 'Tasa Prima de Seguro AFP (SBS)',
      numericValue: 0.0137,
      referenceLaw: 'Circular SBS AFP',
      effectiveStartDate: new Date('2026-10-01'),
      description: '1.37% sobre remuneración hasta el tope máximo asegurable de la SBS',
    },
    {
      parameterKey: 'AFP_TOPE_SEGURO',
      category: 'PENSION',
      name: 'Remuneración Máxima Asegurable Prima SBS',
      numericValue: 12732.70,
      referenceLaw: 'Circular SBS AFP Noviembre 2026',
      effectiveStartDate: new Date('2026-10-01'),
      description: 'Tope trimestral para la aplicación de la tasa de prima de seguro previsional',
    },
    {
      parameterKey: 'ASIGNACION_FAMILIAR_PCT',
      category: 'LABOR_BENEFIT',
      name: 'Porcentaje Asignación Familiar',
      numericValue: 0.10,
      referenceLaw: 'Ley N° 25129',
      effectiveStartDate: new Date('2020-01-01'),
      description: '10% de la RMV vigente para trabajadores con hijos menores (S/ 123.00)',
    },
  ];

  for (const param of legalParametersData) {
    const existing = await prisma.legalParameter.findFirst({
      where: { parameterKey: param.parameterKey },
    });
    if (!existing) {
      await prisma.legalParameter.create({ data: param });
    }
  }
  console.log('✅ Parámetros de ley verificados.');

  // 7. RECUENTO Y ESTADO FINAL
  const finalEmps = await prisma.employee.count();
  const finalAttendances = await prisma.attendanceRecord.count();
  const finalPayrolls = await prisma.payrollPeriod.count();
  const finalDetails = await prisma.payrollDetail.count();
  const finalUsers = await prisma.user.count();

  console.log('\n📊 ==========================================');
  console.log('📊 ESTADO FINAL DE LA BASE DE DATOS (LIMPIA):');
  console.log('📊 ==========================================');
  console.log(`   - Colaboradores activos:       ${finalEmps}`);
  console.log(`   - Marcaciones de asistencia:   ${finalAttendances}`);
  console.log(`   - Periodos de planilla:        ${finalPayrolls}`);
  console.log(`   - Boletas de pago:             ${finalDetails}`);
  console.log(`   - Usuarios del sistema:        ${finalUsers}`);
  console.log('✨ Base de datos 100% restablecida y lista para iniciar pruebas.');
}

main()
  .catch((e) => {
    console.error('❌ Error durante el restablecimiento:', e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
