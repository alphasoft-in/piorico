import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcrypt';

const prisma = new PrismaClient();

async function main() {
  console.log('🌱 Sembrando datos reales para INVERSIONES DORMANDU E.I.R.L. (Pío Rico)...');

  const tenantId = 'piorico-rrhh-id';
  const defaultHash = await bcrypt.hash('123456', 10);

  // 1. Usuarios del Sistema (Gestión y Operaciones)
  const systemUsers = [
    {
      email: 'rtipiani@gmail.com',
      fullName: 'Roberto Tipiani',
      role: 'TENANT_ADMIN',
      isActive: true,
      lastLoginAt: new Date(),
    },
    {
      email: 'admin@piorico.pe',
      fullName: 'Administrador Pío Rico RRHH',
      role: 'HR_MANAGER',
      isActive: true,
      lastLoginAt: new Date(Date.now() - 3600000 * 3),
    },
    {
      email: 'planillas@piorico.pe',
      fullName: 'Carmen Salazar',
      role: 'PAYROLL_ANALYST',
      isActive: true,
      lastLoginAt: new Date(Date.now() - 86400000),
    },
    {
      email: 'operaciones@piorico.pe',
      fullName: 'Jorge Mendoza',
      role: 'ATTENDANCE_SUPERVISOR',
      isActive: true,
      lastLoginAt: new Date(Date.now() - 3600000 * 5),
    },
  ];

  for (const u of systemUsers) {
    const existing = await prisma.user.findUnique({ where: { email: u.email } });
    if (existing) {
      await prisma.user.update({
        where: { email: u.email },
        data: {
          fullName: u.fullName,
          role: u.role,
          tenantId,
          isActive: u.isActive,
          lastLoginAt: u.lastLoginAt,
        },
      });
      console.log(`✓ Usuario del sistema actualizado: ${u.email} (${u.role})`);
    } else {
      await prisma.user.create({
        data: {
          email: u.email,
          fullName: u.fullName,
          passwordHash: defaultHash,
          role: u.role,
          tenantId,
          isActive: u.isActive,
          lastLoginAt: u.lastLoginAt,
        },
      });
      console.log(`✓ Usuario del sistema creado: ${u.email} (${u.role})`);
    }
  }

  // 2. Colaboradores en Nómina (T-Registro / Employee)
  const employeesData = [
    {
      documentType: '01',
      documentNumber: '15394952',
      firstName: 'ELENA',
      paternalSurname: 'AUDANTE',
      maternalSurname: 'VDA DE TIPIANI',
      fullName: 'ELENA AUDANTE VDA DE TIPIANI',
      position: 'Asistente de Operaciones',
      department: 'Operaciones',
      regime: 'DL_728',
      basicSalary: 1230.00,
      hasFamilyAllowance: true,
      pensionSystem: 'INTEGRA',
      afpCommissionType: 'MIXTA',
      bankName: 'BCP',
      bankAccountNumber: '193-45892147-0-12',
      bankCci: '00219300458921470125',
      email: 'eaudante@piorico.pe',
      phone: '956123456',
      status: 'ACTIVE',
    },
    {
      documentType: '01',
      documentNumber: '45829103',
      firstName: 'CARLOS',
      paternalSurname: 'MENDOZA',
      maternalSurname: 'GARCIA',
      fullName: 'CARLOS MENDOZA GARCIA',
      position: 'Maestro Parrillero',
      department: 'Parrillas',
      regime: 'DL_728',
      basicSalary: 1600.00,
      hasFamilyAllowance: true,
      pensionSystem: 'PRIMA',
      afpCommissionType: 'FLUJO',
      bankName: 'BBVA',
      bankAccountNumber: '0011-0182-0200482910',
      bankCci: '01118200020048291054',
      email: 'cmendoza@piorico.pe',
      phone: '984512390',
      status: 'ACTIVE',
    },
    {
      documentType: '01',
      documentNumber: '72914852',
      firstName: 'ROSA MARIA',
      paternalSurname: 'FLORES',
      maternalSurname: 'QUISPE',
      fullName: 'ROSA MARIA FLORES QUISPE',
      position: 'Cajera y Atención Salón',
      department: 'Servicio & Salón',
      regime: 'DL_728',
      basicSalary: 1230.00,
      hasFamilyAllowance: false,
      pensionSystem: 'ONP',
      afpCommissionType: 'FLUJO',
      bankName: 'INTERBANK',
      bankAccountNumber: '200-3001849201',
      bankCci: '00320001300184920148',
      email: 'rflores@piorico.pe',
      phone: '971283940',
      status: 'ACTIVE',
    },
    {
      documentType: '01',
      documentNumber: '43901284',
      firstName: 'JUAN PABLO',
      paternalSurname: 'HUAMAN',
      maternalSurname: 'CASTILLO',
      fullName: 'JUAN PABLO HUAMAN CASTILLO',
      position: 'Cocinero de Broaster & Guarniciones',
      department: 'Cocina',
      regime: 'DL_728',
      basicSalary: 1450.00,
      hasFamilyAllowance: true,
      pensionSystem: 'PROFUTURO',
      afpCommissionType: 'MIXTA',
      bankName: 'BCP',
      bankAccountNumber: '194-91823746-0-88',
      bankCci: '00219400918237460882',
      email: 'jhuaman@piorico.pe',
      phone: '962819340',
      status: 'ACTIVE',
    },
    {
      documentType: '01',
      documentNumber: '71239485',
      firstName: 'LUIS ALBERTO',
      paternalSurname: 'SANCHEZ',
      maternalSurname: 'TORRES',
      fullName: 'LUIS ALBERTO SANCHEZ TORRES',
      position: 'Ayudante de Cocina y Bar',
      department: 'Cocina & Bar',
      regime: 'DL_728',
      basicSalary: 1230.00,
      hasFamilyAllowance: false,
      pensionSystem: 'HABITAT',
      afpCommissionType: 'MIXTA',
      bankName: 'BCP',
      bankAccountNumber: '191-82736451-0-45',
      bankCci: '00219100827364510459',
      email: 'lsanchez@piorico.pe',
      phone: '945829104',
      status: 'ACTIVE',
    },
  ];

  for (const emp of employeesData) {
    const existingEmp = await prisma.employee.findUnique({
      where: {
        tenantId_documentNumber: {
          tenantId,
          documentNumber: emp.documentNumber,
        },
      },
    });

    if (existingEmp) {
      await prisma.employee.update({
        where: { id: existingEmp.id },
        data: emp,
      });
      console.log(`✓ Colaborador actualizado en T-Registro: ${emp.documentNumber} - ${emp.fullName}`);
    } else {
      await prisma.employee.create({
        data: {
          ...emp,
          tenantId,
        },
      });
      console.log(`✓ Colaborador registrado en T-Registro: ${emp.documentNumber} - ${emp.fullName}`);
    }
  }

  // 3. Usuarios Colaboradores (Cuentas con acceso de autoservicio)
  const collaboratorUsers = [
    {
      email: 'eaudante@piorico.pe',
      fullName: 'ELENA AUDANTE VDA DE TIPIANI',
      role: 'EMPLOYEE',
      lastLoginAt: new Date(Date.now() - 86400000 * 2),
    },
    {
      email: 'cmendoza@piorico.pe',
      fullName: 'CARLOS MENDOZA GARCIA',
      role: 'EMPLOYEE',
      lastLoginAt: new Date(Date.now() - 86400000 * 4),
    },
    {
      email: 'rflores@piorico.pe',
      fullName: 'ROSA MARIA FLORES QUISPE',
      role: 'EMPLOYEE',
      lastLoginAt: null,
    },
  ];

  for (const cu of collaboratorUsers) {
    const existing = await prisma.user.findUnique({ where: { email: cu.email } });
    if (existing) {
      await prisma.user.update({
        where: { email: cu.email },
        data: {
          fullName: cu.fullName,
          role: cu.role,
          tenantId,
          isActive: true,
          lastLoginAt: cu.lastLoginAt,
        },
      });
      console.log(`✓ Usuario Colaborador actualizado: ${cu.email}`);
    } else {
      await prisma.user.create({
        data: {
          email: cu.email,
          fullName: cu.fullName,
          passwordHash: defaultHash,
          role: cu.role,
          tenantId,
          isActive: true,
          lastLoginAt: cu.lastLoginAt,
        },
      });
      console.log(`✓ Usuario Colaborador creado: ${cu.email}`);
    }
  }

  console.log('✅ Seeding completado con éxito!');
}

main().catch(console.error).finally(() => prisma.$disconnect());
