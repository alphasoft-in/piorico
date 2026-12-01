import { PrismaClient } from '@prisma/client';
import dotenv from 'dotenv';
dotenv.config();

const prisma = new PrismaClient();

async function main() {
  console.log('🗑️ Eliminando todos los colaboradores para dejar la base de datos totalmente vacía...');

  // 1. Eliminar todos los empleados
  const deletedEmployees = await prisma.employee.deleteMany();
  console.log(`- Colaboradores eliminados: ${deletedEmployees.count}`);

  // 2. Verificar estado final
  const empCount = await prisma.employee.count();
  const payrollCount = await prisma.payrollPeriod.count();
  const detailCount = await prisma.payrollDetail.count();
  const attendanceCount = await prisma.attendanceRecord.count();
  const tenants = await prisma.tenant.findMany({ select: { id: true, businessName: true, ruc: true } });
  const users = await prisma.user.findMany({ select: { id: true, email: true, fullName: true, role: true } });

  console.log('\n📊 Estado actual de la base de datos:');
  console.log({
    empCount,
    payrollCount,
    detailCount,
    attendanceCount,
    tenants,
    users
  });
  console.log('✅ Base de datos restablecida a 0 absoluto lista para iniciar desde cero.');
}

main().catch(console.error).finally(() => prisma.$disconnect());
