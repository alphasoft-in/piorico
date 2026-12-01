import { PrismaClient } from '@prisma/client';
import * as fs from 'fs';
import * as path from 'path';
import dotenv from 'dotenv';
dotenv.config();

const prisma = new PrismaClient();

async function main() {
  console.log('🧹 Iniciando restablecimiento de cálculos y registros transaccionales...');

  // 1. Eliminar boletas / detalles de planilla
  const deletedDetails = await prisma.payrollDetail.deleteMany();
  console.log(`- Boletas/Detalles de planilla eliminados: ${deletedDetails.count}`);

  // 2. Eliminar periodos de planilla
  const deletedPeriods = await prisma.payrollPeriod.deleteMany();
  console.log(`- Periodos de planilla eliminados: ${deletedPeriods.count}`);

  // 3. Eliminar marcaciones y asistencias
  const deletedAttendances = await prisma.attendanceRecord.deleteMany();
  console.log(`- Marcaciones y asistencias eliminadas: ${deletedAttendances.count}`);

  // 4. Eliminar logs de auditoría transaccional
  const deletedAudit = await prisma.auditLog.deleteMany();
  console.log(`- Logs de auditoría eliminados: ${deletedAudit.count}`);

  // 5. Limpiar archivos de cuadre operativo local
  const controlDir = path.resolve(process.cwd(), 'backend/data/control/piorico-rrhh-id');
  if (fs.existsSync(controlDir)) {
    const files = fs.readdirSync(controlDir);
    for (const f of files) {
      if (f.endsWith('.json')) {
        fs.unlinkSync(path.join(controlDir, f));
      }
    }
    console.log(`- Archivos de control operativo eliminados: ${files.length}`);
  }

  console.log('✅ Restablecimiento de cálculos completado con éxito.');
}

main().catch(console.error).finally(() => prisma.$disconnect());
