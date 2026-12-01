import { PrismaClient } from '@prisma/client';
import dotenv from 'dotenv';
dotenv.config();

const prisma = new PrismaClient();
async function main() {
  const emps = await prisma.employee.findMany({
    select: {
      id: true,
      documentNumber: true,
      fullName: true,
      basicSalary: true,
      pensionSystem: true,
      cuspp: true,
      bankAccountNumber: true,
      hireDate: true,
      status: true
    }
  });
  console.log(`Found ${emps.length} employees:`);
  console.log(emps.slice(0, 5));
}
main().catch(console.error).finally(() => prisma.$disconnect());
