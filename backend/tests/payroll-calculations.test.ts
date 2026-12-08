import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeEmployerContributions,
  computeProgressiveTax5thAnnual,
  computeTax5thCategoryMonthly,
} from '../src/modules/tenant/payroll-benefits.routes.js';

const baseSettings: any = {
  essaludPct: 9.0,
  essaludAgrarioPct: 6.0,
  epsCreditPct: 2.25,
  sctrPct: 1.23,
  vidaLeyPct: 0.7,
};

test('computeEmployerContributions aplica RMV mínima, EPS, SCTR y Vida Ley', () => {
  // Remuneración bajo RMV: usa minHealthBase (1130) para EsSalud, computableBase (800) para Vida Ley
  const lowSalary = computeEmployerContributions({
    emp: { healthSystem: 'ESSALUD', hasSctr: false, hasLifeInsurance: true },
    settings: baseSettings,
    computableBase: 800,
    minHealthBase: 1130,
    isAgrarian: false,
  });
  assert.equal(lowSalary.essaludContribution, 101.7); // 1130 * 9%
  assert.equal(lowSalary.epsContribution, 0);
  assert.equal(lowSalary.sctrContribution, 0);
  assert.equal(lowSalary.vidaLeyContribution, 5.6); // 800 * 0.7%

  // Colaborador con EPS y SCTR en régimen general
  const epsEmp = computeEmployerContributions({
    emp: { healthSystem: 'EPS', hasSctr: true, hasLifeInsurance: true },
    settings: baseSettings,
    computableBase: 2000,
    minHealthBase: 1130,
    isAgrarian: false,
  });
  assert.equal(epsEmp.essaludContribution, 135); // 2000 * 6.75%
  assert.equal(epsEmp.epsContribution, 45); // 2000 * 2.25%
  assert.equal(epsEmp.sctrContribution, 24.6); // 2000 * 1.23%
  assert.equal(epsEmp.vidaLeyContribution, 14); // 2000 * 0.7%
});

test('computeProgressiveTax5thAnnual aplica tramos progresivos LIR correctamente', () => {
  const uit = 5350;
  assert.equal(computeProgressiveTax5thAnnual(0, uit), 0);
  assert.equal(computeProgressiveTax5thAnnual(10_000, uit), 800); // 100% en tramo 8% (<= 5 UIT = 26,750)

  // Base 30,000: primeros 26,750 al 8% (2,140) + restantes 3,250 al 14% (455) = 2,595
  assert.equal(computeProgressiveTax5thAnnual(30_000, uit), 2595);
});

test('computeTax5thCategoryMonthly exonera <= 7 UIT y divide según mes Art. 40 LIR', () => {
  const uit = 5350; // 7 UIT = 37,450

  // Sueldo 2,500 * 14 (12 meses + 2 gratis) = 35,000 <= 37,450 => exonerado
  const exempt = computeTax5thCategoryMonthly({
    emp: { regime: 'DL_728', hireDate: new Date('2025-01-01T00:00:00Z') },
    year: 2026,
    month: 1,
    monthlyHabitual: 2500,
    uit,
    isQuincenal: false,
    priorMonthsData: new Map(),
  });
  assert.equal(exempt, 0);

  // Sueldo 4,000 * 14 = 56,000; imponible = 56,000 - 37,450 = 18,550 (< 5 UIT) -> anual = 1,484 -> enero / 12 = 123.67
  const taxableMonth1 = computeTax5thCategoryMonthly({
    emp: { regime: 'DL_728', hireDate: new Date('2025-01-01T00:00:00Z') },
    year: 2026,
    month: 1,
    monthlyHabitual: 4000,
    uit,
    isQuincenal: false,
    priorMonthsData: new Map(),
  });
  assert.equal(taxableMonth1, 123.67);

  // Quincenal retiene exactamente la mitad redondeada a 2 decimales
  const taxableQuincena = computeTax5thCategoryMonthly({
    emp: { regime: 'DL_728', hireDate: new Date('2025-01-01T00:00:00Z') },
    year: 2026,
    month: 1,
    monthlyHabitual: 4000,
    uit,
    isQuincenal: true,
    priorMonthsData: new Map(),
  });
  assert.equal(taxableQuincena, 61.83);
});
