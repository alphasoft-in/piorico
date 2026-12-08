import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeEmployeeDocType } from '../src/modules/tenant/tenant-context.js';
import { enrichKioskDevicesForResponse } from '../src/modules/tenant/kiosk.routes.js';

test('normalizeEmployeeDocType normaliza DNI, CE y Pasaporte a códigos T-Registro', () => {
  assert.equal(normalizeEmployeeDocType('01'), '01');
  assert.equal(normalizeEmployeeDocType('DNI'), '01');
  assert.equal(normalizeEmployeeDocType(null), '01');
  assert.equal(normalizeEmployeeDocType('04'), '04');
  assert.equal(normalizeEmployeeDocType('ce'), '04');
  assert.equal(normalizeEmployeeDocType('CARNE_EXTRANJERIA'), '04');
  assert.equal(normalizeEmployeeDocType('07'), '07');
  assert.equal(normalizeEmployeeDocType('pasaporte'), '07');
});

test('enrichKioskDevicesForResponse calcula correctamente estado En línea y desconexiones', () => {
  const now = new Date('2026-12-08T06:00:00.000Z').getTime();
  const result = enrichKioskDevicesForResponse(
    [
      {
        id: 'K1',
        status: 'ACTIVE',
        isConnected: true,
        lastSeenAt: new Date(now - 30_000).toISOString(),
      },
      {
        id: 'K2',
        status: 'ACTIVE',
        isConnected: true,
        lastSeenAt: new Date(now - 120_000).toISOString(),
      },
      {
        id: 'K3',
        status: 'ACTIVE',
        isConnected: true,
        lastSeenAt: new Date(now - 40_000).toISOString(),
        disconnectedAt: new Date(now - 10_000).toISOString(),
      },
      {
        id: 'K4',
        status: 'REVOKED',
        isConnected: false,
        lastSeenAt: new Date(now - 5_000).toISOString(),
      },
    ],
    now
  );

  assert.equal(result[0].isOnlineNow, true);
  assert.equal(result[0].lastSeenSeconds, 30);
  assert.equal(result[1].isOnlineNow, false);
  assert.equal(result[2].isOnlineNow, false);
  assert.equal(result[3].isOnlineNow, false);
});
