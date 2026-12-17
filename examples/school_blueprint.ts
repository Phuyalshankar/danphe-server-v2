/**
 * school_blueprint.ts — Real Danphe School ERP Blueprint (TypeScript Named Symbols)
 *
 * Notice ZERO hex register numbers, ZERO raw SQL strings, ZERO JSON!
 * Compiles cleanly to a compact crc32-verified .dpk2 binary loaded by dolphin_server_v2.exe.
 */

import { defineServerBlueprint } from '../src/ts';

export const schoolBlueprint = defineServerBlueprint({
  appName: 'Danphe School ERP v2',
  capabilities: ['titan_kv', 'edge_http', 'pay_webhook', 'patro_bs', 'media_vdisk'],
  entities: {
    students: {
      adapter: 'titan_kv',
      fields: {
        rollNo: { type: 'int64', required: true },
        name: { type: 'string', required: true },
        classId: { type: 'int64' },
        city: { type: 'string', subGroup: 1 },
      },
      roles: { read: ['viewer', 'operator', 'admin'], write: ['admin'] },
    },
    attendance: {
      adapter: 'titan_kv',
      fields: {
        studentRoll: { type: 'int64', required: true },
        present: { type: 'bool', required: true },
        bsDate: { type: 'string', required: true },
      },
      roles: { read: ['viewer', 'operator', 'admin'], write: ['operator', 'admin'] },
    },
    fees: {
      adapter: 'titan_kv',
      fields: {
        studentRoll: { type: 'int64', required: true },
        amountPaisa: { type: 'int64', required: true },
        paid: { type: 'bool' },
      },
      roles: { read: ['viewer', 'operator', 'admin'], write: ['admin'] },
    },
  },
  plans: {
    collectMonthlyFee: { adapter: 'titan_kv', roles: ['operator', 'admin'] },
  },
});
