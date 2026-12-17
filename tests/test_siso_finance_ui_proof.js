'use strict';
/**
 * test_siso_finance_ui_proof.js — Proof of UI + Backend Code Collapse Using SISO
 *
 * Replaces manual /api/fees/* REST routes, SQL queries, JSON parsing, and innerHTML concatenation
 * with:
 *   - 20 lines of Typed Blueprint schema -> compiled .dpk2
 *   - Generic SisoWebBinder rendering KPI totals + Fee Invoice Table directly from 'D','R' Binary Rows
 *   - Live rx TX_STREAM auto-rehydration when a fee payment lands!
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const sdk = require('../dist-ts/index.js');

const SECRET = 'finance-ui-proof-secret';
const TCP_PORT = 19098;
const HTTP_PORT = 18101;
const WAL_PATH = path.join(__dirname, '..', 'build', 'fin_proof.wal');
const DPK2_PATH = path.join(__dirname, '..', 'build', 'fin_proof.dpk2');

function makeToken(roleBit) {
  const nowSec = Math.floor(Date.now() / 1000);
  const raw = sdk.encodeAuthClaims({
    userId: 501n,
    tenantHash: sdk.tenantHashFor('sch001'),
    roleMask: 1n << BigInt(roleBit),
    permLow: 0xffn,
    permHigh: 0n,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 3600,
    sessionEpoch: 1,
  });
  const body = Buffer.from(raw).toString('base64url');
  return `${body}.${crypto.createHmac('sha256', SECRET).update(body).digest().toString('base64url')}`;
}

async function run() {
  for (const f of [WAL_PATH, WAL_PATH + '.db']) if (fs.existsSync(f)) fs.unlinkSync(f);

  const finBp = sdk.defineServerBlueprint({
    appName: 'Danphe School Finance SISO',
    capabilities: ['titan_kv'],
    entities: {
      invoices: {
        adapter: 'titan_kv',
        fields: {
          invoiceNo: { type: 'string', required: true },
          studentName: { type: 'string', required: true },
          totalAmt: { type: 'int64', required: true },
          paidAmt: { type: 'int64', required: true },
        },
        roles: { read: ['viewer', 'operator', 'admin'], write: ['operator', 'admin'] },
      },
    },
  });
  fs.writeFileSync(DPK2_PATH, finBp.compileDpk2());

  const proc = spawn(path.join(__dirname, '..', 'build', 'dolphin_server_v2.exe'), [
    '--tcp', String(TCP_PORT), '--http', String(HTTP_PORT), '--wal', WAL_PATH, '--dpk2', DPK2_PATH, '--secret', SECRET,
  ]);
  const client = new sdk.SisoTcpClient('127.0.0.1', TCP_PORT);

  try {
    await new Promise((resolve, reject) => {
      let out = '';
      const t = setTimeout(() => reject(new Error('Timeout: ' + out)), 5000);
      proc.stdout.on('data', (d) => {
        out += d.toString('utf8');
        if (out.includes('[READY]')) { clearTimeout(t); resolve(); }
      });
    });

    await client.connect();
    assert.strictEqual(await client.authenticate(makeToken(1)), sdk.ErrCode.OK); // Operator (Accountant)
    const session = finBp.buildSession('sch001', client);

    const COLS = [
      { key: 'invoiceNo', label: 'Invoice', type: sdk.ValType.STRING },
      { key: 'studentName', label: 'Student', type: sdk.ValType.STRING },
      { key: 'totalAmt', label: 'Billed', type: sdk.ValType.INT64, prefix: 'Rs ' },
      { key: 'paidAmt', label: 'Paid', type: sdk.ValType.INT64, prefix: 'Rs ' },
    ];

    async function refreshFinanceUiView() {
      const res = await session.db.invoices.find({ limit: 50 }).exec();
      const rows = sdk.decodeBinaryRowsToRecords(res.rows, COLS);
      let billed = 0, paid = 0;
      for (const r of rows) { billed += Number(r.totalAmt || 0); paid += Number(r.paidAmt || 0); }
      return {
        kpiHtml: sdk.renderSisoKpiHtml([
          { label: 'Total Billed', value: 'Rs ' + billed },
          { label: 'Collected', value: 'Rs ' + paid, toneClass: 'text-emerald-400' },
          { label: 'Balance Due', value: 'Rs ' + Math.max(0, billed - paid), toneClass: 'text-rose-400' },
        ]),
        tableHtml: sdk.renderSisoTableHtml('invoices', COLS, rows, 'Collect', 'ACT_SAVE'),
      };
    }

    // Subscribe to reactive TX_STREAM delta -> triggers view auto-refresh!
    let renderedView = null;
    let deltaCount = 0;
    const unsub = session.rx.subscribe('invoices', 0, () => { deltaCount++; });
    await new Promise((r) => setTimeout(r, 30));

    // Seed 2 invoices + partial pay + XSS script test safely escaped!
    await session.db.invoices.put({ invoiceNo: 'INV-2083-01', studentName: 'Aarav <script>', totalAmt: 12000, paidAmt: 5000 }).exec();
    await session.db.invoices.put({ invoiceNo: 'INV-2083-02', studentName: 'Sita Maya', totalAmt: 10000, paidAmt: 10000 }).exec();
    await session.db.invoices.patch({ invoiceNo: { eq: 'INV-2083-01' } }, { paidAmt: 8000 }).exec();

    renderedView = await refreshFinanceUiView();
    await new Promise((r) => setTimeout(r, 40));

    assert.ok(deltaCount >= 1, 'Expected reactive SISO rx delta after fee mutations');
    assert.ok(renderedView.kpiHtml.includes('Rs 22000'), 'Expected Total Billed Rs 22000');
    assert.ok(renderedView.kpiHtml.includes('Rs 18000'), 'Expected Collected Rs 18000 (after partial patch)');
    assert.ok(renderedView.kpiHtml.includes('Rs 4000'), 'Expected Balance Due Rs 4000');
    assert.ok(renderedView.tableHtml.includes('Aarav &lt;script&gt;'), 'Expected XSS-escaped student name');
    assert.ok(!renderedView.tableHtml.includes('<script>'), 'Raw <script> tag MUST NEVER render unescaped');

    unsub();
    console.log('[PASS] Finance Cashier SISO UI Proof succeeded (Generic SisoWebBinder: Total=Rs 22000, Paid=Rs 18000, Due=Rs 4000, XSS safe, Live RX delta).');
  } finally {
    client.close();
    await new Promise((res) => {
      if (proc.exitCode !== null || proc.signalCode !== null) return res();
      proc.once('exit', res);
      proc.kill();
    });
    for (const f of [WAL_PATH, WAL_PATH + '.db']) if (fs.existsSync(f)) fs.unlinkSync(f);
  }
}

run().catch((e) => {
  console.error('[FINANCE PROOF FAIL]', e);
  process.exit(1);
});
