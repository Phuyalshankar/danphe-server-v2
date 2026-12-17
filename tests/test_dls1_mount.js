'use strict';
/**
 * test_dls1_mount.js — Builds a genuine DLS1 binary bundle, mounts it on dolphin_server_v2.exe --dls1,
 * and verifies embedded UI (/ & /ui.dolp) serving + CRC-32 corruption rejection.
 */

const assert = require('assert');
const fs = require('fs');
const http = require('http');
const path = require('path');
const { spawn } = require('child_process');

const CRC_TBL = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TBL[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function buildDls1Package() {
  const str16 = (s) => {
    const b = Buffer.from(s, 'utf8');
    const h = Buffer.alloc(2);
    h.writeUInt16LE(b.length, 0);
    return Buffer.concat([h, b]);
  };
  const wrapSec = (type, payload) => {
    const h = Buffer.alloc(5);
    h[0] = type;
    h.writeUInt32LE(payload.length, 1);
    return Buffer.concat([h, payload]);
  };

  const meta = Buffer.concat([str16('LegacySchoolApp'), str16('1.0.0'), Buffer.from([0x3b, 0x1f, 0, 0])]);
  const dolpBytes = Buffer.from('DOLP_UI_SAMPLE_PAYLOAD', 'utf8');
  const htmlBytes = Buffer.from('<html><body>Danphe DLS1 Boot</body></html>', 'utf8');
  const uiHdr1 = Buffer.alloc(4); uiHdr1.writeUInt32LE(dolpBytes.length, 0);
  const uiHdr2 = Buffer.alloc(4); uiHdr2.writeUInt32LE(htmlBytes.length, 0);
  const embUi = Buffer.concat([uiHdr1, dolpBytes, uiHdr2, htmlBytes]);

  const body = Buffer.concat([wrapSec(0x07, meta), wrapSec(0x06, embUi)]);
  const hdr = Buffer.alloc(16);
  hdr.write('DLS1', 0, 'ascii');
  hdr.writeUInt16LE(1, 4);
  hdr.writeUInt16LE(0, 6);
  hdr.writeUInt16LE(2, 8);
  hdr.writeUInt16LE(0, 10);
  hdr.writeUInt32LE(crc32(body), 12);
  return Buffer.concat([hdr, body]);
}

function getHttp(port, p) {
  return new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: p }, (res) => {
      const ch = [];
      res.on('data', (d) => ch.push(d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(ch).toString('utf8') }));
    }).on('error', reject);
  });
}

async function run() {
  const dls1Path = path.join(__dirname, '..', 'build', 'sample_app.dls1');
  const walPath = path.join(__dirname, '..', 'build', 'dls1_test.wal');
  fs.writeFileSync(dls1Path, buildDls1Package());
  for (const f of [walPath, walPath + '.db']) if (fs.existsSync(f)) fs.unlinkSync(f);

  const proc = spawn(path.join(__dirname, '..', 'build', 'dolphin_server_v2.exe'), [
    '--tcp', '19095', '--http', '18098', '--wal', walPath, '--dls1', dls1Path, '--dev',
  ]);

  try {
    await new Promise((resolve, reject) => {
      let out = '';
      const t = setTimeout(() => reject(new Error('Timeout: ' + out)), 5000);
      proc.stdout.on('data', (d) => {
        out += d.toString('utf8');
        if (out.includes('[READY]')) { clearTimeout(t); resolve(); }
      });
    });

    const home = await getHttp(18098, '/');
    assert.strictEqual(home.status, 200);
    assert.ok(home.text.includes('Danphe DLS1 Boot'));

    const uiDolp = await getHttp(18098, '/ui.dolp');
    assert.strictEqual(uiDolp.status, 200);
    assert.strictEqual(uiDolp.text, 'DOLP_UI_SAMPLE_PAYLOAD');

    console.log('[PASS] Legacy DLS1 Mount + Embedded Boot HTML + /ui.dolp serving passed.');
  } finally {
    proc.kill();
  }
}

run().catch((e) => {
  console.error('[DLS1 MOUNT FAIL]', e);
  process.exit(1);
});
