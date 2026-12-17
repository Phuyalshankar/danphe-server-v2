#!/usr/bin/env node
'use strict';
/**
 * dolphin-v2.js — Developer CLI for Dolphin-Server v2
 *
 * Commands:
 *   node bin/dolphin-v2.js init <dir>       Scaffold starter TS Named-Symbol blueprint
 *   node bin/dolphin-v2.js build            Compile TypeScript SDK & blueprints
 *   node bin/dolphin-v2.js audit            Run Normative Wire & Register Contract Audit
 *   node bin/dolphin-v2.js start [flags...] Launch compiled dolphin_server_v2 daemon
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const { spawnSync, spawn } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const cmd = process.argv[2] || 'help';
const args = process.argv.slice(3);

function flagVal(name) {
  const idx = args.indexOf(name);
  return (idx >= 0 && idx + 1 < args.length) ? args[idx + 1] : '';
}

function sealBuf(raw, pass) {
  const gz = zlib.gzipSync(raw);
  if (!pass) return gz;
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(pass, salt, 32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(gz), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([Buffer.from('DSB1', 'ascii'), salt, iv, tag, enc]);
}

function unsealBuf(buf, pass, encrypted) {
  if (!encrypted) return zlib.gunzipSync(buf);
  if (!pass) throw new Error('Backup is encrypted: pass --key <passphrase>');
  if (buf.length < 48 || buf.subarray(0, 4).toString('ascii') !== 'DSB1') {
    throw new Error('Corrupt encrypted snapshot header');
  }
  const salt = buf.subarray(4, 20);
  const iv = buf.subarray(20, 32);
  const tag = buf.subarray(32, 48);
  const body = buf.subarray(48);
  const key = crypto.scryptSync(pass, salt, 32);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const gz = Buffer.concat([decipher.update(body), decipher.final()]);
  return zlib.gunzipSync(gz);
}

if (cmd === 'backup') {
  const walPath = path.resolve(args[0] || path.join(ROOT, 'build', 'dolphin_v2.wal'));
  const outRoot = path.resolve(args[1] || path.join(ROOT, 'backups'));
  const pass = flagVal('--key');
  const snapDir = path.join(outRoot, 'snap-' + Date.now());
  fs.mkdirSync(snapDir, { recursive: true });
  const lines = [
    'S|200|1|dolphin-v2-backup',
    'K|encrypted|' + (pass ? '1' : '0'),
    'N|createdAt|' + Math.floor(Date.now() / 1000),
  ];
  const entries = [
    ['wal', walPath, 'wal.bak'],
    ['db', walPath + '.db', 'db.bak'],
  ];
  for (const [kind, srcPath, outName] of entries) {
    if (!fs.existsSync(srcPath)) continue;
    const raw = fs.readFileSync(srcPath);
    const sha = crypto.createHash('sha256').update(raw).digest('hex');
    fs.writeFileSync(path.join(snapDir, outName), sealBuf(raw, pass));
    lines.push(`M|${kind}|${outName}|${raw.length}|${sha}`);
  }
  fs.writeFileSync(path.join(snapDir, 'manifest.siso'), lines.join('\n') + '\n');
  console.log(`[dolphin-v2] Snapshot written: ${snapDir}`);
  process.exit(0);
}

if (cmd === 'restore') {
  const snapDir = path.resolve(args[0] || '');
  const walPath = path.resolve(args[1] || path.join(ROOT, 'build', 'dolphin_v2.wal'));
  const pass = flagVal('--key');
  const mfPath = path.join(snapDir, 'manifest.siso');
  if (!fs.existsSync(mfPath)) {
    console.error('[dolphin-v2] Missing manifest.siso in ' + snapDir);
    process.exit(1);
  }
  const lines = fs.readFileSync(mfPath, 'utf8').split('\n').filter(Boolean);
  let encrypted = false;
  for (const l of lines) {
    const p = l.split('|');
    if (p[0] === 'K' && p[1] === 'encrypted') encrypted = (p[2] === '1');
    if (p[0] === 'M' && p.length >= 5) {
      const [_, kind, outName, expLenStr, expSha] = p;
      const sealed = fs.readFileSync(path.join(snapDir, outName));
      const raw = unsealBuf(sealed, pass, encrypted);
      const actualSha = crypto.createHash('sha256').update(raw).digest('hex');
      if (raw.length !== Number(expLenStr) || actualSha !== expSha) {
        throw new Error(`Checksum mismatch on ${kind} snapshot!`);
      }
      const dst = kind === 'db' ? (walPath + '.db') : walPath;
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      const tmp = dst + '.restore.tmp';
      fs.writeFileSync(tmp, raw);
      fs.renameSync(tmp, dst);
      console.log(`[dolphin-v2] Restored ${kind} (${raw.length}B, sha256=${actualSha.slice(0, 12)}...) -> ${dst}`);
    }
  }
  process.exit(0);
}

if (cmd === 'init') {
  const targetDir = path.resolve(args[0] || './my-dolphin-app');
  fs.mkdirSync(targetDir, { recursive: true });
  const bpFile = path.join(targetDir, 'server.blueprint.ts');
  if (!fs.existsSync(bpFile)) {
    fs.writeFileSync(bpFile, [
      "import { defineServerBlueprint } from '@dolphin/server-v2';",
      '',
      'export const appBlueprint = defineServerBlueprint({',
      "  appName: 'Danphe Starter App',",
      "  capabilities: ['titan_kv', 'sqlite', 'edge_http'],",
      '  entities: {',
      '    items: {',
      "      adapter: 'sqlite',",
      "      fields: { id: { type: 'int64', required: true }, title: { type: 'string', required: true } },",
      "      roles: { read: ['viewer', 'admin'], write: ['admin'] },",
      '    },',
      '  },',
      '});',
      '',
    ].join('\n'));
  }
  console.log(`[dolphin-v2] Scaffolded blueprint at ${bpFile}`);
  process.exit(0);
}

if (cmd === 'build') {
  const r = spawnSync('tsc', ['-p', path.join(ROOT, 'tsconfig.json')], { stdio: 'inherit', shell: true });
  process.exit(r.status ?? 1);
}

if (cmd === 'audit') {
  const r = spawnSync('node', [path.join(ROOT, 'tests', 'audit_server_contract.js')], { stdio: 'inherit' });
  process.exit(r.status ?? 1);
}

if (cmd === 'start') {
  const exe = path.join(ROOT, 'build', 'dolphin_server_v2.exe');
  if (!fs.existsSync(exe)) {
    console.error('[dolphin-v2] Missing build/dolphin_server_v2.exe. Run build.bat first.');
    process.exit(1);
  }
  const child = spawn(exe, args, { stdio: 'inherit' });
  child.on('exit', (code) => process.exit(code ?? 0));
} else {
  console.log('Usage: dolphin-v2 <init <dir> | build | audit | backup <wal> <dir> [--key P] | restore <snap> <wal> [--key P] | start [flags]>');
}
