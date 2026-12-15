import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { escapeMarkdownSummaryCell, inspectApkLocal, writeStepSummary } from './run.mjs';

function buildZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const { name, data, compress = false } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const raw = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    const payload = compress ? zlib.deflateRawSync(raw) : raw;
    const method = compress ? 8 : 0;

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(payload.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lh, nameBuf, payload);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(method, 10);
    cd.writeUInt32LE(payload.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    cdParts.push(cd, nameBuf);

    offset += lh.length + nameBuf.length + payload.length;
  }
  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

test('APK-1: duplicate AndroidManifest.xml (Master Key / Janus) triggers critical APK_DUPLICATE_ZIP_ENTRY', () => {
  const apk = buildZip([
    { name: 'AndroidManifest.xml', data: '<manifest android:debuggable="true"/>' },
    { name: 'AndroidManifest.xml', data: '<manifest android:debuggable="false"/>' },
  ]);
  const report = inspectApkLocal(apk, 'janus.apk');
  assert.ok(report.findings.some((f) => f.code === 'APK_DUPLICATE_ZIP_ENTRY' && f.severity === 'critical'));
});

test('APK-1: Windows backslash and drive-letter Zip-Slip entries are rejected', () => {
  for (const evilName of ['\\Windows\\System32\\evil.dll', 'C:\\evil.so', 'dir\\..']) {
    const apk = buildZip([
      { name: 'AndroidManifest.xml', data: '<manifest/>' },
      { name: evilName, data: 'x' },
    ]);
    const report = inspectApkLocal(apk, 'slip.apk');
    assert.ok(
      report.findings.some((f) => f.code === 'APK_ZIP_SLIP_PATH_TRAVERSAL'),
      `expected traversal finding for ${evilName}`
    );
  }
});

test('APK-1: >256KiB classes.dex containing WebView universal file access is detected (no silent skip)', () => {
  const bigDex = Buffer.concat([
    Buffer.alloc(320 * 1024, 0x41),
    Buffer.from('setAllowUniversalAccessFromFileURLs', 'latin1'),
  ]);
  const apk = buildZip([
    { name: 'AndroidManifest.xml', data: '<manifest/>' },
    { name: 'classes.dex', data: bigDex, compress: true },
  ]);
  const report = inspectApkLocal(apk, 'bigdex.apk');
  assert.ok(report.findings.some((f) => f.code === 'ANDROID_WEBVIEW_UNIVERSAL_FILE_ACCESS'));
});

test('APK-2: writeStepSummary escapes HTML links and Markdown injection payloads', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'apk-sum-'));
  const sumFile = path.join(tmp, 'summary.md');
  const prev = process.env.GITHUB_STEP_SUMMARY;
  process.env.GITHUB_STEP_SUMMARY = sumFile;
  try {
    assert.ok(!escapeMarkdownSummaryCell('<a href="https://evil.example">[Click](https://evil.example)</a>').includes('<a'));
    writeStepSummary({
      mode: 'local_offline',
      filename: 'app<script>.apk',
      sha256: 'a'.repeat(64),
      verdict: 'HIGH_RISK',
      risk_score: 50,
      findings: [{ severity: 'high', code: 'TEST', message: '<a href="https://evil.example">Phish</a> ![t](https://evil.example/p)' }],
    });
    const written = fs.readFileSync(sumFile, 'utf8');
    assert.ok(!written.includes('<a href='), 'HTML anchor must be escaped');
    assert.ok(!written.includes('<script>'), 'script tag must be escaped');
  } finally {
    if (prev === undefined) delete process.env.GITHUB_STEP_SUMMARY;
    else process.env.GITHUB_STEP_SUMMARY = prev;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('APK-3: CI workflow pins actions to 40-char SHAs and sets permissions: contents: read', () => {
  const wf = fs.readFileSync(path.resolve('.github/workflows/ci.yml'), 'utf8');
  assert.match(wf, /^permissions:\s*\n\s*contents:\s*read/m);
  assert.ok(!wf.includes('@v4'), 'mutable @v4 action tags must be SHA-pinned');
  assert.match(wf, /actions\/checkout@[0-9a-f]{40}/);
  assert.match(wf, /actions\/setup-node@[0-9a-f]{40}/);
});
