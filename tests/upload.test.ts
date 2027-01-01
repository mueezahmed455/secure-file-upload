import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sniffMime, validateUploadContent } from '../src/magic.ts';
import { createPresignedUrl, verifyPresignedUrl } from '../src/presign.ts';
import { sanitizeFilename } from '../src/sanitize.ts';
import { MemoryObjectStore, UploadService } from '../src/service.ts';

const SECRET = 'test-signing-secret-at-least-32-chars!!';
const ORIGIN = 'https://uploads.example.test';

const PNG_BYTES = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);
const JPEG_BYTES = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46]);
const GIF89_BYTES = new TextEncoder().encode('GIF89a\x01\x00\x01\x00');
const WEBP_BYTES = new Uint8Array([
  0x52, 0x49, 0x46, 0x46, 0x10, 0x00, 0x00, 0x00,
  0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20,
]);
const PDF_BYTES = new TextEncoder().encode('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n');
const ZIP_BYTES = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]);
const ELF_BYTES = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);
const PE_BYTES = new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]);
const MACHO_64_BYTES = new Uint8Array([0xcf, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x01]);
const SHEBANG_BYTES = new TextEncoder().encode('#!/bin/sh\necho pwned\n');
const HTML_BYTES = new TextEncoder().encode('  <!DOCTYPE html><html><script>alert(1)</script></html>');
const SCRIPT_BYTES = new TextEncoder().encode('<script>alert(1)</script>');
const SVG_BYTES = new TextEncoder().encode('<svg onload="alert(1)"></svg>');
const PHP_BYTES = new TextEncoder().encode('<?php system($_GET["c"]); ?>');

function makeService(overrides: {
  scanner?: (ctx: { bytes: Uint8Array }) => 'clean' | 'infected';
  maxBytes?: number;
  now?: () => number;
  store?: MemoryObjectStore;
} = {}) {
  return new UploadService({
    origin: ORIGIN,
    secret: SECRET,
    maxBytes: overrides.maxBytes ?? 4096,
    now: overrides.now,
    store: overrides.store,
    scanner: overrides.scanner ?? (() => 'clean'),
  });
}

test('magic sniffer detects allowed binary formats', () => {
  assert.deepEqual(sniffMime(PNG_BYTES), { kind: 'allowed', mime: 'image/png' });
  assert.deepEqual(sniffMime(JPEG_BYTES), { kind: 'allowed', mime: 'image/jpeg' });
  assert.deepEqual(sniffMime(GIF89_BYTES), { kind: 'allowed', mime: 'image/gif' });
  assert.deepEqual(sniffMime(WEBP_BYTES), { kind: 'allowed', mime: 'image/webp' });
  assert.deepEqual(sniffMime(PDF_BYTES), { kind: 'allowed', mime: 'application/pdf' });
  assert.deepEqual(sniffMime(ZIP_BYTES), { kind: 'allowed', mime: 'application/zip' });
});

test('magic sniffer flags executables and scripts regardless of client claims', () => {
  const cases: [string, Uint8Array, string][] = [
    ['ELF', ELF_BYTES, 'executable/elf'],
    ['PE', PE_BYTES, 'executable/pe'],
    ['Mach-O', MACHO_64_BYTES, 'executable/mach-o'],
    ['shebang', SHEBANG_BYTES, 'script/shebang'],
    ['HTML', HTML_BYTES, 'text/html'],
    ['script tag', SCRIPT_BYTES, 'text/html-script'],
    ['SVG', SVG_BYTES, 'image/svg+xml'],
    ['PHP', PHP_BYTES, 'application/x-php'],
  ];

  for (const [name, bytes, expectedLabel] of cases) {
    assert.deepEqual(sniffMime(bytes), { kind: 'dangerous', label: expectedLabel }, name);
    assert.throws(
      () => validateUploadContent({ bytes, declaredContentType: 'image/jpeg', extension: '.jpg' }),
      { code: 'DANGEROUS_CONTENT' },
      `${name} disguised as .jpg must be blocked`,
    );
  }
});

test('magic validation rejects MIME and extension mismatches', () => {
  assert.throws(
    () => validateUploadContent({ bytes: PNG_BYTES, declaredContentType: 'image/jpeg', extension: '.png' }),
    { code: 'MIME_MISMATCH' },
  );
  assert.throws(
    () => validateUploadContent({ bytes: PNG_BYTES, declaredContentType: 'image/png', extension: '.jpg' }),
    { code: 'EXTENSION_MISMATCH' },
  );
  assert.throws(
    () => validateUploadContent({ bytes: new Uint8Array([1, 2, 3, 4]), declaredContentType: 'image/png', extension: '.png' }),
    { code: 'UNKNOWN_MAGIC' },
  );
});

test('sanitizeFilename enforces strict rules and forces UUID object keys', () => {
  const ok = sanitizeFilename('Profile_Photo-2026.PNG');
  assert.equal(ok.extension, '.png');
  assert.match(ok.objectKey, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.png$/);

  const badNames: [string, string][] = [
    ['file\0.png', 'NULL_BYTE'],
    ['file\n.png', 'CONTROL_CHAR'],
    ['../secret.png', 'PATH_TRAVERSAL'],
    ['dir/file.png', 'PATH_TRAVERSAL'],
    ['dir\\file.png', 'PATH_TRAVERSAL'],
    ['shell.php.jpg', 'DOUBLE_EXTENSION'],
    ['a.b.c.pdf', 'DOUBLE_EXTENSION'],
    ['CON.png', 'RESERVED_NAME'],
    ['nul.jpg', 'RESERVED_NAME'],
    ['lpt1.pdf', 'RESERVED_NAME'],
    ['com9.zip', 'RESERVED_NAME'],
    ['noext', 'MISSING_EXTENSION'],
    ['.hidden', 'INVALID_FILENAME'],
  ];

  for (const [name, expectedCode] of badNames) {
    assert.throws(() => sanitizeFilename(name), { code: expectedCode }, `expected ${name} to fail with ${expectedCode}`);
  }
});

test('presigned URLs reject tampered params, extra params, method confusion, and expiry', () => {
  const baseNow = 1_700_000_000_000;
  const expMs = baseNow + 60_000;
  const objectKey = '11111111-1111-4111-8111-111111111111.png';

  const putUrl = createPresignedUrl({
    origin: ORIGIN,
    method: 'PUT',
    objectKey,
    contentType: 'image/png',
    maxBytes: 1024,
    expMs,
    secret: SECRET,
  });

  const verified = verifyPresignedUrl(putUrl, 'PUT', SECRET, baseNow + 1000);
  assert.equal(verified.objectKey, objectKey);
  assert.equal(verified.maxBytes, 1024);

  // Tampered maxBytes
  const tamperedSize = new URL(putUrl);
  tamperedSize.searchParams.set('maxBytes', '9999999');
  assert.throws(() => verifyPresignedUrl(tamperedSize.toString(), 'PUT', SECRET, baseNow), { code: 'INVALID_SIGNATURE' });

  // Tampered contentType
  const tamperedMime = new URL(putUrl);
  tamperedMime.searchParams.set('contentType', 'application/pdf');
  assert.throws(() => verifyPresignedUrl(tamperedMime.toString(), 'PUT', SECRET, baseNow), { code: 'INVALID_SIGNATURE' });

  // Tampered objectKey in path
  const tamperedKey = putUrl.replace(objectKey, '22222222-2222-4222-8222-222222222222.png');
  assert.throws(() => verifyPresignedUrl(tamperedKey, 'PUT', SECRET, baseNow), { code: 'INVALID_SIGNATURE' });

  // Extra parameter (HTTP parameter pollution attempt)
  const extraParam = new URL(putUrl);
  extraParam.searchParams.append('maxBytes', '9999999');
  assert.throws(() => verifyPresignedUrl(extraParam.toString(), 'PUT', SECRET, baseNow), { code: 'INVALID_SIGNATURE' });

  // Method confusion: PUT URL used for GET
  assert.throws(() => verifyPresignedUrl(putUrl, 'GET', SECRET, baseNow), { code: 'METHOD_MISMATCH' });

  // Expired URL
  assert.throws(() => verifyPresignedUrl(putUrl, 'PUT', SECRET, expMs), { code: 'URL_EXPIRED' });
});

test('full valid upload flow for PNG, JPEG, and PDF with quarantine gate', async () => {
  const service = makeService();
  const samples: [string, string, Uint8Array][] = [
    ['avatar.png', 'image/png', PNG_BYTES],
    ['photo.jpg', 'image/jpeg', JPEG_BYTES],
    ['report.pdf', 'application/pdf', PDF_BYTES],
  ];

  for (const [filename, contentType, bytes] of samples) {
    const req = service.requestUpload({ filename, contentType, sizeBytes: bytes.byteLength });
    const ingested = await service.ingest({ url: req.uploadUrl, contentType, bytes });
    assert.equal(ingested.state, 'quarantined');
    assert.equal(ingested.sizeBytes, bytes.byteLength);
    assert.match(ingested.sha256!, /^[0-9a-f]{64}$/);

    // Download strictly blocked while quarantined
    assert.throws(() => service.requestDownload({ objectKey: req.objectKey }), { code: 'DOWNLOAD_BLOCKED' });

    // Replaying PUT token is blocked
    await assert.rejects(
      () => service.ingest({ url: req.uploadUrl, contentType, bytes }),
      { code: 'INVALID_STATE' },
    );

    const scanned = await service.scan(req.objectKey);
    assert.equal(scanned.state, 'clean');

    const dlReq = service.requestDownload({ objectKey: req.objectKey });
    const downloaded = await service.download({ url: dlReq.downloadUrl });
    assert.deepEqual(downloaded.bytes, bytes);
    assert.equal(downloaded.sha256, ingested.sha256);
    assert.equal(downloaded.contentType, contentType);
  }
});

test('infected file is permanently blocked and purged from storage', async () => {
  const store = new MemoryObjectStore();
  const service = makeService({ scanner: () => 'infected', store });

  const req = service.requestUpload({ filename: 'doc.pdf', contentType: 'application/pdf', sizeBytes: PDF_BYTES.byteLength });
  await service.ingest({ url: req.uploadUrl, contentType: 'application/pdf', bytes: PDF_BYTES });
  assert.ok(store.get(req.objectKey));

  const scanned = await service.scan(req.objectKey);
  assert.equal(scanned.state, 'infected');
  assert.equal(store.get(req.objectKey), undefined);

  assert.throws(() => service.requestDownload({ objectKey: req.objectKey }), { code: 'DOWNLOAD_BLOCKED' });
  await assert.rejects(() => service.scan(req.objectKey), { code: 'INVALID_STATE' });
});

test('size limit is enforced on both presign request and actual ingest', async () => {
  const service = makeService({ maxBytes: 10 });

  assert.throws(
    () => service.requestUpload({ filename: 'big.png', contentType: 'image/png', sizeBytes: 11 }),
    { code: 'SIZE_EXCEEDED' },
  );

  const req = service.requestUpload({ filename: 'lies.png', contentType: 'image/png', sizeBytes: 8 });
  await assert.rejects(
    () => service.ingest({ url: req.uploadUrl, contentType: 'image/png', bytes: PNG_BYTES }),
    { code: 'SIZE_EXCEEDED' },
  );
  assert.equal(service.getMetadata(req.objectKey)?.state, 'rejected');
});

test('spoofed upload on presigned URL is blocked and invalidates the pending token', async () => {
  const service = makeService();
  const req = service.requestUpload({ filename: 'innocent.jpg', contentType: 'image/jpeg', sizeBytes: ELF_BYTES.byteLength });

  await assert.rejects(
    () => service.ingest({ url: req.uploadUrl, contentType: 'image/jpeg', bytes: ELF_BYTES }),
    { code: 'DANGEROUS_CONTENT' },
  );
  assert.equal(service.getMetadata(req.objectKey)?.state, 'rejected');
  assert.throws(() => service.requestDownload({ objectKey: req.objectKey }), { code: 'DOWNLOAD_BLOCKED' });
});

test('expired presigned PUT and GET URLs are rejected', async () => {
  let currentTime = 1_700_000_000_000;
  const service = makeService({ now: () => currentTime });

  const req = service.requestUpload({
    filename: 'timed.png',
    contentType: 'image/png',
    sizeBytes: PNG_BYTES.byteLength,
    ttlMs: 10_000,
  });

  currentTime += 10_000;
  await assert.rejects(
    () => service.ingest({ url: req.uploadUrl, contentType: 'image/png', bytes: PNG_BYTES }),
    { code: 'URL_EXPIRED' },
  );

  const req2 = service.requestUpload({
    filename: 'timed2.png',
    contentType: 'image/png',
    sizeBytes: PNG_BYTES.byteLength,
    ttlMs: 10_000,
  });
  await service.ingest({ url: req2.uploadUrl, contentType: 'image/png', bytes: PNG_BYTES });
  await service.scan(req2.objectKey);
  const dl = service.requestDownload({ objectKey: req2.objectKey, ttlMs: 5_000 });

  currentTime += 5_000;
  await assert.rejects(() => service.download({ url: dl.downloadUrl }), { code: 'URL_EXPIRED' });
});
