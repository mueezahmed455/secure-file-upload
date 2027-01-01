import { randomBytes } from 'node:crypto';
import { UploadService } from './service.ts';

const PNG_BYTES = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);
const ELF_BYTES = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);
const EICAR_MARKER = new TextEncoder().encode('X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR');

function hasBytes(haystack: Uint8Array, needle: Uint8Array): boolean {
  return Buffer.from(haystack).includes(Buffer.from(needle));
}

const service = new UploadService({
  origin: 'https://uploads.example.test',
  secret: randomBytes(32).toString('hex'),
  maxBytes: 1024 * 1024,
  scanner: ({ bytes }) => (hasBytes(bytes, EICAR_MARKER) ? 'infected' : 'clean'),
});

// 1. Valid PNG flow: presign -> ingest (quarantined) -> blocked download -> scan (clean) -> download
const req = service.requestUpload({
  filename: 'avatar.png',
  contentType: 'image/png',
  sizeBytes: PNG_BYTES.byteLength,
});
console.log('1. Presigned PUT objectKey:', req.objectKey);

const ingested = await service.ingest({
  url: req.uploadUrl,
  contentType: 'image/png',
  bytes: PNG_BYTES,
});
console.log('2. Ingested state:', ingested.state, 'sha256:', ingested.sha256?.slice(0, 16) + '...');

try {
  service.requestDownload({ objectKey: req.objectKey });
} catch (err) {
  console.log('3. Download while quarantined blocked:', (err as Error).message);
}

const scanned = await service.scan(req.objectKey);
console.log('4. After scan state:', scanned.state);

const dl = service.requestDownload({ objectKey: req.objectKey });
const fetched = await service.download({ url: dl.downloadUrl });
console.log('5. Download succeeded:', fetched.sizeBytes, 'bytes,', fetched.contentType);

// 2. Spoofed ELF disguised as .jpg
const spoofReq = service.requestUpload({
  filename: 'photo.jpg',
  contentType: 'image/jpeg',
  sizeBytes: ELF_BYTES.byteLength,
});
try {
  await service.ingest({
    url: spoofReq.uploadUrl,
    contentType: 'image/jpeg',
    bytes: ELF_BYTES,
  });
} catch (err) {
  console.log('6. Spoofed ELF blocked:', (err as Error).message);
}

// 3. Double extension rejected before presign
try {
  service.requestUpload({
    filename: 'shell.php.jpg',
    contentType: 'image/jpeg',
    sizeBytes: 32,
  });
} catch (err) {
  console.log('7. Double extension blocked:', (err as Error).message);
}

// 4. Infected payload quarantined -> infected -> purged & permanently blocked
const infectedPdf = new Uint8Array([
  ...new TextEncoder().encode('%PDF-1.7\n'),
  ...EICAR_MARKER,
]);
const badReq = service.requestUpload({
  filename: 'invoice.pdf',
  contentType: 'application/pdf',
  sizeBytes: infectedPdf.byteLength,
});
await service.ingest({
  url: badReq.uploadUrl,
  contentType: 'application/pdf',
  bytes: infectedPdf,
});
const badScan = await service.scan(badReq.objectKey);
console.log('8. Infected scan state:', badScan.state);
try {
  service.requestDownload({ objectKey: badReq.objectKey });
} catch (err) {
  console.log('9. Infected download blocked:', (err as Error).message);
}
