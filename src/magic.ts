export class UploadValidationError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'UploadValidationError';
    this.code = code;
  }
}

export const ALLOWED_MIMES = [
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
  'application/pdf',
  'application/zip',
] as const;

export type AllowedMime = (typeof ALLOWED_MIMES)[number];

export const EXT_TO_MIME: Readonly<Record<string, AllowedMime>> = {
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.pdf': 'application/pdf',
  '.zip': 'application/zip',
};

export type SniffResult =
  | { kind: 'allowed'; mime: AllowedMime }
  | { kind: 'dangerous'; label: string }
  | { kind: 'unknown' };

function startsWith(bytes: Uint8Array, sig: readonly number[], offset = 0): boolean {
  if (bytes.length < offset + sig.length) return false;
  for (let i = 0; i < sig.length; i++) {
    if (bytes[offset + i] !== sig[i]) return false;
  }
  return true;
}

const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const JPEG_SIG = [0xff, 0xd8, 0xff];
const GIF87A_SIG = [0x47, 0x49, 0x46, 0x38, 0x37, 0x61];
const GIF89A_SIG = [0x47, 0x49, 0x46, 0x38, 0x39, 0x61];
const RIFF_SIG = [0x52, 0x49, 0x46, 0x46];
const WEBP_SIG = [0x57, 0x45, 0x42, 0x50];
const PDF_SIG = [0x25, 0x50, 0x44, 0x46, 0x2d];
const ZIP_LOCAL_SIG = [0x50, 0x4b, 0x03, 0x04];
const ZIP_EMPTY_SIG = [0x50, 0x4b, 0x05, 0x06];
const ZIP_SPANNED_SIG = [0x50, 0x4b, 0x07, 0x08];

const PE_SIG = [0x4d, 0x5a]; // MZ
const ELF_SIG = [0x7f, 0x45, 0x4c, 0x46]; // \x7fELF
const SHEBANG_SIG = [0x23, 0x21]; // #!
const MACHO_SIGS: readonly (readonly number[])[] = [
  [0xfe, 0xed, 0xfa, 0xce], // 32-bit big-endian
  [0xce, 0xfa, 0xed, 0xfe], // 32-bit little-endian
  [0xfe, 0xed, 0xfa, 0xcf], // 64-bit big-endian
  [0xcf, 0xfa, 0xed, 0xfe], // 64-bit little-endian
  [0xca, 0xfe, 0xba, 0xbe], // fat / universal (also Java class)
  [0xbe, 0xba, 0xfe, 0xca], // fat byte-swapped
];

const TEXT_DANGER_PREFIXES: readonly { prefix: string; label: string }[] = [
  { prefix: '<!doctype html', label: 'text/html' },
  { prefix: '<html', label: 'text/html' },
  { prefix: '<script', label: 'text/html-script' },
  { prefix: '<svg', label: 'image/svg+xml' },
  { prefix: '<?php', label: 'application/x-php' },
  { prefix: '<?xml', label: 'application/xml' },
];

const UTF8_DECODER = new TextDecoder('utf-8', { fatal: false });

function detectDangerousText(bytes: Uint8Array): string | null {
  let start = 0;
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    start = 3;
  }
  while (start < bytes.length && start < 64) {
    const b = bytes[start];
    if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) {
      start++;
    } else {
      break;
    }
  }
  if (start >= bytes.length) return null;
  const head = UTF8_DECODER.decode(bytes.subarray(start, Math.min(bytes.length, start + 32))).toLowerCase();
  for (const entry of TEXT_DANGER_PREFIXES) {
    if (head.startsWith(entry.prefix)) return entry.label;
  }
  return null;
}

export function sniffMime(bytes: Uint8Array): SniffResult {
  if (startsWith(bytes, PE_SIG)) return { kind: 'dangerous', label: 'executable/pe' };
  if (startsWith(bytes, ELF_SIG)) return { kind: 'dangerous', label: 'executable/elf' };
  for (const sig of MACHO_SIGS) {
    if (startsWith(bytes, sig)) return { kind: 'dangerous', label: 'executable/mach-o' };
  }
  if (startsWith(bytes, SHEBANG_SIG)) return { kind: 'dangerous', label: 'script/shebang' };

  const dangerousText = detectDangerousText(bytes);
  if (dangerousText !== null) return { kind: 'dangerous', label: dangerousText };

  if (startsWith(bytes, PNG_SIG)) return { kind: 'allowed', mime: 'image/png' };
  if (startsWith(bytes, JPEG_SIG)) return { kind: 'allowed', mime: 'image/jpeg' };
  if (startsWith(bytes, GIF87A_SIG) || startsWith(bytes, GIF89A_SIG)) {
    return { kind: 'allowed', mime: 'image/gif' };
  }
  if (startsWith(bytes, RIFF_SIG) && startsWith(bytes, WEBP_SIG, 8)) {
    return { kind: 'allowed', mime: 'image/webp' };
  }
  if (startsWith(bytes, PDF_SIG)) return { kind: 'allowed', mime: 'application/pdf' };
  if (
    startsWith(bytes, ZIP_LOCAL_SIG) ||
    startsWith(bytes, ZIP_EMPTY_SIG) ||
    startsWith(bytes, ZIP_SPANNED_SIG)
  ) {
    return { kind: 'allowed', mime: 'application/zip' };
  }

  return { kind: 'unknown' };
}

export function normalizeContentType(raw: string): string {
  return raw.split(';', 1)[0].trim().toLowerCase();
}

export function validateUploadContent(input: {
  bytes: Uint8Array;
  declaredContentType: string;
  extension: string;
  allowedMimes?: readonly AllowedMime[];
}): AllowedMime {
  const sniffed = sniffMime(input.bytes);
  if (sniffed.kind === 'dangerous') {
    throw new UploadValidationError(
      'DANGEROUS_CONTENT',
      `Blocked dangerous payload signature: ${sniffed.label}`,
    );
  }
  if (sniffed.kind === 'unknown') {
    throw new UploadValidationError('UNKNOWN_MAGIC', 'Unrecognized or unsupported file signature');
  }

  const allowed = input.allowedMimes ?? ALLOWED_MIMES;
  if (!allowed.includes(sniffed.mime)) {
    throw new UploadValidationError(
      'DISALLOWED_MIME',
      `Detected MIME type is not allowed: ${sniffed.mime}`,
    );
  }

  const declared = normalizeContentType(input.declaredContentType);
  if (declared !== sniffed.mime) {
    throw new UploadValidationError(
      'MIME_MISMATCH',
      `Declared Content-Type (${declared || 'empty'}) does not match sniffed type (${sniffed.mime})`,
    );
  }

  const expectedFromExt = EXT_TO_MIME[input.extension.toLowerCase()];
  if (expectedFromExt !== sniffed.mime) {
    throw new UploadValidationError(
      'EXTENSION_MISMATCH',
      `File extension (${input.extension}) does not match sniffed type (${sniffed.mime})`,
    );
  }

  return sniffed.mime;
}
