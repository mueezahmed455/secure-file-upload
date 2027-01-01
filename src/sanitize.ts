import { randomUUID } from 'node:crypto';
import { UploadValidationError } from './magic.ts';

const CONTROL_CHARS = /[\x00-\x1f\x7f]/;
const RESERVED_WINDOWS_NAME = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;
const SAFE_STEM = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;
const SAFE_EXT = /^[a-z0-9]{1,10}$/;
const MAX_FILENAME_LENGTH = 255;

export interface SanitizedFilename {
  originalName: string;
  stem: string;
  extension: string;
  objectKey: string;
}

export function sanitizeFilename(raw: string): SanitizedFilename {
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new UploadValidationError('INVALID_FILENAME', 'Filename must be a non-empty string');
  }
  if (raw.length > MAX_FILENAME_LENGTH) {
    throw new UploadValidationError('INVALID_FILENAME', `Filename exceeds ${MAX_FILENAME_LENGTH} characters`);
  }
  if (raw.includes('\0')) {
    throw new UploadValidationError('NULL_BYTE', 'Filename must not contain null bytes');
  }
  if (CONTROL_CHARS.test(raw)) {
    throw new UploadValidationError('CONTROL_CHAR', 'Filename must not contain control characters');
  }
  if (raw !== raw.trim()) {
    throw new UploadValidationError('INVALID_FILENAME', 'Filename must not have leading or trailing whitespace');
  }
  if (raw.includes('/') || raw.includes('\\') || raw.includes('..')) {
    throw new UploadValidationError('PATH_TRAVERSAL', 'Filename must not contain path separators or traversal sequences');
  }

  const parts = raw.split('.');
  if (parts.length < 2) {
    throw new UploadValidationError('MISSING_EXTENSION', 'Filename must include a single file extension');
  }
  if (parts.length > 2) {
    throw new UploadValidationError('DOUBLE_EXTENSION', 'Filename must not contain multiple extensions');
  }

  const [stem, rawExt] = parts;
  if (!stem || !SAFE_STEM.test(stem)) {
    throw new UploadValidationError('INVALID_FILENAME', 'Filename stem contains disallowed characters');
  }
  if (RESERVED_WINDOWS_NAME.test(stem)) {
    throw new UploadValidationError('RESERVED_NAME', `Filename stem is a reserved Windows device name: ${stem}`);
  }

  const normalizedExt = rawExt.toLowerCase();
  if (!SAFE_EXT.test(normalizedExt)) {
    throw new UploadValidationError('INVALID_EXTENSION', 'File extension contains disallowed characters');
  }

  const extension = `.${normalizedExt}`;
  return {
    originalName: raw,
    stem,
    extension,
    objectKey: `${randomUUID()}${extension}`,
  };
}
