import { createHash } from 'node:crypto';
import {
  ALLOWED_MIMES,
  EXT_TO_MIME,
  UploadValidationError,
  normalizeContentType,
  validateUploadContent,
} from './magic.ts';
import type { AllowedMime } from './magic.ts';
import { createPresignedUrl, verifyPresignedUrl } from './presign.ts';
import type { PresignMethod } from './presign.ts';
import { sanitizeFilename } from './sanitize.ts';

export type ObjectState = 'pending' | 'quarantined' | 'clean' | 'infected' | 'rejected';

export type ScanVerdict = 'clean' | 'infected';

export interface ScanContext {
  objectKey: string;
  contentType: AllowedMime;
  sha256: string;
  bytes: Uint8Array;
}

export type MalwareScanner = (ctx: ScanContext) => ScanVerdict | Promise<ScanVerdict>;

export interface ObjectStore {
  put(objectKey: string, bytes: Uint8Array): void | Promise<void>;
  get(objectKey: string): Uint8Array | undefined | Promise<Uint8Array | undefined>;
  delete(objectKey: string): void | Promise<void>;
}

export class MemoryObjectStore implements ObjectStore {
  private readonly blobs = new Map<string, Uint8Array>();

  put(objectKey: string, bytes: Uint8Array): void {
    this.blobs.set(objectKey, bytes.slice());
  }

  get(objectKey: string): Uint8Array | undefined {
    const found = this.blobs.get(objectKey);
    return found ? found.slice() : undefined;
  }

  delete(objectKey: string): void {
    this.blobs.delete(objectKey);
  }
}

export interface ObjectMetadata {
  objectKey: string;
  originalName: string;
  extension: string;
  contentType: AllowedMime;
  state: ObjectState;
  sizeBytes?: number;
  sha256?: string;
}

export interface UploadServiceOptions {
  origin: string;
  secret: string;
  scanner: MalwareScanner;
  store?: ObjectStore;
  maxBytes?: number;
  defaultTtlMs?: number;
  allowedMimes?: readonly AllowedMime[];
  now?: () => number;
}

const DEFAULT_MAX_BYTES = 10 * 1024 * 1024;
const DEFAULT_TTL_MS = 5 * 60 * 1000;

export class UploadService {
  private readonly origin: string;
  private readonly secret: string;
  private readonly scanner: MalwareScanner;
  private readonly store: ObjectStore;
  private readonly maxBytes: number;
  private readonly defaultTtlMs: number;
  private readonly allowedMimes: readonly AllowedMime[];
  private readonly now: () => number;
  private readonly records = new Map<string, ObjectMetadata>();

  constructor(options: UploadServiceOptions) {
    if (!Number.isSafeInteger(options.maxBytes ?? DEFAULT_MAX_BYTES) || (options.maxBytes ?? DEFAULT_MAX_BYTES) <= 0) {
      throw new UploadValidationError('INVALID_MAX_BYTES', 'maxBytes must be a positive safe integer');
    }
    this.origin = options.origin;
    this.secret = options.secret;
    this.scanner = options.scanner;
    this.store = options.store ?? new MemoryObjectStore();
    this.maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
    this.defaultTtlMs = options.defaultTtlMs ?? DEFAULT_TTL_MS;
    this.allowedMimes = options.allowedMimes ?? ALLOWED_MIMES;
    this.now = options.now ?? (() => Date.now());
  }

  requestUpload(input: {
    filename: string;
    contentType: string;
    sizeBytes: number;
    ttlMs?: number;
  }): { objectKey: string; uploadUrl: string; expiresAtMs: number; maxBytes: number; contentType: AllowedMime } {
    const sanitized = sanitizeFilename(input.filename);
    const normalizedMime = normalizeContentType(input.contentType) as AllowedMime;

    if (!this.allowedMimes.includes(normalizedMime)) {
      throw new UploadValidationError(
        'DISALLOWED_MIME',
        `Content-Type is not allowed: ${normalizedMime || 'empty'}`,
      );
    }
    if (EXT_TO_MIME[sanitized.extension] !== normalizedMime) {
      throw new UploadValidationError(
        'EXTENSION_MISMATCH',
        `File extension (${sanitized.extension}) does not match declared Content-Type (${normalizedMime})`,
      );
    }
    if (!Number.isSafeInteger(input.sizeBytes) || input.sizeBytes <= 0) {
      throw new UploadValidationError('INVALID_SIZE', 'sizeBytes must be a positive integer');
    }
    if (input.sizeBytes > this.maxBytes) {
      throw new UploadValidationError(
        'SIZE_EXCEEDED',
        `Declared size (${input.sizeBytes}) exceeds limit (${this.maxBytes})`,
      );
    }

    const ttlMs = input.ttlMs ?? this.defaultTtlMs;
    if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0) {
      throw new UploadValidationError('INVALID_TTL', 'ttlMs must be a positive safe integer');
    }
    const expMs = this.now() + ttlMs;
    const uploadUrl = createPresignedUrl({
      origin: this.origin,
      method: 'PUT',
      objectKey: sanitized.objectKey,
      contentType: normalizedMime,
      maxBytes: this.maxBytes,
      expMs,
      secret: this.secret,
    });

    this.records.set(sanitized.objectKey, {
      objectKey: sanitized.objectKey,
      originalName: sanitized.originalName,
      extension: sanitized.extension,
      contentType: normalizedMime,
      state: 'pending',
    });

    return {
      objectKey: sanitized.objectKey,
      uploadUrl,
      expiresAtMs: expMs,
      maxBytes: this.maxBytes,
      contentType: normalizedMime,
    };
  }

  async ingest(input: {
    url: string;
    method?: PresignMethod;
    contentType: string;
    bytes: Uint8Array;
  }): Promise<ObjectMetadata> {
    const verified = verifyPresignedUrl(input.url, input.method ?? 'PUT', this.secret, this.now());
    const record = this.records.get(verified.objectKey);
    if (!record) {
      throw new UploadValidationError('OBJECT_NOT_FOUND', `Unknown upload object: ${verified.objectKey}`);
    }
    if (record.state !== 'pending') {
      throw new UploadValidationError(
        'INVALID_STATE',
        `Upload object ${verified.objectKey} is already in state: ${record.state}`,
      );
    }

    const headerMime = normalizeContentType(input.contentType);
    if (headerMime !== verified.contentType) {
      record.state = 'rejected';
      throw new UploadValidationError(
        'MIME_MISMATCH',
        `Upload Content-Type (${headerMime || 'empty'}) does not match presigned type (${verified.contentType})`,
      );
    }

    if (input.bytes.byteLength === 0) {
      record.state = 'rejected';
      throw new UploadValidationError('EMPTY_UPLOAD', 'Uploaded payload must not be empty');
    }
    if (input.bytes.byteLength > verified.maxBytes) {
      record.state = 'rejected';
      throw new UploadValidationError(
        'SIZE_EXCEEDED',
        `Uploaded size (${input.bytes.byteLength}) exceeds signed limit (${verified.maxBytes})`,
      );
    }

    let sniffedMime: AllowedMime;
    try {
      sniffedMime = validateUploadContent({
        bytes: input.bytes,
        declaredContentType: verified.contentType,
        extension: record.extension,
        allowedMimes: this.allowedMimes,
      });
    } catch (err) {
      record.state = 'rejected';
      throw err;
    }

    const sha256 = createHash('sha256').update(input.bytes).digest('hex');
    await this.store.put(record.objectKey, input.bytes);
    record.contentType = sniffedMime;
    record.sizeBytes = input.bytes.byteLength;
    record.sha256 = sha256;
    record.state = 'quarantined';
    return { ...record };
  }

  async scan(objectKey: string): Promise<ObjectMetadata> {
    const record = this.records.get(objectKey);
    if (!record) {
      throw new UploadValidationError('OBJECT_NOT_FOUND', `Unknown object: ${objectKey}`);
    }
    if (record.state !== 'quarantined') {
      throw new UploadValidationError(
        'INVALID_STATE',
        `Only quarantined objects can be scanned (current state: ${record.state})`,
      );
    }

    const bytes = await this.store.get(objectKey);
    if (!bytes || !record.sha256) {
      throw new UploadValidationError('OBJECT_MISSING_BYTES', `Missing quarantined bytes for ${objectKey}`);
    }

    const verdict = await this.scanner({
      objectKey,
      contentType: record.contentType,
      sha256: record.sha256,
      bytes,
    });

    if (verdict === 'clean') {
      record.state = 'clean';
      return { ...record };
    }
    if (verdict === 'infected') {
      record.state = 'infected';
      await this.store.delete(objectKey);
      return { ...record };
    }
    throw new UploadValidationError('INVALID_SCAN_VERDICT', `Unexpected scanner verdict: ${String(verdict)}`);
  }

  requestDownload(input: {
    objectKey: string;
    ttlMs?: number;
  }): { objectKey: string; downloadUrl: string; expiresAtMs: number; contentType: AllowedMime; sha256: string; sizeBytes: number } {
    const record = this.records.get(input.objectKey);
    if (!record) {
      throw new UploadValidationError('OBJECT_NOT_FOUND', `Unknown object: ${input.objectKey}`);
    }
    if (record.state !== 'clean') {
      throw new UploadValidationError(
        'DOWNLOAD_BLOCKED',
        `Download denied: object is in state "${record.state}" (must be "clean")`,
      );
    }
    if (!record.sizeBytes || !record.sha256) {
      throw new UploadValidationError('INVALID_STATE', `Clean object ${input.objectKey} is missing metadata`);
    }

    const ttlMs = input.ttlMs ?? this.defaultTtlMs;
    if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0) {
      throw new UploadValidationError('INVALID_TTL', 'ttlMs must be a positive safe integer');
    }
    const expMs = this.now() + ttlMs;
    const downloadUrl = createPresignedUrl({
      origin: this.origin,
      method: 'GET',
      objectKey: record.objectKey,
      contentType: record.contentType,
      maxBytes: record.sizeBytes,
      expMs,
      secret: this.secret,
    });

    return {
      objectKey: record.objectKey,
      downloadUrl,
      expiresAtMs: expMs,
      contentType: record.contentType,
      sha256: record.sha256,
      sizeBytes: record.sizeBytes,
    };
  }

  async download(input: {
    url: string;
    method?: PresignMethod;
  }): Promise<{ objectKey: string; contentType: AllowedMime; sha256: string; sizeBytes: number; bytes: Uint8Array }> {
    const verified = verifyPresignedUrl(input.url, input.method ?? 'GET', this.secret, this.now());
    const record = this.records.get(verified.objectKey);
    if (!record || record.state !== 'clean' || !record.sha256 || !record.sizeBytes) {
      throw new UploadValidationError('DOWNLOAD_BLOCKED', 'Download denied: object is not clean');
    }
    const bytes = await this.store.get(record.objectKey);
    if (!bytes) {
      throw new UploadValidationError('OBJECT_MISSING_BYTES', `Missing stored bytes for ${record.objectKey}`);
    }
    return {
      objectKey: record.objectKey,
      contentType: record.contentType,
      sha256: record.sha256,
      sizeBytes: record.sizeBytes,
      bytes,
    };
  }

  getMetadata(objectKey: string): ObjectMetadata | undefined {
    const record = this.records.get(objectKey);
    return record ? { ...record } : undefined;
  }
}
