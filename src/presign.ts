import { createHmac, timingSafeEqual } from 'node:crypto';
import { UploadValidationError } from './magic.ts';

export type PresignMethod = 'PUT' | 'GET';

export interface PresignParams {
  origin: string;
  method: PresignMethod;
  objectKey: string;
  contentType: string;
  maxBytes: number;
  expMs: number;
  secret: string;
}

export interface VerifiedPresign {
  method: PresignMethod;
  objectKey: string;
  contentType: string;
  maxBytes: number;
  expMs: number;
}

const MIN_SECRET_LENGTH = 16;
const REQUIRED_PARAMS = ['method', 'contentType', 'maxBytes', 'exp', 'sig'] as const;
const UNSIGNED_INT = /^\d+$/;
const PATH_PREFIX = '/objects/';

function assertSecret(secret: string): void {
  if (typeof secret !== 'string' || secret.length < MIN_SECRET_LENGTH) {
    throw new UploadValidationError(
      'WEAK_SECRET',
      `Signing secret must be at least ${MIN_SECRET_LENGTH} characters`,
    );
  }
}

function canonicalPayload(
  method: string,
  objectKey: string,
  contentType: string,
  maxBytes: number,
  expMs: number,
): string {
  return JSON.stringify([method, objectKey, contentType, maxBytes, expMs]);
}

function sign(payload: string, secret: string): string {
  return createHmac('sha256', secret).update(payload).digest('base64url');
}

export function createPresignedUrl(params: PresignParams): string {
  assertSecret(params.secret);
  if (params.method !== 'PUT' && params.method !== 'GET') {
    throw new UploadValidationError('INVALID_METHOD', `Unsupported method: ${String(params.method)}`);
  }
  if (!params.objectKey || params.objectKey.includes('/') || params.objectKey.includes('\\')) {
    throw new UploadValidationError('INVALID_OBJECT_KEY', 'Object key must be a flat non-empty identifier');
  }
  if (!Number.isSafeInteger(params.maxBytes) || params.maxBytes <= 0) {
    throw new UploadValidationError('INVALID_MAX_BYTES', 'maxBytes must be a positive safe integer');
  }
  if (!Number.isSafeInteger(params.expMs) || params.expMs <= 0) {
    throw new UploadValidationError('INVALID_EXPIRY', 'expMs must be a positive safe integer');
  }

  const url = new URL(`${PATH_PREFIX}${encodeURIComponent(params.objectKey)}`, params.origin);
  const sig = sign(
    canonicalPayload(params.method, params.objectKey, params.contentType, params.maxBytes, params.expMs),
    params.secret,
  );

  url.searchParams.set('method', params.method);
  url.searchParams.set('contentType', params.contentType);
  url.searchParams.set('maxBytes', String(params.maxBytes));
  url.searchParams.set('exp', String(params.expMs));
  url.searchParams.set('sig', sig);
  return url.toString();
}

export function verifyPresignedUrl(
  rawUrl: string,
  expectedMethod: PresignMethod,
  secret: string,
  nowMs: number = Date.now(),
): VerifiedPresign {
  assertSecret(secret);

  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new UploadValidationError('INVALID_URL', 'Malformed presigned URL');
  }

  if (!url.pathname.startsWith(PATH_PREFIX)) {
    throw new UploadValidationError('INVALID_URL', 'Presigned URL path is invalid');
  }
  const encodedKey = url.pathname.slice(PATH_PREFIX.length);
  if (!encodedKey) {
    throw new UploadValidationError('INVALID_OBJECT_KEY', 'Presigned URL is missing object key');
  }
  let objectKey: string;
  try {
    objectKey = decodeURIComponent(encodedKey);
  } catch {
    throw new UploadValidationError('INVALID_OBJECT_KEY', 'Presigned URL has malformed object key encoding');
  }
  if (!objectKey || objectKey.includes('/') || objectKey.includes('\\')) {
    throw new UploadValidationError('INVALID_OBJECT_KEY', 'Invalid object key in presigned URL');
  }

  const keys = Array.from(url.searchParams.keys());
  if (keys.length !== REQUIRED_PARAMS.length) {
    throw new UploadValidationError('INVALID_SIGNATURE', 'Unexpected or missing query parameters');
  }
  for (const name of REQUIRED_PARAMS) {
    if (url.searchParams.getAll(name).length !== 1) {
      throw new UploadValidationError('INVALID_SIGNATURE', `Query parameter must appear once: ${name}`);
    }
  }

  const method = url.searchParams.get('method')!;
  const contentType = url.searchParams.get('contentType')!;
  const maxBytesStr = url.searchParams.get('maxBytes')!;
  const expStr = url.searchParams.get('exp')!;
  const providedSig = url.searchParams.get('sig')!;

  if (!UNSIGNED_INT.test(maxBytesStr) || !UNSIGNED_INT.test(expStr)) {
    throw new UploadValidationError('INVALID_SIGNATURE', 'Numeric URL parameters must be unsigned integers');
  }
  const maxBytes = Number(maxBytesStr);
  const expMs = Number(expStr);
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0 || !Number.isSafeInteger(expMs) || expMs <= 0) {
    throw new UploadValidationError('INVALID_SIGNATURE', 'Numeric URL parameters out of safe range');
  }

  const expectedSig = sign(canonicalPayload(method, objectKey, contentType, maxBytes, expMs), secret);
  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    throw new UploadValidationError('INVALID_SIGNATURE', 'Invalid presigned URL signature');
  }

  if (method !== expectedMethod) {
    throw new UploadValidationError(
      'METHOD_MISMATCH',
      `Presigned URL is bound to ${method}, not ${expectedMethod}`,
    );
  }
  if (nowMs >= expMs) {
    throw new UploadValidationError('URL_EXPIRED', 'Presigned URL has expired');
  }

  return { method, objectKey, contentType, maxBytes, expMs };
}
