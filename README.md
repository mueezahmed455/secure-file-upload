# secure-file-upload

[![CI](https://github.com/mueezahmed455/secure-file-upload/actions/workflows/ci.yml/badge.svg)](https://github.com/mueezahmed455/secure-file-upload/actions/workflows/ci.yml)

Zero-dependency TypeScript pipeline for validating, quarantining, scanning, and signing file uploads using Node.js v24 native TypeScript and built-in `node:crypto`.

## Scope

This package implements the upload validation pipeline, magic-byte MIME sniffing, strict filename sanitization, a `pending -> quarantined -> clean | infected` state machine with a pluggable malware scanner hook, and HMAC-SHA256 expiring PUT/GET URLs.

Real S3/R2 object transport and ClamAV (or other AV daemon) scanning are pluggable adapters (`ObjectStore` and `MalwareScanner` interfaces in `src/service.ts`); the default store is in-memory and callers must explicitly supply a scanner.

## Modules

- `src/magic.ts` — Magic-byte sniffer for PNG, JPEG, GIF, WebP, PDF, and ZIP. Explicitly flags PE (`MZ`), ELF (`\x7fELF`), Mach-O / Java class, shebang (`#!`), HTML, `<script>`, SVG, PHP, and XML prefixes. Compares sniffed bytes against declared `Content-Type` and file extension.
- `src/sanitize.ts` — Rejects null bytes, control characters, path separators/traversal (`..`, `/`, `\`), double extensions (`shell.php.jpg`), missing extensions, and reserved Windows device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`). Forces UUID storage keys.
- `src/presign.ts` — HMAC-SHA256 signed expiring PUT/GET URLs verified with `timingSafeEqual`. Signatures bind `(method, objectKey, contentType, maxBytes, expMs)` and reject extra/duplicate query parameters, method confusion, and expired tokens.
- `src/service.ts` — `UploadService` orchestrating presign → single-use ingest (size cap, SHA-256 digest, magic-byte verification, quarantine) → pluggable scanner → download issuance exclusively for `clean` objects. Infected objects are purged from storage and permanently blocked.

## Usage

Requires Node.js >= 24.

```sh
npm test
npm run demo
```
