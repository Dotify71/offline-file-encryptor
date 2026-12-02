# Offline File Encryptor

A minimal, zero-dependency, 100% client-side file encryption and decryption web app built with the browser **Web Crypto API** (`AES-256-GCM` + `PBKDF2-SHA256`), **ReadableStream**, and **CompressionStream**.

Built for [openSUSE Hack Week 26 - An offline file encryption webpage](https://hackweek.opensuse.org/26/projects/an-offline-file-encryption-webpage).

## Features

- **Zero Server / 100% Offline:** All cryptography runs locally in your browser; no bytes ever leave your device.
- **Auditable Vanilla JS:** No bundlers, no frameworks, no runtime npm dependencies.
- **Streaming Chunked Encryption:** Processes files in 64 KiB authenticated chunks via `ReadableStream`.
- **Optional `gzip` Compression:** Uses native `CompressionStream("gzip")` before encryption and `DecompressionStream("gzip")` on decryption.
- **Progress Tracking:** Real-time byte & percentage progress bar.
- **PWA Support:** Includes `manifest.json` (with `share_target`) and a Service Worker (`sw.js`) for offline caching.

## Binary Format (`OFECRYPT v1`)

- **Header (34 bytes):**
  - `Magic` (8B): `"OFECRYPT"`
  - `Version` (1B): `0x01`
  - `Flags` (1B): `0x01` = gzip-compressed payload
  - `Iterations` (4B, uint32 BE): PBKDF2-SHA256 iterations (default `600000`)
  - `ChunkSize` (4B, uint32 BE): Plaintext chunk size (default `65536`)
  - `Salt` (16B): Random per-file salt
- **Chunks (1 or more):**
  - `isFinal` (1B): `0x00` intermediate, `0x01` final chunk
  - `IV` (12B): Random 96-bit AES-GCM nonce
  - `cipherLength` (4B, uint32 BE): Ciphertext + 16-byte GCM tag length
  - `ciphertext`: AES-256-GCM encrypted chunk with `AAD = [chunkIndex (4B BE), isFinal (1B)]` (prevents chunk reordering, duplication, or truncation).

## Running Locally

Because `crypto.subtle` requires a secure context (`https://` or `http://localhost`), serve the directory with any static server:

```bash
python3 -m http.server 8080
```

Then open `http://localhost:8080`.

## Running Tests

Requires Node.js 20+ (uses built-in `node:test`, `crypto.subtle`, and Web Streams):

```bash
node --test crypto.test.mjs
```
