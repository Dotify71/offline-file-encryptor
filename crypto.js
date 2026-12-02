/**
 * Streaming file encryption & decryption using Web Crypto API (PBKDF2 + AES-256-GCM)
 * and Web Streams API (ReadableStream / CompressionStream).
 *
 * Binary format (v1):
 *   Header (34 bytes):
 *     - Magic (8 bytes): "OFECRYPT"
 *     - Version (1 byte): 0x01
 *     - Flags (1 byte): bit 0 (0x01) = gzip-compressed plaintext
 *     - PBKDF2 iterations (4 bytes, uint32 BE)
 *     - Chunk size (4 bytes, uint32 BE)
 *     - Salt (16 bytes)
 *   Chunks (1 or more):
 *     - isFinal (1 byte): 0x00 for intermediate, 0x01 for final chunk
 *     - IV (12 bytes): random 96-bit AES-GCM nonce
 *     - cipherLength (4 bytes, uint32 BE)
 *     - ciphertext (cipherLength bytes, includes 16-byte GCM auth tag)
 *
 * Each chunk authenticates AAD = [chunkIndex (4B BE), isFinal (1B)] so chunks
 * cannot be reordered, duplicated, or truncated.
 */

export const MAGIC = new TextEncoder().encode("OFECRYPT");
export const VERSION = 1;
export const FLAG_GZIP = 0x01;
export const HEADER_SIZE = 34;
export const CHUNK_HEADER_SIZE = 17; // 1B isFinal + 12B IV + 4B cipherLength
export const DEFAULT_ITERATIONS = 600_000;
export const DEFAULT_CHUNK_SIZE = 64 * 1024; // 64 KiB
const IV_LENGTH = 12;
const SALT_LENGTH = 16;

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      "Web Crypto API (crypto.subtle) is unavailable. Use HTTPS or localhost."
    );
  }
  return subtle;
}

/**
 * Derive an AES-256-GCM CryptoKey from a passphrase and 16-byte salt.
 * @param {string} passphrase
 * @param {Uint8Array} salt
 * @param {number} iterations
 * @param {KeyUsage[]} usages
 * @returns {Promise<CryptoKey>}
 */
export async function deriveKey(passphrase, salt, iterations, usages) {
  if (!passphrase) {
    throw new Error("Passphrase cannot be empty.");
  }
  const subtle = getSubtle();
  const baseKey = await subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    usages
  );
}

function buildHeader({ flags, iterations, chunkSize, salt }) {
  const buf = new ArrayBuffer(HEADER_SIZE);
  const view = new DataView(buf);
  const bytes = new Uint8Array(buf);
  bytes.set(MAGIC, 0);
  view.setUint8(8, VERSION);
  view.setUint8(9, flags);
  view.setUint32(10, iterations, false);
  view.setUint32(14, chunkSize, false);
  bytes.set(salt, 18);
  return bytes;
}

function parseHeader(bytes) {
  if (bytes.byteLength < HEADER_SIZE) {
    throw new Error("Invalid file: header is too short.");
  }
  for (let i = 0; i < MAGIC.length; i++) {
    if (bytes[i] !== MAGIC[i]) {
      throw new Error("Invalid file: not an OFECRYPT encrypted file.");
    }
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = view.getUint8(8);
  if (version !== VERSION) {
    throw new Error(`Unsupported file version: ${version}`);
  }
  const flags = view.getUint8(9);
  const iterations = view.getUint32(10, false);
  const chunkSize = view.getUint32(14, false);
  if (iterations < 1 || chunkSize < 1 || chunkSize > 64 * 1024 * 1024) {
    throw new Error("Invalid header parameters.");
  }
  const salt = bytes.slice(18, 34);
  return {
    flags,
    gzip: (flags & FLAG_GZIP) !== 0,
    iterations,
    chunkSize,
    salt,
  };
}

function makeAad(chunkIndex, isFinal) {
  const aad = new Uint8Array(5);
  const view = new DataView(aad.buffer);
  view.setUint32(0, chunkIndex, false);
  view.setUint8(4, isFinal ? 1 : 0);
  return aad;
}

/**
 * Helper to pull exact byte counts from a ReadableStreamDefaultReader.
 */
class StreamByteReader {
  constructor(reader) {
    this.reader = reader;
    this.buffer = new Uint8Array(0);
    this.eof = false;
  }

  async _fill() {
    if (this.eof) return false;
    const { value, done } = await this.reader.read();
    if (done) {
      this.eof = true;
      return false;
    }
    if (value && value.byteLength > 0) {
      const merged = new Uint8Array(this.buffer.byteLength + value.byteLength);
      merged.set(this.buffer, 0);
      merged.set(value, this.buffer.byteLength);
      this.buffer = merged;
    }
    return true;
  }

  async readExact(n) {
    while (this.buffer.byteLength < n) {
      const gotMore = await this._fill();
      if (!gotMore) {
        if (this.buffer.byteLength === 0) return null;
        throw new Error("Unexpected end of encrypted file (truncated data).");
      }
    }
    const out = this.buffer.slice(0, n);
    this.buffer = this.buffer.slice(n);
    return out;
  }

  async readUpTo(n) {
    while (this.buffer.byteLength < n && !this.eof) {
      await this._fill();
    }
    if (this.buffer.byteLength === 0) return null;
    const take = Math.min(n, this.buffer.byteLength);
    const out = this.buffer.slice(0, take);
    this.buffer = this.buffer.slice(take);
    return out;
  }

  async hasMoreData() {
    if (this.buffer.byteLength > 0) return true;
    await this._fill();
    return this.buffer.byteLength > 0;
  }
}

/**
 * Create a ReadableStream that yields encrypted chunks from an input ReadableStream.
 * @param {ReadableStream<Uint8Array>} inputStream
 * @param {string} passphrase
 * @param {{ gzip?: boolean, iterations?: number, chunkSize?: number, onProgress?: (bytesRead: number) => void }} [options]
 * @returns {ReadableStream<Uint8Array>}
 */
export function createEncryptStream(inputStream, passphrase, options = {}) {
  const gzip = Boolean(options.gzip);
  const iterations = options.iterations ?? DEFAULT_ITERATIONS;
  const chunkSize = options.chunkSize ?? DEFAULT_CHUNK_SIZE;
  const onProgress = options.onProgress;

  if (gzip && typeof CompressionStream === "undefined") {
    throw new Error("CompressionStream is not supported in this browser.");
  }

  let sourceStream = inputStream;
  if (gzip) {
    sourceStream = inputStream.pipeThrough(new CompressionStream("gzip"));
  }

  const reader = new StreamByteReader(sourceStream.getReader());
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const subtle = getSubtle();

  let keyPromise = null;
  let headerSent = false;
  let chunkIndex = 0;
  let bytesProcessed = 0;
  let finished = false;
  let pendingChunk = null;

  return new ReadableStream({
    async pull(controller) {
      try {
        if (finished) {
          controller.close();
          return;
        }

        if (!keyPromise) {
          keyPromise = deriveKey(passphrase, salt, iterations, ["encrypt"]);
        }

        if (!headerSent) {
          headerSent = true;
          const header = buildHeader({
            flags: gzip ? FLAG_GZIP : 0,
            iterations,
            chunkSize,
            salt,
          });
          controller.enqueue(header);
          // Pre-read first chunk so we always know if a chunk is final
          pendingChunk = await reader.readUpTo(chunkSize);
          return;
        }

        const key = await keyPromise;
        const current = pendingChunk ?? new Uint8Array(0);
        const next = pendingChunk ? await reader.readUpTo(chunkSize) : null;
        const isFinal = next === null;
        pendingChunk = next;

        const iv = globalThis.crypto.getRandomValues(new Uint8Array(IV_LENGTH));
        const aad = makeAad(chunkIndex, isFinal);
        const encryptedBuffer = await subtle.encrypt(
          { name: "AES-GCM", iv, additionalData: aad },
          key,
          current
        );
        const ciphertext = new Uint8Array(encryptedBuffer);

        const packet = new Uint8Array(CHUNK_HEADER_SIZE + ciphertext.byteLength);
        const view = new DataView(packet.buffer);
        view.setUint8(0, isFinal ? 1 : 0);
        packet.set(iv, 1);
        view.setUint32(13, ciphertext.byteLength, false);
        packet.set(ciphertext, CHUNK_HEADER_SIZE);

        controller.enqueue(packet);

        bytesProcessed += current.byteLength;
        onProgress?.(bytesProcessed);
        chunkIndex += 1;

        if (isFinal) {
          finished = true;
          controller.close();
        }
      } catch (err) {
        controller.error(err);
      }
    },
    cancel() {
      sourceStream.cancel?.().catch(() => {});
    },
  });
}

/**
 * Create a ReadableStream that yields decrypted plaintext from an encrypted ReadableStream.
 * Automatically decompresses if the file header has FLAG_GZIP set.
 * @param {ReadableStream<Uint8Array>} encryptedStream
 * @param {string} passphrase
 * @param {{ onProgress?: (bytesRead: number) => void, onHeader?: (info: object) => void }} [options]
 * @returns {ReadableStream<Uint8Array>}
 */
export function createDecryptStream(encryptedStream, passphrase, options = {}) {
  const onProgress = options.onProgress;
  const onHeader = options.onHeader;
  const reader = new StreamByteReader(encryptedStream.getReader());
  const subtle = getSubtle();

  let key = null;
  let chunkIndex = 0;
  let bytesProcessed = 0;
  let finished = false;
  let headerInfo = null;

  // Read header first to know whether we need to pipe through DecompressionStream
  const rawPlaintextStream = new ReadableStream({
    async pull(controller) {
      try {
        if (finished) {
          controller.close();
          return;
        }

        if (!headerInfo) {
          const headerBytes = await reader.readExact(HEADER_SIZE);
          if (!headerBytes) {
            throw new Error("Encrypted file is empty.");
          }
          headerInfo = parseHeader(headerBytes);
          onHeader?.(headerInfo);
          key = await deriveKey(
            passphrase,
            headerInfo.salt,
            headerInfo.iterations,
            ["decrypt"]
          );
          bytesProcessed += HEADER_SIZE;
          onProgress?.(bytesProcessed);
        }

        const chunkMeta = await reader.readExact(CHUNK_HEADER_SIZE);
        if (!chunkMeta) {
          throw new Error("Encrypted file ended before final chunk.");
        }
        const metaView = new DataView(
          chunkMeta.buffer,
          chunkMeta.byteOffset,
          chunkMeta.byteLength
        );
        const isFinal = metaView.getUint8(0) === 1;
        const iv = chunkMeta.slice(1, 13);
        const cipherLength = metaView.getUint32(13, false);

        if (cipherLength < 16 || cipherLength > 64 * 1024 * 1024 + 64) {
          throw new Error("Corrupted chunk length.");
        }

        const ciphertext = await reader.readExact(cipherLength);
        if (!ciphertext) {
          throw new Error("Unexpected EOF inside encrypted chunk.");
        }

        let plainBuffer;
        try {
          plainBuffer = await subtle.decrypt(
            {
              name: "AES-GCM",
              iv,
              additionalData: makeAad(chunkIndex, isFinal),
            },
            key,
            ciphertext
          );
        } catch {
          throw new Error(
            "Decryption failed: wrong passphrase or corrupted/tampered file."
          );
        }

        bytesProcessed += CHUNK_HEADER_SIZE + cipherLength;
        onProgress?.(bytesProcessed);
        chunkIndex += 1;

        const plainBytes = new Uint8Array(plainBuffer);
        if (plainBytes.byteLength > 0) {
          controller.enqueue(plainBytes);
        }

        if (isFinal) {
          if (await reader.hasMoreData()) {
            throw new Error("Unexpected trailing data after final chunk.");
          }
          finished = true;
          controller.close();
        }
      } catch (err) {
        controller.error(err);
      }
    },
    cancel() {
      encryptedStream.cancel?.().catch(() => {});
    },
  });

  // Wrap in a Transform/pass-through that conditionally pipes through DecompressionStream
  // once the header is parsed.
  let outputReader = null;
  return new ReadableStream({
    async pull(controller) {
      try {
        if (!outputReader) {
          // Peek/start rawPlaintextStream by reading its first chunk or waiting for header
          const rawReader = rawPlaintextStream.getReader();
          const first = await rawReader.read();
          const replayStream = new ReadableStream({
            start(c) {
              if (!first.done && first.value) {
                c.enqueue(first.value);
              }
              if (first.done) {
                c.close();
              }
            },
            async pull(c) {
              const { value, done } = await rawReader.read();
              if (done) c.close();
              else c.enqueue(value);
            },
            cancel(reason) {
              return rawReader.cancel(reason);
            },
          });

          if (headerInfo?.gzip) {
            if (typeof DecompressionStream === "undefined") {
              throw new Error(
                "This file is gzip-compressed, but DecompressionStream is unsupported."
              );
            }
            outputReader = replayStream
              .pipeThrough(new DecompressionStream("gzip"))
              .getReader();
          } else {
            outputReader = replayStream.getReader();
          }
        }

        const { value, done } = await outputReader.read();
        if (done) {
          controller.close();
        } else {
          controller.enqueue(value);
        }
      } catch (err) {
        controller.error(err);
      }
    },
    cancel(reason) {
      outputReader?.cancel(reason).catch(() => {});
    },
  });
}

/**
 * Consume a ReadableStream<Uint8Array> into a single Uint8Array (for downloads / tests).
 * @param {ReadableStream<Uint8Array>} stream
 * @returns {Promise<Uint8Array>}
 */
export async function streamToUint8Array(stream) {
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}
