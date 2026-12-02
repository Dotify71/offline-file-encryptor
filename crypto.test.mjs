import test from "node:test";
import assert from "node:assert/strict";
import {
  createDecryptStream,
  createEncryptStream,
  HEADER_SIZE,
  streamToUint8Array,
} from "./crypto.js";

function bytesToStream(bytes, sliceSize = 1024) {
  let offset = 0;
  return new ReadableStream({
    pull(controller) {
      if (offset >= bytes.byteLength) {
        controller.close();
        return;
      }
      const end = Math.min(offset + sliceSize, bytes.byteLength);
      controller.enqueue(bytes.slice(offset, end));
      offset = end;
    },
  });
}

test("round-trip encrypt and decrypt across multiple chunks", async () => {
  const original = new Uint8Array(150_000);
  for (let i = 0; i < original.length; i++) {
    original[i] = (i * 31) & 0xff;
  }

  const encrypted = await streamToUint8Array(
    createEncryptStream(bytesToStream(original, 4096), "correct-horse-battery", {
      iterations: 10_000,
      chunkSize: 16_384,
      gzip: false,
    })
  );

  assert.ok(encrypted.byteLength > HEADER_SIZE);

  const decrypted = await streamToUint8Array(
    createDecryptStream(bytesToStream(encrypted, 5000), "correct-horse-battery")
  );

  assert.deepEqual(decrypted, original);
});

test("round-trip with gzip compression enabled", async () => {
  const text = "openSUSE Hack Week 26! ".repeat(500);
  const original = new TextEncoder().encode(text);

  const encrypted = await streamToUint8Array(
    createEncryptStream(bytesToStream(original), "gzip-secret-pass", {
      iterations: 10_000,
      gzip: true,
    })
  );

  // Compressed + encrypted payload should be much smaller than raw text
  assert.ok(encrypted.byteLength < original.byteLength / 2);

  let sawGzipFlag = false;
  const decrypted = await streamToUint8Array(
    createDecryptStream(bytesToStream(encrypted), "gzip-secret-pass", {
      onHeader: (info) => {
        sawGzipFlag = info.gzip;
      },
    })
  );

  assert.equal(sawGzipFlag, true);
  assert.deepEqual(decrypted, original);
});

test("encrypts and decrypts empty (0-byte) file", async () => {
  const empty = new Uint8Array(0);
  const encrypted = await streamToUint8Array(
    createEncryptStream(bytesToStream(empty), "empty-pass", {
      iterations: 10_000,
    })
  );
  const decrypted = await streamToUint8Array(
    createDecryptStream(bytesToStream(encrypted), "empty-pass")
  );
  assert.equal(decrypted.byteLength, 0);
});

test("rejects wrong passphrase", async () => {
  const original = new TextEncoder().encode("top secret payload");
  const encrypted = await streamToUint8Array(
    createEncryptStream(bytesToStream(original), "right-pass", {
      iterations: 10_000,
    })
  );

  await assert.rejects(
    () =>
      streamToUint8Array(
        createDecryptStream(bytesToStream(encrypted), "wrong-pass")
      ),
    /wrong passphrase|corrupted/i
  );
});

test("rejects truncated encrypted file", async () => {
  const original = new Uint8Array(40_000).fill(0xab);
  const encrypted = await streamToUint8Array(
    createEncryptStream(bytesToStream(original), "pass123", {
      iterations: 10_000,
      chunkSize: 16_384,
    })
  );

  // Drop the last chunk
  const truncated = encrypted.slice(0, encrypted.byteLength - 100);
  await assert.rejects(
    () =>
      streamToUint8Array(
        createDecryptStream(bytesToStream(truncated), "pass123")
      ),
    /unexpected end|truncated|corrupted|ended before final/i
  );
});
