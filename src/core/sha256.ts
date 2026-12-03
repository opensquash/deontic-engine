/**
 * Pure TypeScript, zero-dependency cryptographic primitives for universal JS/TS runtimes
 * (Node 22+, Bun, Deno, and edge Workers). Uses only standard JS typed arrays and WebCrypto.
 */

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA256_INIT = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const TEXT_ENCODER = new TextEncoder();

export function utf8Bytes(input: string | Uint8Array): Uint8Array {
  return typeof input === "string" ? TEXT_ENCODER.encode(input) : input;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

/**
 * Pure synchronous FIPS 180-4 SHA-256 returning 32 raw digest bytes.
 */
export function sha256Bytes(input: string | Uint8Array): Uint8Array {
  const msg = utf8Bytes(input);
  const msgLen = msg.length;
  const bitLenHi = Math.floor(msgLen / 0x20000000);
  const bitLenLo = (msgLen << 3) >>> 0;

  const paddedLen = (((msgLen + 9 + 63) >> 6) << 6);
  const padded = new Uint8Array(paddedLen);
  padded.set(msg, 0);
  padded[msgLen] = 0x80;

  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLenHi, false);
  view.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = SHA256_INIT[0]!;
  let h1 = SHA256_INIT[1]!;
  let h2 = SHA256_INIT[2]!;
  let h3 = SHA256_INIT[3]!;
  let h4 = SHA256_INIT[4]!;
  let h5 = SHA256_INIT[5]!;
  let h6 = SHA256_INIT[6]!;
  let h7 = SHA256_INIT[7]!;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15]!, 7) ^ rotr(w[i - 15]!, 18) ^ (w[i - 15]! >>> 3);
      const s1 = rotr(w[i - 2]!, 17) ^ rotr(w[i - 2]!, 19) ^ (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input: string | Uint8Array): string {
  return bytesToHex(sha256Bytes(input));
}

/**
 * Pure synchronous RFC 2104 HMAC-SHA256 returning 32 raw bytes.
 */
export function hmacSha256Bytes(
  keyInput: string | Uint8Array,
  messageInput: string | Uint8Array,
): Uint8Array {
  const blockSize = 64;
  let key = utf8Bytes(keyInput);
  if (key.length > blockSize) {
    key = sha256Bytes(key);
  }
  const keyBlock = new Uint8Array(blockSize);
  keyBlock.set(key, 0);

  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    oKeyPad[i] = keyBlock[i]! ^ 0x5c;
    iKeyPad[i] = keyBlock[i]! ^ 0x36;
  }

  const msg = utf8Bytes(messageInput);
  const inner = new Uint8Array(blockSize + msg.length);
  inner.set(iKeyPad, 0);
  inner.set(msg, blockSize);
  const innerHash = sha256Bytes(inner);

  const outer = new Uint8Array(blockSize + innerHash.length);
  outer.set(oKeyPad, 0);
  outer.set(innerHash, blockSize);
  return sha256Bytes(outer);
}

export function hmacSha256Hex(
  keyInput: string | Uint8Array,
  messageInput: string | Uint8Array,
): string {
  return bytesToHex(hmacSha256Bytes(keyInput, messageInput));
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function randomSaltHex(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

/**
 * WebCrypto subtle HMAC-SHA256 signing & verification (works across Node 22+, Bun, Deno, Workers).
 */
export async function webCryptoHmacSha256Hex(
  keyOrBytes: CryptoKey | Uint8Array | string,
  message: string | Uint8Array,
): Promise<string> {
  const subtle = globalThis.crypto.subtle;
  const data = utf8Bytes(message);
  let key: CryptoKey;
  if (typeof CryptoKey !== "undefined" && keyOrBytes instanceof CryptoKey) {
    key = keyOrBytes;
  } else {
    const raw = utf8Bytes(keyOrBytes as Uint8Array | string);
    key = await subtle.importKey(
      "raw",
      raw as BufferSource,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
  }
  const sig = await subtle.sign("HMAC", key, data as BufferSource);
  return bytesToHex(new Uint8Array(sig));
}

export async function webCryptoVerifyHmacSha256Hex(
  keyOrBytes: CryptoKey | Uint8Array | string,
  message: string | Uint8Array,
  signatureHex: string,
): Promise<boolean> {
  try {
    const expected = await webCryptoHmacSha256Hex(keyOrBytes, message);
    return timingSafeEqualHex(expected.toLowerCase(), signatureHex.toLowerCase());
  } catch {
    return false;
  }
}

/**
 * WebCrypto Ed25519 detached signing & verification (Node 22+, Bun, Deno, Workers).
 */
export async function webCryptoSignEd25519Hex(
  privateKey: CryptoKey,
  message: string | Uint8Array,
): Promise<string> {
  const data = utf8Bytes(message);
  const sig = await globalThis.crypto.subtle.sign("Ed25519", privateKey, data as BufferSource);
  return bytesToHex(new Uint8Array(sig));
}

export async function webCryptoVerifyEd25519Hex(
  publicKey: CryptoKey,
  message: string | Uint8Array,
  signatureHex: string,
): Promise<boolean> {
  try {
    const sigBytes = hexToBytes(signatureHex);
    const data = utf8Bytes(message);
    return await globalThis.crypto.subtle.verify(
      "Ed25519",
      publicKey,
      sigBytes as BufferSource,
      data as BufferSource,
    );
  } catch {
    return false;
  }
}
