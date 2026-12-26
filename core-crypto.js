/**
 * My Memo v1.0.5 — Cryptographic Primitives & Argon2id Client
 * Uses ONLY Web Crypto (AES-256-GCM, HKDF-SHA-256, SHA-256, getRandomValues)
 * and the local hash-wasm Argon2id worker (or injected runner in Node tests).
 */

export const KDF_PARAMS = Object.freeze({
  version: 0x13,
  memoryKiB: 262144,
  iterations: 3,
  parallelism: 1,
  saltLength: 16,
  hashLength: 32
});

export const AES_KEY_LENGTH = 32;
export const GCM_NONCE_LENGTH = 12;
export const GCM_TAG_LENGTH = 16;

export class CryptoError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'CryptoError';
    this.code = code;
  }
}

export function getCrypto() {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== 'function' || !c.subtle) {
    throw new CryptoError(
      'CRYPTO_UNAVAILABLE',
      'この環境では安全な暗号機能を利用できません。'
    );
  }
  return c;
}

export function randomBytes(length) {
  if (!Number.isInteger(length) || length < 0) {
    throw new CryptoError('INVALID_LENGTH', '不正な乱数長が指定されました。');
  }
  const c = getCrypto();
  const out = new Uint8Array(length);
  if (length === 0) return out;
  try {
    // getRandomValues limit is 65536 bytes per call
    const chunk = 65536;
    for (let off = 0; off < length; off += chunk) {
      const slice = out.subarray(off, Math.min(off + chunk, length));
      c.getRandomValues(slice);
    }
    return out;
  } catch {
    out.fill(0);
    throw new CryptoError(
      'RNG_FAILED',
      '安全な乱数を取得できないため処理を中止しました。'
    );
  }
}

export function zeroize(buf) {
  if (buf instanceof Uint8Array) {
    buf.fill(0);
  } else if (ArrayBuffer.isView(buf)) {
    new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength).fill(0);
  }
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function validateKdfParams(p) {
  if (!p || typeof p !== 'object') return false;
  return (
    p.version === KDF_PARAMS.version &&
    p.memoryKiB === KDF_PARAMS.memoryKiB &&
    p.iterations === KDF_PARAMS.iterations &&
    p.parallelism === KDF_PARAMS.parallelism &&
    p.salt instanceof Uint8Array &&
    p.salt.length === KDF_PARAMS.saltLength
  );
}

export async function sha256(bytes) {
  const c = getCrypto();
  const buf = await c.subtle.digest('SHA-256', bytes);
  return new Uint8Array(buf);
}

async function resolveAesKey(keyOrRaw, usages) {
  const c = getCrypto();
  if (keyOrRaw instanceof Uint8Array) {
    if (keyOrRaw.length !== AES_KEY_LENGTH) {
      throw new CryptoError('INVALID_KEY_LENGTH', '鍵の長さが不正です。');
    }
    return c.subtle.importKey('raw', keyOrRaw, { name: 'AES-GCM' }, false, usages);
  }
  return keyOrRaw;
}

export function nonceKeyString(nonce) {
  let s = '';
  for (let i = 0; i < nonce.length; i++) {
    s += nonce[i].toString(16).padStart(2, '0');
  }
  return s;
}

/**
 * Encrypts plaintext with AES-256-GCM.
 * Returns box: nonce (12 B) || ciphertext || tag (16 B).
 * Rejects/regenerates if a random nonce collides with usedNoncesSet.
 */
export async function aesGcmEncrypt(keyOrRaw, plaintext, aad, usedNoncesSet = null) {
  const c = getCrypto();
  const key = await resolveAesKey(keyOrRaw, ['encrypt']);

  let nonce = null;
  for (let attempt = 0; attempt < 8; attempt++) {
    const candidate = randomBytes(GCM_NONCE_LENGTH);
    if (!usedNoncesSet) {
      nonce = candidate;
      break;
    }
    const hex = nonceKeyString(candidate);
    if (!usedNoncesSet.has(hex)) {
      usedNoncesSet.add(hex);
      nonce = candidate;
      break;
    }
    zeroize(candidate);
  }
  if (!nonce) {
    throw new CryptoError('NONCE_COLLISION', '一時鍵用nonceの生成に失敗しました。');
  }

  const ctBuf = await c.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: nonce,
      additionalData: aad,
      tagLength: 128
    },
    key,
    plaintext
  );

  const ctBytes = new Uint8Array(ctBuf);
  const box = new Uint8Array(GCM_NONCE_LENGTH + ctBytes.length);
  box.set(nonce, 0);
  box.set(ctBytes, GCM_NONCE_LENGTH);
  zeroize(nonce);
  return box;
}

/**
 * Decrypts box (nonce 12 B || ciphertext || tag 16 B) with AES-256-GCM.
 * Throws CryptoError('AUTH_TAG_MISMATCH') if authentication fails.
 */
export async function aesGcmDecrypt(keyOrRaw, box, aad) {
  if (!(box instanceof Uint8Array) || box.length < GCM_NONCE_LENGTH + GCM_TAG_LENGTH) {
    throw new CryptoError('INVALID_BOX', '暗号箱の形式が不正です。');
  }
  const c = getCrypto();
  const key = await resolveAesKey(keyOrRaw, ['decrypt']);
  const nonce = box.subarray(0, GCM_NONCE_LENGTH);
  const ctAndTag = box.subarray(GCM_NONCE_LENGTH);

  try {
    const ptBuf = await c.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: aad,
        tagLength: 128
      },
      key,
      ctAndTag
    );
    return new Uint8Array(ptBuf);
  } catch {
    throw new CryptoError('AUTH_TAG_MISMATCH', '認証タグの検証に失敗しました。');
  }
}

/**
 * Imports 32-byte master key as a non-extractable HKDF base key for normal unlocked sessions.
 */
export async function importHkdfBaseKey(masterKeyBytes) {
  if (!(masterKeyBytes instanceof Uint8Array) || masterKeyBytes.length !== AES_KEY_LENGTH) {
    throw new CryptoError('INVALID_KEY_LENGTH', 'マスター鍵の長さが不正です。');
  }
  const c = getCrypto();
  return c.subtle.importKey('raw', masterKeyBytes, { name: 'HKDF' }, false, ['deriveKey']);
}

function encodeAsciiTextV(asciiStr) {
  const bytes = new Uint8Array(4 + asciiStr.length);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, asciiStr.length, false);
  for (let i = 0; i < asciiStr.length; i++) {
    bytes[4 + i] = asciiStr.charCodeAt(i);
  }
  return bytes;
}

/**
 * Derives a non-extractable AES-256-GCM CryptoKey using HKDF-SHA-256.
 */
export async function deriveAesSubKey(hkdfBaseKey, saltBytes, infoBytes) {
  const c = getCrypto();
  return c.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: saltBytes,
      info: infoBytes
    },
    hkdfBaseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

const INFO_CATALOG_KEY = encodeAsciiTextV('MM1/catalog-key');
const INFO_NOTE_KEY_PREFIX = encodeAsciiTextV('MM1/note-key');

export async function deriveCatalogKey(hkdfBaseKey, vaultId) {
  return deriveAesSubKey(hkdfBaseKey, vaultId, INFO_CATALOG_KEY);
}

export async function deriveNoteKey(hkdfBaseKey, vaultId, noteId) {
  const info = new Uint8Array(INFO_NOTE_KEY_PREFIX.length + noteId.length);
  info.set(INFO_NOTE_KEY_PREFIX, 0);
  info.set(noteId, INFO_NOTE_KEY_PREFIX.length);
  return deriveAesSubKey(hkdfBaseKey, vaultId, info);
}

/**
 * Dedicated Argon2id client.
 * - In browsers: runs serially inside ./argon2-worker.js and supports immediate termination on lock/cancel.
 * - In Node tests: accepts an injected async `runner` function.
 */
export class Argon2Client {
  constructor(options = {}) {
    this._runner = typeof options.runner === 'function' ? options.runner : null;
    this._workerUrl = options.workerUrl || './argon2-worker.js';
    this._worker = null;
    this._nextId = 1;
    this._pending = null;
    this._queue = Promise.resolve();
    this._abortGen = 0;
  }

  _ensureWorker() {
    if (this._worker) return this._worker;
    if (typeof Worker !== 'function') {
      throw new CryptoError(
        'WORKER_UNAVAILABLE',
        'この環境では鍵導出用Workerを利用できません。'
      );
    }
    const w = new Worker(this._workerUrl);
    w.addEventListener('message', (event) => {
      const msg = event.data;
      if (!msg || !this._pending || msg.id !== this._pending.id) return;
      const p = this._pending;
      this._pending = null;
      if (msg.type === 'RESULT' && msg.key instanceof Uint8Array) {
        p.resolve(msg.key);
      } else {
        p.reject(new CryptoError(msg.code || 'DERIVE_FAILED', msg.message || '鍵導出に失敗しました。'));
      }
    });
    w.addEventListener('error', () => {
      const p = this._pending;
      this._pending = null;
      this._terminateWorkerOnly();
      if (p) {
        p.reject(new CryptoError('WORKER_ERROR', '鍵導出Workerでエラーが発生しました。'));
      }
    });
    this._worker = w;
    return w;
  }

  _terminateWorkerOnly() {
    if (this._worker) {
      try {
        this._worker.terminate();
      } catch {
        // ignore termination error
      }
      this._worker = null;
    }
  }

  /**
   * Immediately terminates any active worker and rejects any in-flight derivation as cancelled.
   */
  abortAndTerminate() {
    this._abortGen += 1;
    const p = this._pending;
    this._pending = null;
    this._terminateWorkerOnly();
    if (p) {
      p.reject(new CryptoError('CANCELLED', '処理を中止しました。'));
    }
  }

  async derive(passwordBytes, kdfParams) {
    if (!(passwordBytes instanceof Uint8Array) || passwordBytes.length < 1) {
      throw new CryptoError('INVALID_PASSWORD', 'パスフレーズを入力してください。');
    }
    if (!validateKdfParams(kdfParams)) {
      throw new CryptoError('INVALID_KDF_PARAMS', '規定外の鍵導出パラメータです。');
    }

    const myAbortGen = this._abortGen;
    // Copy password & salt so caller can safely manage or zeroize their buffers
    const pwCopy = new Uint8Array(passwordBytes);
    const saltCopy = new Uint8Array(kdfParams.salt);

    const runOne = async () => {
      try {
        if (myAbortGen !== this._abortGen) {
          throw new CryptoError('CANCELLED', '処理を中止しました。');
        }
        if (this._runner) {
          const out = await this._runner({
            password: pwCopy,
            salt: saltCopy,
            version: kdfParams.version,
            memoryKiB: kdfParams.memoryKiB,
            iterations: kdfParams.iterations,
            parallelism: kdfParams.parallelism,
            hashLength: KDF_PARAMS.hashLength
          });
          if (myAbortGen !== this._abortGen) {
            if (out instanceof Uint8Array) zeroize(out);
            throw new CryptoError('CANCELLED', '処理を中止しました。');
          }
          if (!(out instanceof Uint8Array) || out.length !== KDF_PARAMS.hashLength) {
            throw new CryptoError('DERIVE_FAILED', '鍵導出出力が不正です。');
          }
          return out;
        }

        const worker = this._ensureWorker();
        if (myAbortGen !== this._abortGen) {
          throw new CryptoError('CANCELLED', '処理を中止しました。');
        }
        const id = this._nextId++;
        return await new Promise((resolve, reject) => {
          this._pending = { id, resolve, reject };
          worker.postMessage(
            {
              type: 'DERIVE',
              id,
              password: pwCopy,
              salt: saltCopy,
              version: kdfParams.version,
              memoryKiB: kdfParams.memoryKiB,
              iterations: kdfParams.iterations,
              parallelism: kdfParams.parallelism,
              hashLength: KDF_PARAMS.hashLength
            },
            [pwCopy.buffer]
          );
        });
      } finally {
        // pwCopy may be neutered if transferred to worker; zeroize safely
        if (pwCopy.byteLength > 0) zeroize(pwCopy);
        zeroize(saltCopy);
      }
    };

    const next = this._queue.then(runOne, runOne);
    this._queue = next.catch(() => {});
    return next;
  }
}
