/* My Memo v1.1.0 — Dedicated Argon2id Web Worker
 * Executes Argon2id serially using the vendored hash-wasm UMD bundle.
 * Strictly enforces Suite 1 fixed KDF parameters (v=0x13, m=262144 KiB, t=3, p=1, out=32 B).
 */

'use strict';

importScripts('./vendor/hash-wasm-argon2.umd.min.js');

const FIXED_VERSION = 0x13;
const FIXED_MEMORY_KIB = 262144;
const FIXED_ITERATIONS = 3;
const FIXED_PARALLELISM = 1;
const FIXED_SALT_LEN = 16;
const FIXED_HASH_LEN = 32;

let busy = false;

self.addEventListener('message', async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== 'object') return;

  if (msg.type === 'PING') {
    self.postMessage({
      type: 'PONG',
      ready: Boolean(self.hashwasm && typeof self.hashwasm.argon2id === 'function')
    });
    return;
  }

  if (msg.type !== 'DERIVE') return;
  const { id } = msg;

  if (busy) {
    self.postMessage({
      type: 'ERROR',
      id,
      code: 'WORKER_BUSY',
      message: '鍵導出処理が実行中です。完了までお待ちください。'
    });
    return;
  }

  if (!self.hashwasm || typeof self.hashwasm.argon2id !== 'function') {
    self.postMessage({
      type: 'ERROR',
      id,
      code: 'WASM_UNAVAILABLE',
      message: '鍵導出モジュールを読み込めませんでした。'
    });
    return;
  }

  const password = msg.password instanceof Uint8Array ? msg.password : null;
  const salt = msg.salt instanceof Uint8Array ? msg.salt : null;

  if (
    !password ||
    password.length < 1 ||
    !salt ||
    salt.length !== FIXED_SALT_LEN ||
    msg.version !== FIXED_VERSION ||
    msg.memoryKiB !== FIXED_MEMORY_KIB ||
    msg.iterations !== FIXED_ITERATIONS ||
    msg.parallelism !== FIXED_PARALLELISM ||
    msg.hashLength !== FIXED_HASH_LEN
  ) {
    if (password) password.fill(0);
    self.postMessage({
      type: 'ERROR',
      id,
      code: 'INVALID_KDF_PARAMS',
      message: '規定外の鍵導出パラメータのため実行できません。'
    });
    return;
  }

  busy = true;
  let out = null;
  try {
    out = await self.hashwasm.argon2id({
      password,
      salt,
      parallelism: FIXED_PARALLELISM,
      iterations: FIXED_ITERATIONS,
      memorySize: FIXED_MEMORY_KIB,
      hashLength: FIXED_HASH_LEN,
      outputType: 'binary'
    });

    if (!(out instanceof Uint8Array) || out.length !== FIXED_HASH_LEN) {
      throw new Error('鍵導出結果の長さが不正です。');
    }

    // Copy to an owned ArrayBuffer so we can transfer ownership and leave no copy here
    const transferBuf = new Uint8Array(out.length);
    transferBuf.set(out);
    out.fill(0);
    out = null;

    self.postMessage(
      { type: 'RESULT', id, key: transferBuf },
      [transferBuf.buffer]
    );
  } catch (err) {
    if (out instanceof Uint8Array) {
      out.fill(0);
    }
    const rawMsg = err && err.message ? err.message : String(err);
    const isOom = /memory|oom|alloc/i.test(rawMsg);
    self.postMessage({
      type: 'ERROR',
      id,
      code: isOom ? 'OUT_OF_MEMORY' : 'DERIVE_FAILED',
      message: isOom
        ? 'メモリが不足しているため鍵導出を完了できません。ほかのアプリを閉じて再試行してください。'
        : '鍵導出処理に失敗しました。'
    });
  } finally {
    password.fill(0);
    busy = false;
  }
});
