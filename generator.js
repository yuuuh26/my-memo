/**
 * My Memo v1.0.5 — Cryptographically Uniform Password Generator
 * Follows Design Chapter 5:
 * - Length 1..256 (default 20), warning if < 12
 * - Upper, lower, digits default ON; symbols (32 ASCII) OFF; exclude confusing (0 O 1 l I) OFF
 * - Unbiased rejection sampling: L = floor(256 / N) * N, reject byte >= L
 * - Web Crypto getRandomValues ONLY (injectable byte source for deterministic unit testing)
 */

import { randomBytes, zeroize } from './core-crypto.js';

export const CHARSETS = Object.freeze({
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lower: 'abcdefghijklmnopqrstuvwxyz',
  digits: '0123456789',
  // ASCII 33..47, 58..64, 91..96, 123..126 (32 characters)
  symbols: '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~'
});

export const CONFUSING_CHARS = Object.freeze(new Set(['0', 'O', '1', 'l', 'I']));

export const DEFAULT_GENERATOR_OPTIONS = Object.freeze({
  length: 20,
  upper: true,
  lower: true,
  digits: true,
  symbols: false,
  excludeConfusing: false
});

export class GeneratorError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'GeneratorError';
    this.code = code;
  }
}

export function buildCharset(options = {}) {
  const opts = { ...DEFAULT_GENERATOR_OPTIONS, ...options };
  let combined = '';
  if (opts.upper) combined += CHARSETS.upper;
  if (opts.lower) combined += CHARSETS.lower;
  if (opts.digits) combined += CHARSETS.digits;
  if (opts.symbols) combined += CHARSETS.symbols;

  const seen = new Set();
  const chars = [];
  for (const ch of combined) {
    if (opts.excludeConfusing && CONFUSING_CHARS.has(ch)) continue;
    if (!seen.has(ch)) {
      seen.add(ch);
      chars.push(ch);
    }
  }
  return chars.join('');
}

export function getRejectionLimit(charsetLength) {
  if (!Number.isInteger(charsetLength) || charsetLength < 1 || charsetLength > 94) {
    throw new GeneratorError('INVALID_CHARSET', '文字種を1つ以上選んでください。');
  }
  return Math.floor(256 / charsetLength) * charsetLength;
}

/**
 * Generates a password using unbiased rejection sampling.
 * @param {object} options
 * @param {(count: number) => Uint8Array} [getBytes] Optional RNG provider (for tests)
 */
export function generatePassword(options = {}, getBytes = randomBytes) {
  const opts = { ...DEFAULT_GENERATOR_OPTIONS, ...options };

  if (
    typeof opts.length !== 'number' ||
    !Number.isInteger(opts.length) ||
    opts.length < 1 ||
    opts.length > 256
  ) {
    throw new GeneratorError('INVALID_LENGTH', '1〜256の整数を入力してください。');
  }

  const charset = buildCharset(opts);
  const n = charset.length;
  if (n < 1 || n > 94) {
    throw new GeneratorError('NO_CHARSET', '文字種を1つ以上選んでください。');
  }

  const limit = getRejectionLimit(n);
  const outChars = new Array(opts.length);
  let filled = 0;
  let lastBuf = null;

  try {
    // Request batches of random bytes until filled
    while (filled < opts.length) {
      const need = opts.length - filled;
      // Slightly over-allocate to minimize RNG calls while keeping waste low
      const batchSize = Math.min(1024, Math.max(need * 2, 16));
      const buf = getBytes(batchSize);
      lastBuf = buf;
      if (!(buf instanceof Uint8Array) || buf.length === 0) {
        throw new Error('empty rng buffer');
      }
      for (let i = 0; i < buf.length && filled < opts.length; i++) {
        const b = buf[i];
        if (b < limit) {
          outChars[filled++] = charset[b % n];
        }
      }
      zeroize(buf);
      lastBuf = null;
    }
  } catch (err) {
    if (lastBuf) zeroize(lastBuf);
    outChars.fill('');
    if (err instanceof GeneratorError) throw err;
    throw new GeneratorError(
      'RNG_FAILED',
      '安全な乱数を取得できないため生成できません。'
    );
  }

  const password = outChars.join('');
  outChars.fill('');

  return {
    password,
    warning: opts.length < 12 ? '短いと推測されやすくなります。' : null,
    charsetSize: n,
    rejectionLimit: limit
  };
}
