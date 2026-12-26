/**
 * My Memo v1.1.0 — Cryptographically Uniform Password Generator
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
export const LEADING_DIGITS_COUNT = 4;

export const DEFAULT_GENERATOR_OPTIONS = Object.freeze({
  length: 20,
  upper: true,
  lower: true,
  digits: true,
  symbols: false,
  excludeConfusing: false,
  leadingDigits: false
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

export function buildLeadingDigitsCharset(excludeConfusing = false) {
  if (!excludeConfusing) return CHARSETS.digits;
  let out = '';
  for (const ch of CHARSETS.digits) {
    if (!CONFUSING_CHARS.has(ch)) out += ch;
  }
  return out;
}

export function getRejectionLimit(charsetLength) {
  if (!Number.isInteger(charsetLength) || charsetLength < 1 || charsetLength > 94) {
    throw new GeneratorError('INVALID_CHARSET', '文字種を1つ以上選んでください。');
  }
  return Math.floor(256 / charsetLength) * charsetLength;
}

/**
 * Generates a password using unbiased rejection sampling.
 * When `leadingDigits` is true, the first min(length, 4) characters are sampled uniformly
 * from digits (excluding 0 and 1 if `excludeConfusing` is true), and remaining characters
 * are sampled uniformly from the selected character classes.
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

  const leadLen = opts.leadingDigits ? Math.min(opts.length, LEADING_DIGITS_COUNT) : 0;
  const restLen = opts.length - leadLen;

  const leadCharset = leadLen > 0 ? buildLeadingDigitsCharset(Boolean(opts.excludeConfusing)) : '';
  const leadN = leadCharset.length;
  const leadLimit = leadLen > 0 ? getRejectionLimit(leadN) : null;

  let mainCharset = '';
  let mainN = 0;
  let mainLimit = null;
  if (restLen > 0) {
    mainCharset = buildCharset(opts);
    mainN = mainCharset.length;
    if (mainN < 1 || mainN > 94) {
      throw new GeneratorError('NO_CHARSET', '文字種を1つ以上選んでください。');
    }
    mainLimit = getRejectionLimit(mainN);
  }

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
        if (filled < leadLen) {
          if (b < leadLimit) {
            outChars[filled++] = leadCharset[b % leadN];
          }
        } else if (b < mainLimit) {
          outChars[filled++] = mainCharset[b % mainN];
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
    charsetSize: restLen > 0 ? mainN : leadN,
    rejectionLimit: restLen > 0 ? mainLimit : leadLimit,
    leadingDigitsCount: leadLen,
    leadingCharsetSize: leadLen > 0 ? leadN : null,
    leadingRejectionLimit: leadLen > 0 ? leadLimit : null
  };
}
