/**
 * My Memo v1.3.0 — Binary Vault & Backup Format (v1 / Suite 1)
 * Implements Design Chapters 1, 2, 10 with Override Decisions:
 * - Envelope A only (hasB MUST be 0; B=1 is rejected)
 * - Fixed Argon2id params: v=0x13, memory=262144 KiB, iterations=3, parallelism=1, salt=16 B, out=32 B
 * - Passphrase minimum: 8 Unicode code points, no character-class restrictions
 */

import {
  KDF_PARAMS,
  GCM_NONCE_LENGTH,
  GCM_TAG_LENGTH,
  constantTimeEqual,
  sha256,
  validateKdfParams
} from './core-crypto.js';

export const MAGIC_DB = new Uint8Array([0x4d, 0x59, 0x4d, 0x45, 0x4d, 0x4f, 0x44, 0x42]); // MYMEMODB
export const MAGIC_BK = new Uint8Array([0x4d, 0x59, 0x4d, 0x45, 0x4d, 0x4f, 0x42, 0x4b]); // MYMEMOBK

export const FORMAT_VERSION = 1;
export const CIPHER_SUITE = 1;
export const VAULT_ID_LENGTH = 16;
export const NOTE_ID_LENGTH = 16;
export const SHA256_LENGTH = 32;

export const FIXED_F_SIZE = 27; // 8 + 2 + 1 + 16
export const PUBLIC_P_SIZE = 26; // 1 + 4 + 4 + 1 + 16
export const KEY_BOX_SIZE = 60; // 12 + 32 + 16
export const HEADER_SIZE = 114; // 27 + 26 + 60 + 1

export const MIN_CATALOG_PLAINTEXT_SIZE = 6; // U16 + U32
export const CATALOG_ENTRY_SIZE = 48; // 16 + 32
export const MIN_CATALOG_BOX_SIZE = GCM_NONCE_LENGTH + MIN_CATALOG_PLAINTEXT_SIZE + GCM_TAG_LENGTH; // 34
export const MIN_NOTE_PLAINTEXT_SIZE = 24; // U64 + U64 + U32 + U32
export const MIN_NOTE_BOX_SIZE = GCM_NONCE_LENGTH + MIN_NOTE_PLAINTEXT_SIZE + GCM_TAG_LENGTH; // 52
export const MIN_BACKUP_SIZE = HEADER_SIZE + 4 + MIN_CATALOG_BOX_SIZE + SHA256_LENGTH; // 184

export const ALLOWED_AUTOLOCK_MINUTES = Object.freeze([5, 15, 30, 60]);
export const DEFAULT_AUTOLOCK_MINUTES = 30;
export const MAX_TIMESTAMP_MS = Date.UTC(9999, 11, 31, 23, 59, 59, 999); // 253402300799999

export const MIN_PASSPHRASE_CODEPOINTS = 8;
export const RECOMMENDED_PASSPHRASE_CODEPOINTS = 20;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export class FormatError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'FormatError';
    this.code = code;
  }
}

export function compareBytes(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) {
    if (!(arr instanceof Uint8Array)) {
      throw new FormatError('CORRUPT_FORMAT', 'バイナリデータ形式が不正です。');
    }
    total += arr.length;
    if (!Number.isSafeInteger(total) || total > 0xffffffff) {
      throw new FormatError('CORRUPT_FORMAT', 'データ長が上限を超えました。');
    }
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const arr of arrays) {
    out.set(arr, off);
    off += arr.length;
  }
  return out;
}

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new FormatError('CORRUPT_FORMAT', '16進文字列が不正です。');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function hasLoneSurrogate(str) {
  if (typeof str !== 'string') return true;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= str.length) return true;
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function encodeUtf8Strict(str) {
  if (typeof str !== 'string' || hasLoneSurrogate(str)) {
    throw new FormatError('INVALID_TEXT', '不正な文字コード（孤立サロゲート）が含まれています。');
  }
  return utf8Encoder.encode(str);
}

export function decodeUtf8Strict(bytes) {
  try {
    return utf8Decoder.decode(bytes);
  } catch {
    throw new FormatError('INVALID_TEXT', '不正なUTF-8バイト列が含まれています。');
  }
}

export function normalizeLineEndings(str) {
  return String(str).replace(/\r\n?/g, '\n');
}

export function encodeV(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length > 0xffffffff) {
    throw new FormatError('CORRUPT_FORMAT', '可変長フィールドの長さが不正です。');
  }
  const out = new Uint8Array(4 + bytes.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

export function decodeV(buf, offset, maxEnd = buf.length) {
  if (offset < 0 || offset + 4 > maxEnd) {
    throw new FormatError('CORRUPT_FORMAT', 'データ長が不足しています。');
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const len = view.getUint32(offset, false);
  const start = offset + 4;
  const end = start + len;
  if (end < start || end > maxEnd) {
    throw new FormatError('CORRUPT_FORMAT', 'データ長が範囲外です。');
  }
  return {
    bytes: buf.subarray(start, end),
    nextOffset: end
  };
}

export function encodeT(str) {
  return encodeV(encodeUtf8Strict(str));
}

export function decodeT(buf, offset, maxEnd = buf.length) {
  const { bytes, nextOffset } = decodeV(buf, offset, maxEnd);
  return {
    text: decodeUtf8Strict(bytes),
    nextOffset
  };
}

export function isValidTimestamp(ms) {
  return Number.isInteger(ms) && ms >= 0 && ms <= MAX_TIMESTAMP_MS;
}

export function isValidAutoLockMinutes(min) {
  return ALLOWED_AUTOLOCK_MINUTES.includes(min);
}

// --- Header H (114 bytes, B=0 only) ---

export function encodeFixedF(kind, vaultId) {
  if (!(vaultId instanceof Uint8Array) || vaultId.length !== VAULT_ID_LENGTH) {
    throw new FormatError('CORRUPT_FORMAT', '保管庫IDの長さが不正です。');
  }
  const magic = kind === 'db' ? MAGIC_DB : kind === 'backup' ? MAGIC_BK : null;
  if (!magic) {
    throw new FormatError('CORRUPT_FORMAT', '不明な形式種別です。');
  }
  const out = new Uint8Array(FIXED_F_SIZE);
  const view = new DataView(out.buffer);
  out.set(magic, 0);
  view.setUint16(8, FORMAT_VERSION, false);
  view.setUint8(10, CIPHER_SUITE);
  out.set(vaultId, 11);
  return out;
}

export function encodePublicP(kdf) {
  if (!validateKdfParams(kdf)) {
    throw new FormatError('CORRUPT_FORMAT', '規定外のKDFパラメータです。');
  }
  const out = new Uint8Array(PUBLIC_P_SIZE);
  const view = new DataView(out.buffer);
  view.setUint8(0, kdf.version);
  view.setUint32(1, kdf.memoryKiB, false);
  view.setUint32(5, kdf.iterations, false);
  view.setUint8(9, kdf.parallelism);
  out.set(kdf.salt, 10);
  return out;
}

export function encodeHeaderH({ kind, vaultId, salt, boxA }) {
  if (!(boxA instanceof Uint8Array) || boxA.length !== KEY_BOX_SIZE) {
    throw new FormatError('CORRUPT_FORMAT', '封筒Aの長さが不正です。');
  }
  const fixedF = encodeFixedF(kind, vaultId);
  const publicP = encodePublicP({
    version: KDF_PARAMS.version,
    memoryKiB: KDF_PARAMS.memoryKiB,
    iterations: KDF_PARAMS.iterations,
    parallelism: KDF_PARAMS.parallelism,
    salt
  });
  const out = new Uint8Array(HEADER_SIZE);
  out.set(fixedF, 0);
  out.set(publicP, FIXED_F_SIZE);
  out.set(boxA, FIXED_F_SIZE + PUBLIC_P_SIZE);
  out[HEADER_SIZE - 1] = 0; // hasB is always 0
  return { rawHeader: out, fixedF, publicP };
}

export function parseHeaderH(bytes, expectedKind) {
  const isBackup = expectedKind === 'backup';
  const expectedMagic = isBackup ? MAGIC_BK : MAGIC_DB;

  if (!(bytes instanceof Uint8Array) || bytes.length < 8) {
    throw new FormatError(
      isBackup ? 'NOT_BACKUP_FILE' : 'CORRUPT_FORMAT',
      isBackup
        ? 'My Memoの復元ファイルではありません。'
        : '保管庫の一部を確認できません。別のバックアップから復元してください。'
    );
  }

  const magicSlice = bytes.subarray(0, 8);
  if (!constantTimeEqual(magicSlice, expectedMagic)) {
    throw new FormatError(
      isBackup ? 'NOT_BACKUP_FILE' : 'CORRUPT_FORMAT',
      isBackup
        ? 'My Memoの復元ファイルではありません。'
        : '保管庫の一部を確認できません。別のバックアップから復元してください。'
    );
  }

  if (bytes.length < 10) {
    throw new FormatError(
      'CORRUPT_FORMAT',
      isBackup
        ? 'ファイルの形式が壊れています。'
        : '保管庫の一部を確認できません。別のバックアップから復元してください。'
    );
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const formatVersion = view.getUint16(8, false);
  if (formatVersion !== FORMAT_VERSION) {
    throw new FormatError(
      'UNSUPPORTED_VERSION',
      isBackup
        ? 'この版には未対応です。'
        : 'この形式には対応していません。データは変更していません。'
    );
  }

  if (bytes.length < HEADER_SIZE) {
    throw new FormatError(
      'CORRUPT_FORMAT',
      isBackup
        ? 'ファイルの形式が壊れています。'
        : '保管庫の一部を確認できません。別のバックアップから復元してください。'
    );
  }

  const cipherSuite = view.getUint8(10);
  const vaultId = bytes.slice(11, 27);

  const argon2Version = view.getUint8(27);
  const memoryKiB = view.getUint32(28, false);
  const iterations = view.getUint32(32, false);
  const parallelism = view.getUint8(36);
  const salt = bytes.slice(37, 53);

  const boxA = bytes.slice(53, 113);
  const hasB = view.getUint8(113);

  const kdf = {
    version: argon2Version,
    memoryKiB,
    iterations,
    parallelism,
    salt
  };

  if (cipherSuite !== CIPHER_SUITE || !validateKdfParams(kdf) || hasB !== 0) {
    throw new FormatError(
      'CORRUPT_FORMAT',
      isBackup
        ? 'ファイルの形式が壊れています。'
        : '保管庫の一部を確認できません。別のバックアップから復元してください。'
    );
  }

  return {
    kind: expectedKind,
    formatVersion,
    cipherSuite,
    vaultId,
    kdf,
    boxA,
    hasB,
    fixedF: bytes.slice(0, FIXED_F_SIZE),
    publicP: bytes.slice(FIXED_F_SIZE, FIXED_F_SIZE + PUBLIC_P_SIZE),
    rawHeader: bytes.slice(0, HEADER_SIZE)
  };
}

// --- AAD builders ---

const TAG_A = encodeT('MM1/A');
const TAG_CATALOG = encodeT('MM1/catalog');
const TAG_NOTE = encodeT('MM1/note');

export function buildAadA(fixedF, publicP) {
  return concatBytes(TAG_A, fixedF, publicP);
}

export function buildAadCatalog(rawHeader) {
  return concatBytes(TAG_CATALOG, rawHeader);
}

export function buildAadNote(fixedF, noteId) {
  return concatBytes(TAG_NOTE, fixedF, noteId);
}

// --- Catalog I ---
// Optional encrypted layout: ORG1 followed by rank and flags per ID in catalog order.
// 4 + 56*n and the legacy 48*n bytes are disjoint, even before decryption.
const ORG_TAG = 0x4f524731;
const ORG_SIZE = 8;

function catalogCount(extra) {
  if (extra >= 0 && extra % CATALOG_ENTRY_SIZE === 0) return extra / CATALOG_ENTRY_SIZE;
  const stride = CATALOG_ENTRY_SIZE + ORG_SIZE;
  if (extra > 4 && (extra - 4) % stride === 0) return (extra - 4) / stride;
  return -1;
}

export function encodeCatalog({ autoLockMinutes, entries }) {
  if (!isValidAutoLockMinutes(autoLockMinutes)) {
    throw new FormatError('CORRUPT_FORMAT', '自動ロック時間の値が不正です。');
  }
  if (!Array.isArray(entries)) {
    throw new FormatError('CORRUPT_FORMAT', '目録エントリが不正です。');
  }

  const count = entries.length;
  const extended = entries.some(e => e.rank || e.pinned || e.favorite || e.archived);
  const base = MIN_CATALOG_PLAINTEXT_SIZE + count * CATALOG_ENTRY_SIZE;
  const out = new Uint8Array(base + (extended ? 4 + count * ORG_SIZE : 0));
  const view = new DataView(out.buffer);
  view.setUint16(0, autoLockMinutes, false);
  view.setUint32(2, count, false);
  if (extended) view.setUint32(base, ORG_TAG);

  let prevId = null;
  let off = MIN_CATALOG_PLAINTEXT_SIZE;
  for (let i = 0; i < count; i++) {
    const e = entries[i];
    if (
      !(e.noteId instanceof Uint8Array) ||
      e.noteId.length !== NOTE_ID_LENGTH ||
      !(e.boxSha256 instanceof Uint8Array) ||
      e.boxSha256.length !== SHA256_LENGTH
    ) {
      throw new FormatError('CORRUPT_FORMAT', '目録エントリ形式が不正です。');
    }
    if (prevId && compareBytes(prevId, e.noteId) >= 0) {
      throw new FormatError('CORRUPT_FORMAT', '目録のメモID順序または重複が不正です。');
    }
    if (extended) {
      const pos = base + 4 + i * ORG_SIZE;
      const rank = e.rank ?? 0;
      if (!Number.isInteger(rank) || rank < 0 || rank > 0xffffffff) {
        throw new FormatError('CORRUPT_FORMAT', 'メモの表示順が不正です。');
      }
      view.setUint32(pos, rank);
      view.setUint32(pos + 4, (e.pinned ? 1 : 0) | (e.favorite ? 2 : 0) | (e.archived ? 4 : 0));
    }
    out.set(e.noteId, off);
    out.set(e.boxSha256, off + NOTE_ID_LENGTH);
    prevId = e.noteId;
    off += CATALOG_ENTRY_SIZE;
  }
  return out;
}

export function decodeCatalog(bytes) {
  if (
    !(bytes instanceof Uint8Array) ||
    catalogCount(bytes.length - MIN_CATALOG_PLAINTEXT_SIZE) < 0
  ) {
    throw new FormatError('CONTENT_TAMPERED', '目録データの長さが不正です。');
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const autoLockMinutes = view.getUint16(0, false);
  const count = view.getUint32(2, false);

  if (!isValidAutoLockMinutes(autoLockMinutes)) {
    throw new FormatError('CONTENT_TAMPERED', '目録の自動ロック時間が規定外です。');
  }

  const base = MIN_CATALOG_PLAINTEXT_SIZE + count * CATALOG_ENTRY_SIZE;
  const extended = bytes.length !== base;
  if (catalogCount(bytes.length - MIN_CATALOG_PLAINTEXT_SIZE) !== count ||
      (extended && view.getUint32(base) !== ORG_TAG)) {
    throw new FormatError('CONTENT_TAMPERED', '目録の件数と長さが一致しません。');
  }

  const entries = [];
  let prevId = null;
  let off = MIN_CATALOG_PLAINTEXT_SIZE;
  for (let i = 0; i < count; i++) {
    const noteId = bytes.slice(off, off + NOTE_ID_LENGTH);
    const boxSha256 = bytes.slice(off + NOTE_ID_LENGTH, off + CATALOG_ENTRY_SIZE);
    if (prevId && compareBytes(prevId, noteId) >= 0) {
      throw new FormatError('CONTENT_TAMPERED', '目録のメモID順序または重複が不正です。');
    }
    const entry = { noteId, boxSha256 };
    if (extended) {
      const pos = base + 4 + i * ORG_SIZE;
      const flags = view.getUint32(pos + 4);
      if (flags > 7) throw new FormatError('CONTENT_TAMPERED', 'メモの表示設定が不正です。');
      entry.rank = view.getUint32(pos);
      entry.pinned = Boolean(flags & 1);
      entry.favorite = Boolean(flags & 2);
      entry.archived = Boolean(flags & 4);
    }
    entries.push(entry);
    prevId = noteId;
    off += CATALOG_ENTRY_SIZE;
  }

  return { autoLockMinutes, count, entries };
}

// --- Note R ---

export function encodeNote({ createdAt, updatedAt, title, body }) {
  if (!isValidTimestamp(createdAt) || !isValidTimestamp(updatedAt)) {
    throw new FormatError('CORRUPT_FORMAT', 'メモの日時が有効範囲外です。');
  }
  const titleT = encodeT(title);
  const bodyT = encodeT(body);
  const out = new Uint8Array(16 + titleT.length + bodyT.length);
  const view = new DataView(out.buffer);
  view.setBigUint64(0, BigInt(createdAt), false);
  view.setBigUint64(8, BigInt(updatedAt), false);
  out.set(titleT, 16);
  out.set(bodyT, 16 + titleT.length);
  return out;
}

export function decodeNote(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < MIN_NOTE_PLAINTEXT_SIZE) {
    throw new FormatError('CONTENT_TAMPERED', 'メモ平文の長さが不足しています。');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const createdBig = view.getBigUint64(0, false);
  const updatedBig = view.getBigUint64(8, false);
  if (createdBig > BigInt(MAX_TIMESTAMP_MS) || updatedBig > BigInt(MAX_TIMESTAMP_MS)) {
    throw new FormatError('CONTENT_TAMPERED', 'メモの日時が規定範囲外です。');
  }
  const createdAt = Number(createdBig);
  const updatedAt = Number(updatedBig);

  const titleRes = decodeT(bytes, 16);
  const bodyRes = decodeT(bytes, titleRes.nextOffset);
  if (bodyRes.nextOffset !== bytes.length) {
    throw new FormatError('CONTENT_TAMPERED', 'メモ平文の末尾に余分なデータがあります。');
  }

  return {
    createdAt,
    updatedAt,
    title: titleRes.text,
    body: bodyRes.text
  };
}

// --- IndexedDB active record (H || V(catalogBox)) ---

export function encodeVaultActiveRecord(rawHeader, catalogBox) {
  if (!(rawHeader instanceof Uint8Array) || rawHeader.length !== HEADER_SIZE) {
    throw new FormatError('CORRUPT_FORMAT', 'ヘッダー長が不正です。');
  }
  if (
    !(catalogBox instanceof Uint8Array) ||
    catalogCount(catalogBox.length - MIN_CATALOG_BOX_SIZE) < 0
  ) {
    throw new FormatError('CORRUPT_FORMAT', '目録の箱の長さが不正です。');
  }
  return concatBytes(rawHeader, encodeV(catalogBox));
}

export function parseVaultActiveRecord(bytes) {
  const header = parseHeaderH(bytes, 'db');
  const { bytes: catalogBox, nextOffset } = decodeV(bytes, HEADER_SIZE);
  if (nextOffset !== bytes.length) {
    throw new FormatError(
      'CORRUPT_FORMAT',
      '保管庫の一部を確認できません。別のバックアップから復元してください。'
    );
  }
  if (
    catalogCount(catalogBox.length - MIN_CATALOG_BOX_SIZE) < 0
  ) {
    throw new FormatError(
      'CORRUPT_FORMAT',
      '保管庫の一部を確認できません。別のバックアップから復元してください。'
    );
  }
  return {
    header,
    catalogBox: catalogBox.slice()
  };
}

// --- IndexedDB note record (V(noteBox)) ---

export function encodeNoteRecord(noteBox) {
  if (!(noteBox instanceof Uint8Array) || noteBox.length < MIN_NOTE_BOX_SIZE) {
    throw new FormatError('CORRUPT_FORMAT', 'メモの箱の長さが不正です。');
  }
  return encodeV(noteBox);
}

export function parseNoteRecord(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new FormatError('CONTENT_TAMPERED', 'メモレコード形式が不正です。');
  }
  const { bytes: noteBox, nextOffset } = decodeV(bytes, 0);
  if (nextOffset !== bytes.length || noteBox.length < MIN_NOTE_BOX_SIZE) {
    throw new FormatError('CONTENT_TAMPERED', 'メモレコードの長さが不正です。');
  }
  return noteBox.slice();
}

// --- Backup file (.mymemo) ---

export async function packBackupBytes({ rawHeader, catalogBox, noteRecords }) {
  if (!(rawHeader instanceof Uint8Array) || rawHeader.length !== HEADER_SIZE) {
    throw new FormatError('CORRUPT_FORMAT', 'バックアップヘッダー長が不正です。');
  }
  const parts = [rawHeader, encodeV(catalogBox)];
  let prevId = null;
  for (const rec of noteRecords) {
    if (!(rec.noteId instanceof Uint8Array) || rec.noteId.length !== NOTE_ID_LENGTH) {
      throw new FormatError('CORRUPT_FORMAT', 'バックアップのメモID長が不正です。');
    }
    if (prevId && compareBytes(prevId, rec.noteId) >= 0) {
      throw new FormatError('CORRUPT_FORMAT', 'バックアップのメモ順序が不正です。');
    }
    parts.push(rec.noteId, encodeV(rec.noteBox));
    prevId = rec.noteId;
  }
  const payload = concatBytes(...parts);
  const trailer = await sha256(payload);
  return concatBytes(payload, trailer);
}

/**
 * Stage 1: Structural inspection of a .mymemo file BEFORE checksum and BEFORE Argon2id.
 * Never allocates arrays based on untrusted declared counts.
 */
export function inspectBackupStructure(fileBytes) {
  const header = parseHeaderH(fileBytes, 'backup');
  if (fileBytes.length < MIN_BACKUP_SIZE) {
    throw new FormatError('CORRUPT_FORMAT', 'ファイルの形式が壊れています。');
  }

  const payloadEnd = fileBytes.length - SHA256_LENGTH;

  let catRes;
  try {
    catRes = decodeV(fileBytes, HEADER_SIZE, payloadEnd);
  } catch {
    throw new FormatError('CORRUPT_FORMAT', 'ファイルの形式が壊れています。');
  }

  const catalogBox = catRes.bytes;
  if (
    catalogCount(catalogBox.length - MIN_CATALOG_BOX_SIZE) < 0
  ) {
    throw new FormatError('CORRUPT_FORMAT', 'ファイルの形式が壊れています。');
  }

  const declaredCount = catalogCount(catalogBox.length - MIN_CATALOG_BOX_SIZE);
  // Minimum space needed per note is 16 (ID) + 4 (V len) + 52 (min noteBox) = 72 bytes
  const remainingForNotes = payloadEnd - catRes.nextOffset;
  if (declaredCount * (NOTE_ID_LENGTH + 4 + MIN_NOTE_BOX_SIZE) > remainingForNotes) {
    throw new FormatError('CORRUPT_FORMAT', 'ファイルの形式が壊れています。');
  }

  const noteRecords = [];
  let prevId = null;
  let off = catRes.nextOffset;
  for (let i = 0; i < declaredCount; i++) {
    if (off + NOTE_ID_LENGTH + 4 > payloadEnd) {
      throw new FormatError('CORRUPT_FORMAT', 'ファイルの形式が壊れています。');
    }
    const noteId = fileBytes.slice(off, off + NOTE_ID_LENGTH);
    if (prevId && compareBytes(prevId, noteId) >= 0) {
      throw new FormatError('CORRUPT_FORMAT', 'ファイルの形式が壊れています。');
    }
    prevId = noteId;
    off += NOTE_ID_LENGTH;

    let boxRes;
    try {
      boxRes = decodeV(fileBytes, off, payloadEnd);
    } catch {
      throw new FormatError('CORRUPT_FORMAT', 'ファイルの形式が壊れています。');
    }
    if (boxRes.bytes.length < MIN_NOTE_BOX_SIZE) {
      throw new FormatError('CORRUPT_FORMAT', 'ファイルの形式が壊れています。');
    }
    noteRecords.push({
      noteId,
      noteBox: boxRes.bytes.slice()
    });
    off = boxRes.nextOffset;
  }

  // Reject trailing extra bytes or truncated file
  if (off !== payloadEnd) {
    throw new FormatError('CORRUPT_FORMAT', 'ファイルの形式が壊れています。');
  }

  return {
    header,
    catalogBox: catalogBox.slice(),
    declaredCount,
    noteRecords,
    payloadSlice: fileBytes.subarray(0, payloadEnd),
    trailerSha256: fileBytes.subarray(payloadEnd, fileBytes.length)
  };
}

/**
 * Stage 2: Verifies the trailing SHA-256 checksum.
 */
export async function verifyBackupTrailerChecksum(parsedStructure) {
  const actual = await sha256(parsedStructure.payloadSlice);
  if (!constantTimeEqual(actual, parsedStructure.trailerSha256)) {
    throw new FormatError(
      'CHECKSUM_MISMATCH',
      'ファイルが壊れているか、変更されています。別の世代を選んでください。'
    );
  }
}

export function generateBackupFilename(nowDate = new Date(), random4Bytes) {
  if (!(random4Bytes instanceof Uint8Array) || random4Bytes.length !== 4) {
    throw new FormatError('CORRUPT_FORMAT', 'ファイル名用乱数が不正です。');
  }
  const pad2 = (n) => String(n).padStart(2, '0');
  const y = String(nowDate.getFullYear()).padStart(4, '0');
  const m = pad2(nowDate.getMonth() + 1);
  const d = pad2(nowDate.getDate());
  const hh = pad2(nowDate.getHours());
  const mm = pad2(nowDate.getMinutes());
  const ss = pad2(nowDate.getSeconds());
  const hex = bytesToHex(random4Bytes).toUpperCase();
  return `MyMemo-${y}${m}${d}-${hh}${mm}${ss}-${hex}.mymemo`;
}

// --- Passphrase validation (Override Decision #2) ---

export function countCodePoints(str) {
  if (typeof str !== 'string') return 0;
  return Array.from(str).length;
}

function isShortRepeatingPattern(codePoints) {
  const n = codePoints.length;
  if (n < 2) return false;
  const maxPeriod = Math.min(4, Math.floor(n / 2));
  for (let period = 1; period <= maxPeriod; period++) {
    let matches = true;
    for (let i = period; i < n; i++) {
      if (codePoints[i] !== codePoints[i % period]) {
        matches = false;
        break;
      }
    }
    if (matches) return true;
  }
  return false;
}

/**
 * Validates a new passphrase for vault creation or passphrase change.
 * Hard rejections ONLY:
 *  - lone surrogates
 *  - length < 8 Unicode code points
 *  - confirmation mismatch (when confirmPass is provided as a string)
 * All other weaknesses (digits-only, < 20 chars, short repetition, leading/trailing spaces)
 * are surfaced as non-blocking warnings only.
 */
export function validateNewPassphrase(passphrase, confirmPass = undefined) {
  const errors = [];
  const warnings = [];

  if (typeof passphrase !== 'string' || hasLoneSurrogate(passphrase)) {
    errors.push('使用できない文字コードが含まれています。');
    return { ok: false, errors, warnings, length: 0 };
  }

  const cps = Array.from(passphrase);
  const length = cps.length;

  if (length < MIN_PASSPHRASE_CODEPOINTS) {
    const shortage = MIN_PASSPHRASE_CODEPOINTS - length;
    errors.push(`パスフレーズは8文字以上にしてください（あと${shortage}文字）。`);
  }

  if (confirmPass !== undefined && passphrase !== confirmPass) {
    errors.push('2回の入力が一致しません。');
  }

  if (length >= MIN_PASSPHRASE_CODEPOINTS) {
    if (length < RECOMMENDED_PASSPHRASE_CODEPOINTS) {
      warnings.push(
        '20文字以上をおすすめします。名前・日付・決まり文句・使い回しを避け、互いに関係のない言葉を組み合わせてください。'
      );
    }
    if (/^[0-9０-９]+$/.test(passphrase)) {
      warnings.push('数字のみのパスフレーズは推測されやすくなります（このまま登録は可能です）。');
    }
    if (isShortRepeatingPattern(cps)) {
      warnings.push('同じ文字や短い繰り返しが続いています。推測されやすくなります（このまま登録は可能です）。');
    }
    if (/^\s|\s$/.test(passphrase)) {
      warnings.push('先頭または末尾に空白が含まれています（空白もそのまま記録されます）。');
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    length
  };
}
