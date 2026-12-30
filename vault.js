/**
 * My Memo v1.3.0 — Vault Domain Operations
 * Implements Design Chapters 1, 2, 3, 4.6 (Envelope A only, fixed Suite 1 KDF).
 * Completely independent of DOM / UI so it runs identically in Browser and Node tests.
 */

import {
  KDF_PARAMS,
  AES_KEY_LENGTH,
  GCM_NONCE_LENGTH,
  CryptoError,
  aesGcmEncrypt,
  aesGcmDecrypt,
  constantTimeEqual,
  deriveCatalogKey,
  deriveNoteKey,
  importHkdfBaseKey,
  nonceKeyString,
  randomBytes,
  sha256,
  zeroize
} from './core-crypto.js';

import {
  DEFAULT_AUTOLOCK_MINUTES,
  NOTE_ID_LENGTH,
  VAULT_ID_LENGTH,
  FormatError,
  buildAadA,
  buildAadCatalog,
  buildAadNote,
  bytesToHex,
  compareBytes,
  decodeCatalog,
  decodeNote,
  encodeCatalog,
  encodeFixedF,
  encodeHeaderH,
  encodeNote,
  encodeNoteRecord,
  encodePublicP,
  encodeUtf8Strict,
  encodeVaultActiveRecord,
  generateBackupFilename,
  inspectBackupStructure,
  isValidAutoLockMinutes,
  normalizeLineEndings,
  packBackupBytes,
  parseNoteRecord,
  parseVaultActiveRecord,
  validateNewPassphrase,
  verifyBackupTrailerChecksum
} from './core-format.js';

import { organizeNotes } from './search.js';
import { StoreError } from './vault-store.js';

function layout(n) {
  return {
    rank: n?.rank ?? 0,
    pinned: Boolean(n?.pinned),
    favorite: Boolean(n?.favorite),
    archived: Boolean(n?.archived)
  };
}

function sameLayout(a, b) {
  return (a.rank ?? 0) === (b.rank ?? 0) &&
    Boolean(a.pinned) === Boolean(b.pinned) && Boolean(a.favorite) === Boolean(b.favorite) &&
    Boolean(a.archived) === Boolean(b.archived);
}

function assertCatalogMatches(actual, expected) {
  if (actual.length !== expected.length || actual.some((entry, i) =>
    !sameLayout(entry, expected[i]) ||
    !constantTimeEqual(entry.noteId, expected[i].noteId) ||
    !constantTimeEqual(entry.boxSha256, expected[i].boxSha256))) {
    throw new FormatError('PRE_COMMIT_VERIFY_FAILED', '保存前の目録照合に失敗しました。');
  }
}

function assertNotCancelled(checkCancelled) {
  if (typeof checkCancelled === 'function') {
    checkCancelled();
  }
}

/**
 * Builds an immutable deep snapshot of a verified backup approved by the user (A01, N10).
 * Stores immutable hex strings and returns defensive Uint8Array copies via getters so
 * external mutation of returned typed arrays cannot alter the approved snapshot.
 */
export function createApprovedRestoreSnapshot(verifiedBackup) {
  if (!verifiedBackup || !Array.isArray(verifiedBackup.notes)) {
    throw new FormatError('CORRUPT_FORMAT', '復元対象データがありません。');
  }
  const sortedRaw = verifiedBackup.notes
    .slice()
    .sort((a, b) => compareBytes(a.noteId, b.noteId));

  const sortedNotes = sortedRaw.map((n) => {
    const idCopy = n.noteId.slice();
    const idHex = bytesToHex(idCopy);
    const shaCopy = n.boxSha256 instanceof Uint8Array ? n.boxSha256.slice() : null;
    const boxSha256Hex = shaCopy ? bytesToHex(shaCopy) : null;
    const obj = {
      idHex,
      boxSha256Hex,
      createdAt: n.createdAt,
      updatedAt: n.updatedAt,
      ...layout(n),
      title: String(n.title),
      body: String(n.body)
    };
    Object.defineProperty(obj, 'noteId', {
      enumerable: true,
      get() {
        return idCopy.slice();
      }
    });
    Object.defineProperty(obj, 'boxSha256', {
      enumerable: true,
      get() {
        return shaCopy ? shaCopy.slice() : null;
      }
    });
    return Object.freeze(obj);
  });

  const entries = sortedRaw.map((n) => {
    const idCopy = n.noteId.slice();
    const idHex = bytesToHex(idCopy);
    const shaCopy = n.boxSha256 instanceof Uint8Array ? n.boxSha256.slice() : null;
    const boxSha256Hex = shaCopy ? bytesToHex(shaCopy) : null;
    const entry = { idHex, boxSha256Hex };
    Object.defineProperty(entry, 'noteId', {
      enumerable: true,
      get() {
        return idCopy.slice();
      }
    });
    Object.defineProperty(entry, 'boxSha256', {
      enumerable: true,
      get() {
        return shaCopy ? shaCopy.slice() : null;
      }
    });
    return Object.freeze(entry);
  });

  return Object.freeze({
    autoLockMinutes: verifiedBackup.autoLockMinutes,
    count: sortedNotes.length,
    notes: Object.freeze(sortedNotes),
    entries: Object.freeze(entries)
  });
}

export class VaultService {
  constructor({ store, argon2Client, nowProvider = () => Date.now() }) {
    this._store = store;
    this._argon2 = argon2Client;
    this._now = nowProvider;
    this._opQueue = Promise.resolve();
    this._usedNonces = new Set();
  }

  _serialize(fn) {
    const next = this._opQueue.then(fn, fn);
    this._opQueue = next.catch(() => {});
    return next;
  }

  _registerBoxNonce(box) {
    if (box instanceof Uint8Array && box.length >= GCM_NONCE_LENGTH) {
      this._usedNonces.add(nonceKeyString(box.subarray(0, GCM_NONCE_LENGTH)));
    }
  }

  hasRegisteredNonce(nonceBytes) {
    if (!(nonceBytes instanceof Uint8Array) || nonceBytes.length !== GCM_NONCE_LENGTH) {
      return false;
    }
    return this._usedNonces.has(nonceKeyString(nonceBytes));
  }

  clearWorkingNonces() {
    this._usedNonces.clear();
  }

  /**
   * Inspects IndexedDB / store state at startup without ever auto-initializing or altering data.
   */
  async inspectStorageState() {
    let snapshot;
    try {
      await this._store.open();
      snapshot = await this._store.readSnapshot();
    } catch (err) {
      const code = err instanceof StoreError ? err.code : 'DB_ERROR';
      return {
        status: 'db_error',
        errorCode: code,
        errorMessage: err && err.message ? err.message : 'データベースを読み込めません。',
        canReplaceFromBackup: false,
        snapshot: null
      };
    }

    const { activeBytes, noteEntries } = snapshot;

    // Genuine unset: both active and notes absent
    if (activeBytes === null && noteEntries.length === 0) {
      return {
        status: 'unset',
        snapshot,
        canReplaceFromBackup: true
      };
    }

    // Orphan notes without active header -> corrupted, never treat as unset
    if (activeBytes === null && noteEntries.length > 0) {
      return {
        status: 'corrupted',
        errorCode: 'ORPHAN_NOTES',
        errorMessage: '保管庫の一部を確認できません。別のバックアップから復元してください。',
        canReplaceFromBackup: true,
        snapshot
      };
    }

    // Validate header + active record shape
    try {
      const parsed = parseVaultActiveRecord(activeBytes);
      return {
        status: 'locked',
        header: parsed.header,
        catalogBox: parsed.catalogBox,
        snapshot,
        canReplaceFromBackup: true
      };
    } catch (err) {
      if (err instanceof FormatError && err.code === 'UNSUPPORTED_VERSION') {
        return {
          status: 'unsupported_version',
          errorCode: 'UNSUPPORTED_VERSION',
          errorMessage: 'この形式には対応していません。データは変更していません。',
          canReplaceFromBackup: false,
          snapshot
        };
      }
      return {
        status: 'corrupted',
        errorCode: err instanceof FormatError ? err.code : 'CORRUPT_FORMAT',
        errorMessage: '保管庫の一部を確認できません。別のバックアップから復元してください。',
        canReplaceFromBackup: true,
        snapshot
      };
    }
  }

  /**
   * Creates a brand new empty vault (autoLockMinutes = 30, 0 notes) with Envelope A.
   */
  async createVault({ passphrase, confirmPassphrase, checkCancelled = null }) {
    return this._serialize(async () => {
      assertNotCancelled(checkCancelled);
      const check = validateNewPassphrase(passphrase, confirmPassphrase);
      if (!check.ok) {
        throw new FormatError('INVALID_PASSPHRASE', check.errors[0]);
      }

      const passBytes = encodeUtf8Strict(passphrase);
      const vaultId = randomBytes(VAULT_ID_LENGTH);
      const masterKey = randomBytes(AES_KEY_LENGTH);
      const salt = randomBytes(KDF_PARAMS.saltLength);
      let wrapKey = null;

      try {
        const kdf = {
          version: KDF_PARAMS.version,
          memoryKiB: KDF_PARAMS.memoryKiB,
          iterations: KDF_PARAMS.iterations,
          parallelism: KDF_PARAMS.parallelism,
          salt
        };

        const fixedF = encodeFixedF('db', vaultId);
        const publicP = encodePublicP(kdf);
        const aadA = buildAadA(fixedF, publicP);

        wrapKey = await this._argon2.derive(passBytes, kdf);
        assertNotCancelled(checkCancelled);
        const boxA = await aesGcmEncrypt(wrapKey, masterKey, aadA, this._usedNonces);
        assertNotCancelled(checkCancelled);
        const { rawHeader } = encodeHeaderH({ kind: 'db', vaultId, salt, boxA });

        const hkdfBaseKey = await importHkdfBaseKey(masterKey);
        const catalogKey = await deriveCatalogKey(hkdfBaseKey, vaultId);
        const aadCat = buildAadCatalog(rawHeader);
        const catPlain = encodeCatalog({
          autoLockMinutes: DEFAULT_AUTOLOCK_MINUTES,
          entries: []
        });
        const catalogBox = await aesGcmEncrypt(catalogKey, catPlain, aadCat, this._usedNonces);
        zeroize(catPlain);
        assertNotCancelled(checkCancelled);

        // Self-verification before persisting (Design 1.3 item 5, N11: pre-commit classification)
        const reopenedMaster = await aesGcmDecrypt(wrapKey, boxA, aadA);
        try {
          if (!constantTimeEqual(reopenedMaster, masterKey)) {
            throw new FormatError(
              'PRE_COMMIT_VERIFY_FAILED',
              '保存前の新規封筒検証に失敗しました。データは書き込んでいません。'
            );
          }
          const verifyHkdf = await importHkdfBaseKey(reopenedMaster);
          const verifyCatKey = await deriveCatalogKey(verifyHkdf, vaultId);
          const verifyCatPlain = await aesGcmDecrypt(verifyCatKey, catalogBox, aadCat);
          const verifyCat = decodeCatalog(verifyCatPlain);
          zeroize(verifyCatPlain);
          if (verifyCat.autoLockMinutes !== DEFAULT_AUTOLOCK_MINUTES || verifyCat.count !== 0) {
            throw new FormatError(
              'PRE_COMMIT_VERIFY_FAILED',
              '保存前の初期目録検証に失敗しました。データは書き込んでいません。'
            );
          }
        } finally {
          zeroize(reopenedMaster);
        }

        const activeBytes = encodeVaultActiveRecord(rawHeader, catalogBox);
        assertNotCancelled(checkCancelled);
        await this._store.createVault({ activeBytes, checkCancelled });

        const parsed = parseVaultActiveRecord(activeBytes);
        return {
          hkdfBaseKey,
          header: parsed.header,
          autoLockMinutes: DEFAULT_AUTOLOCK_MINUTES,
          notes: [],
          activeBytes,
          catalogEntries: []
        };
      } finally {
        zeroize(passBytes);
        zeroize(masterKey);
        if (wrapKey) zeroize(wrapKey);
      }
    });
  }

  /**
   * Unlocks an existing vault using Envelope A and verifies catalog + every single note.
   * Re-registers all stored box nonces (boxA, catalogBox, all noteBoxes) for B09,
   * and releases processed ciphertext copies immediately for C02.
   */
  async unlockVault({ passphrase, onProgress = null, checkCancelled = null }) {
    assertNotCancelled(checkCancelled);
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
      throw new FormatError('EMPTY_PASSPHRASE', 'パスフレーズを入力してください。');
    }

    const snapshot = await this._store.readSnapshot();
    assertNotCancelled(checkCancelled);
    if (!snapshot.activeBytes) {
      throw new FormatError(
        'CORRUPT_VAULT',
        '保管庫の一部を確認できません。別のバックアップから復元してください。'
      );
    }

    const { header, catalogBox } = parseVaultActiveRecord(snapshot.activeBytes);
    const passBytes = encodeUtf8Strict(passphrase);
    let wrapKey = null;
    let masterKey = null;

    try {
      wrapKey = await this._argon2.derive(passBytes, header.kdf);
      assertNotCancelled(checkCancelled);
      const aadA = buildAadA(header.fixedF, header.publicP);
      try {
        masterKey = await aesGcmDecrypt(wrapKey, header.boxA, aadA);
      } catch (err) {
        if (err instanceof CryptoError && err.code === 'AUTH_TAG_MISMATCH') {
          throw new FormatError(
            'AUTH_OR_KEY_ERROR',
            'パスフレーズが違うか、保管庫の鍵情報を確認できません。'
          );
        }
        throw err;
      }

      if (masterKey.length !== AES_KEY_LENGTH) {
        throw new FormatError(
          'CORRUPT_VAULT',
          '保管庫の一部を確認できません。別のバックアップから復元してください。'
        );
      }

      const hkdfBaseKey = await importHkdfBaseKey(masterKey);
      zeroize(masterKey);
      masterKey = null;
      zeroize(wrapKey);
      wrapKey = null;

      assertNotCancelled(checkCancelled);

      // Decrypt and verify catalog + all notes
      let catalog;
      try {
        const catalogKey = await deriveCatalogKey(hkdfBaseKey, header.vaultId);
        const aadCat = buildAadCatalog(header.rawHeader);
        const catPlain = await aesGcmDecrypt(catalogKey, catalogBox, aadCat);
        try {
          catalog = decodeCatalog(catPlain);
        } finally {
          zeroize(catPlain);
        }
      } catch {
        throw new FormatError(
          'CORRUPT_VAULT',
          '保管庫の一部を確認できません。別のバックアップから復元してください。'
        );
      }

      if (snapshot.noteEntries.length !== catalog.count) {
        throw new FormatError(
          'CORRUPT_VAULT',
          '保管庫の一部を確認できません。別のバックアップから復元してください。'
        );
      }

      const notes = [];
      const storedNonceHexes = [
        nonceKeyString(header.boxA.subarray(0, GCM_NONCE_LENGTH)),
        nonceKeyString(catalogBox.subarray(0, GCM_NONCE_LENGTH))
      ];
      const total = catalog.count;

      for (let i = 0; i < total; i++) {
        assertNotCancelled(checkCancelled);
        const catEntry = catalog.entries[i];
        const dbEntry = snapshot.noteEntries[i];

        if (!constantTimeEqual(catEntry.noteId, dbEntry.noteId)) {
          throw new FormatError(
            'CORRUPT_VAULT',
            '保管庫の一部を確認できません。別のバックアップから復元してください。'
          );
        }

        let noteBox;
        try {
          noteBox = parseNoteRecord(dbEntry.recordBytes);
        } catch {
          throw new FormatError(
            'CORRUPT_VAULT',
            '保管庫の一部を確認できません。別のバックアップから復元してください。'
          );
        }

        const actualHash = await sha256(noteBox);
        if (!constantTimeEqual(actualHash, catEntry.boxSha256)) {
          throw new FormatError(
            'CORRUPT_VAULT',
            '保管庫の一部を確認できません。別のバックアップから復元してください。'
          );
        }

        let noteData;
        try {
          const noteKey = await deriveNoteKey(hkdfBaseKey, header.vaultId, catEntry.noteId);
          const aadNote = buildAadNote(header.fixedF, catEntry.noteId);
          const pt = await aesGcmDecrypt(noteKey, noteBox, aadNote);
          try {
            noteData = decodeNote(pt);
          } finally {
            zeroize(pt);
          }
        } catch {
          throw new FormatError(
            'CORRUPT_VAULT',
            '保管庫の一部を確認できません。別のバックアップから復元してください。'
          );
        }

        // Record stored note box nonce (B09) and immediately release ciphertext copy (C02)
        storedNonceHexes.push(nonceKeyString(noteBox.subarray(0, GCM_NONCE_LENGTH)));
        zeroize(noteBox);
        snapshot.noteEntries[i] = null;

        const idHex = bytesToHex(catEntry.noteId);
        notes.push({
          idHex,
          noteId: catEntry.noteId.slice(),
          createdAt: noteData.createdAt,
          updatedAt: noteData.updatedAt,
          ...layout(catEntry),
          title: noteData.title,
          body: noteData.body
        });

        if (typeof onProgress === 'function') {
          onProgress(i + 1, total);
        }
      }

      assertNotCancelled(checkCancelled);

      // Register all verified stored box nonces into working nonce set (B09)
      for (const hex of storedNonceHexes) {
        this._usedNonces.add(hex);
      }

      return {
        hkdfBaseKey,
        header,
        autoLockMinutes: catalog.autoLockMinutes,
        notes,
        activeBytes: snapshot.activeBytes.slice(),
        catalogEntries: catalog.entries
      };
    } finally {
      zeroize(passBytes);
      if (wrapKey) zeroize(wrapKey);
      if (masterKey) zeroize(masterKey);
    }
  }

  /**
   * Saves a new or existing note with explicit catalog update, round-trip check, and store readback.
   */
  async saveNote(sessionData, { noteId = null, title = '', body = '', checkCancelled = null }) {
    return this._serialize(async () => {
      assertNotCancelled(checkCancelled);
      const cleanTitle = String(title);
      const cleanBody = normalizeLineEndings(String(body));

      if (cleanTitle.length === 0 && cleanBody.length === 0) {
        throw new FormatError('EMPTY_NOTE', 'タイトルか本文を入力してください。');
      }

      const now = this._now();
      const isNew = noteId === null;
      let targetNoteId;
      let expectedNoteBytes;
      let createdAt;
      let updatedAt;

      if (isNew) {
        const existingIdSet = new Set(sessionData.catalogEntries.map((e) => bytesToHex(e.noteId)));
        // Pick a collision-free 16-byte random note ID
        for (let attempt = 0; attempt < 16; attempt++) {
          const candidate = randomBytes(NOTE_ID_LENGTH);
          if (!existingIdSet.has(bytesToHex(candidate))) {
            targetNoteId = candidate;
            break;
          }
        }
        if (!targetNoteId) {
          throw new FormatError('ID_COLLISION', 'メモ識別子の生成に失敗しました。');
        }
        expectedNoteBytes = null;
        createdAt = now;
        updatedAt = now;
      } else {
        targetNoteId = noteId.slice();
        const idHex = bytesToHex(targetNoteId);
        const existingNote = sessionData.notes.find((n) => n.idHex === idHex);
        const existingCatEntry = sessionData.catalogEntries.find(
          (e) => bytesToHex(e.noteId) === idHex
        );
        if (!existingNote || !existingCatEntry) {
          throw new StoreError('CONFLICT', '対象メモが見つかりません。開き直して確認してください。');
        }
        // Read only this single note's stored ciphertext and verify against catalog digest (C02)
        const storedRec = await this._store.readNoteRecord(targetNoteId);
        assertNotCancelled(checkCancelled);
        if (!storedRec) {
          throw new StoreError('CONFLICT', '対象メモの状態が変化しています。開き直して確認してください。');
        }
        let storedBox;
        try {
          storedBox = parseNoteRecord(storedRec);
        } catch {
          throw new StoreError('CONFLICT', '対象メモの状態が変化しています。開き直して確認してください。');
        }
        const storedHash = await sha256(storedBox);
        zeroize(storedBox);
        if (!constantTimeEqual(storedHash, existingCatEntry.boxSha256)) {
          throw new StoreError('CONFLICT', '対象メモの状態が変化しています。開き直して確認してください。');
        }
        expectedNoteBytes = storedRec;
        createdAt = existingNote.createdAt;
        // Design 4.3: Update updatedAt only when content actually changed
        const changed = existingNote.title !== cleanTitle || existingNote.body !== cleanBody;
        updatedAt = changed ? now : existingNote.updatedAt;
      }

      const notePlain = encodeNote({
        createdAt,
        updatedAt,
        title: cleanTitle,
        body: cleanBody
      });

      const noteKey = await deriveNoteKey(
        sessionData.hkdfBaseKey,
        sessionData.header.vaultId,
        targetNoteId
      );
      const aadNote = buildAadNote(sessionData.header.fixedF, targetNoteId);
      let noteBox;
      try {
        noteBox = await aesGcmEncrypt(noteKey, notePlain, aadNote, this._usedNonces);
      } finally {
        zeroize(notePlain);
      }
      assertNotCancelled(checkCancelled);

      // Pre-save decrypt round-trip check (N11: pre-commit classification)
      const verifyNotePt = await aesGcmDecrypt(noteKey, noteBox, aadNote);
      try {
        const decoded = decodeNote(verifyNotePt);
        if (
          decoded.title !== cleanTitle ||
          decoded.body !== cleanBody ||
          decoded.createdAt !== createdAt ||
          decoded.updatedAt !== updatedAt
        ) {
          throw new FormatError(
            'PRE_COMMIT_VERIFY_FAILED',
            '保存前の暗号化メモ検証に失敗しました。データは変更していません。'
          );
        }
      } finally {
        zeroize(verifyNotePt);
      }

      const newNoteRecordBytes = encodeNoteRecord(noteBox);
      const newBoxHash = await sha256(noteBox);
      zeroize(noteBox);

      // Build updated sorted catalog entries
      const targetHex = bytesToHex(targetNoteId);
      const position = layout(sessionData.notes.find(n => n.idHex === targetHex));
      const nextEntries = sessionData.catalogEntries
        .filter((e) => bytesToHex(e.noteId) !== targetHex)
        .map((e) => ({ ...layout(e), noteId: e.noteId.slice(), boxSha256: e.boxSha256.slice() }));
      nextEntries.push({ ...position, noteId: targetNoteId.slice(), boxSha256: newBoxHash });
      nextEntries.sort((a, b) => compareBytes(a.noteId, b.noteId));

      const catPlain = encodeCatalog({
        autoLockMinutes: sessionData.autoLockMinutes,
        entries: nextEntries
      });
      const catKey = await deriveCatalogKey(sessionData.hkdfBaseKey, sessionData.header.vaultId);
      const aadCat = buildAadCatalog(sessionData.header.rawHeader);
      let newCatalogBox;
      try {
        newCatalogBox = await aesGcmEncrypt(catKey, catPlain, aadCat, this._usedNonces);
      } finally {
        zeroize(catPlain);
      }
      assertNotCancelled(checkCancelled);

      // Verify catalog box round-trip (N11: pre-commit classification)
      const verifyCatPt = await aesGcmDecrypt(catKey, newCatalogBox, aadCat);
      try {
        const decodedCat = decodeCatalog(verifyCatPt);
        assertCatalogMatches(decodedCat.entries, nextEntries);
      } finally {
        zeroize(verifyCatPt);
      }

      const newActiveBytes = encodeVaultActiveRecord(sessionData.header.rawHeader, newCatalogBox);

      // Generation check immediately before persisting (B06, Q05)
      assertNotCancelled(checkCancelled);
      await this._store.putNoteAndActive({
        expectedActiveBytes: sessionData.activeBytes,
        newActiveBytes,
        noteId: targetNoteId,
        expectedNoteBytes,
        newNoteBytes: newNoteRecordBytes,
        checkCancelled
      });

      const savedNote = {
        ...position,
        idHex: targetHex,
        noteId: targetNoteId.slice(),
        createdAt,
        updatedAt,
        title: cleanTitle,
        body: cleanBody
      };

      const nextNotes = sessionData.notes.filter((n) => n.idHex !== targetHex);
      nextNotes.push(savedNote);

      return {
        savedNote,
        sessionData: {
          ...sessionData,
          activeBytes: newActiveBytes,
          notes: nextNotes,
          catalogEntries: nextEntries
        }
      };
    });
  }

  /**
   * Deletes an existing note and updates the catalog atomically with readback verification.
   */
  async deleteNote(sessionData, noteId, { checkCancelled = null } = {}) {
    return this._serialize(async () => {
      assertNotCancelled(checkCancelled);
      const targetHex = bytesToHex(noteId);
      const existingCatEntry = sessionData.catalogEntries.find(
        (e) => bytesToHex(e.noteId) === targetHex
      );
      if (!existingCatEntry) {
        throw new StoreError('CONFLICT', '削除対象のメモが見つかりません。');
      }

      const storedRec = await this._store.readNoteRecord(noteId);
      assertNotCancelled(checkCancelled);
      if (!storedRec) {
        throw new StoreError('CONFLICT', '削除対象メモの状態が変化しています。開き直して確認してください。');
      }
      let storedBox;
      try {
        storedBox = parseNoteRecord(storedRec);
      } catch {
        throw new StoreError('CONFLICT', '削除対象メモの状態が変化しています。開き直して確認してください。');
      }
      const storedHash = await sha256(storedBox);
      zeroize(storedBox);
      if (!constantTimeEqual(storedHash, existingCatEntry.boxSha256)) {
        throw new StoreError('CONFLICT', '削除対象メモの状態が変化しています。開き直して確認してください。');
      }
      const expectedNoteBytes = storedRec;

      const nextEntries = sessionData.catalogEntries
        .filter((e) => bytesToHex(e.noteId) !== targetHex)
        .map((e) => ({ ...layout(e), noteId: e.noteId.slice(), boxSha256: e.boxSha256.slice() }));

      const catPlain = encodeCatalog({
        autoLockMinutes: sessionData.autoLockMinutes,
        entries: nextEntries
      });
      const catKey = await deriveCatalogKey(sessionData.hkdfBaseKey, sessionData.header.vaultId);
      const aadCat = buildAadCatalog(sessionData.header.rawHeader);
      let newCatalogBox;
      try {
        newCatalogBox = await aesGcmEncrypt(catKey, catPlain, aadCat, this._usedNonces);
      } finally {
        zeroize(catPlain);
      }
      assertNotCancelled(checkCancelled);

      const verifyCatPt = await aesGcmDecrypt(catKey, newCatalogBox, aadCat);
      try {
        const decodedCat = decodeCatalog(verifyCatPt);
        assertCatalogMatches(decodedCat.entries, nextEntries);
      } finally {
        zeroize(verifyCatPt);
      }

      const newActiveBytes = encodeVaultActiveRecord(sessionData.header.rawHeader, newCatalogBox);

      assertNotCancelled(checkCancelled);
      await this._store.deleteNoteAndActive({
        expectedActiveBytes: sessionData.activeBytes,
        newActiveBytes,
        noteId: noteId.slice(),
        expectedNoteBytes,
        checkCancelled
      });

      const nextNotes = sessionData.notes.filter((n) => n.idHex !== targetHex);

      return {
        sessionData: {
          ...sessionData,
          activeBytes: newActiveBytes,
          notes: nextNotes,
          catalogEntries: nextEntries
        }
      };
    });
  }

  /**
   * Updates autoLockMinutes inside the encrypted catalog.
   */
  async updateAutoLockMinutes(sessionData, newMinutes, { checkCancelled = null } = {}) {
    return this._updateCatalog(sessionData, newMinutes, null, checkCancelled);
  }

  async organizeNote(sessionData, idHex, action, { checkCancelled = null } = {}) {
    const notes = organizeNotes(sessionData.notes, idHex, action);
    return this._updateCatalog(sessionData, sessionData.autoLockMinutes, notes, checkCancelled);
  }

  async _updateCatalog(sessionData, newMinutes, notes, checkCancelled) {
    return this._serialize(async () => {
      assertNotCancelled(checkCancelled);
      if (!isValidAutoLockMinutes(newMinutes)) {
        throw new FormatError('INVALID_AUTOLOCK', '自動ロック時間の指定が不正です。');
      }

      let entries = sessionData.catalogEntries;
      if (notes) {
        const byId = new Map(notes.map(n => [n.idHex, n]));
        entries = entries.map(e => {
          const note = byId.get(bytesToHex(e.noteId));
          if (!note) throw new StoreError('CONFLICT', 'メモ一覧を開き直してください。');
          return { ...e, ...layout(note) };
        });
      }
      const catPlain = encodeCatalog({ autoLockMinutes: newMinutes, entries });
      const catKey = await deriveCatalogKey(sessionData.hkdfBaseKey, sessionData.header.vaultId);
      const aadCat = buildAadCatalog(sessionData.header.rawHeader);
      let newCatalogBox;
      try {
        newCatalogBox = await aesGcmEncrypt(catKey, catPlain, aadCat, this._usedNonces);
      } finally {
        zeroize(catPlain);
      }
      assertNotCancelled(checkCancelled);

      const verifyCatPt = await aesGcmDecrypt(catKey, newCatalogBox, aadCat);
      try {
        const decoded = decodeCatalog(verifyCatPt);
        assertCatalogMatches(decoded.entries, entries);
        if (decoded.autoLockMinutes !== newMinutes) {
          throw new FormatError(
            'PRE_COMMIT_VERIFY_FAILED',
            '保存前の設定検証に失敗しました。データは変更していません。'
          );
        }
      } finally {
        zeroize(verifyCatPt);
      }

      const newActiveBytes = encodeVaultActiveRecord(sessionData.header.rawHeader, newCatalogBox);
      assertNotCancelled(checkCancelled);
      await this._store.updateActiveOnly({
        expectedActiveBytes: sessionData.activeBytes,
        newActiveBytes,
        checkCancelled
      });

      return {
        sessionData: {
          ...sessionData,
          notes: notes ?? sessionData.notes,
          catalogEntries: entries,
          autoLockMinutes: newMinutes,
          activeBytes: newActiveBytes
        }
      };
    });
  }

  /**
   * Changes Envelope A passphrase (Design 1.3 item 6):
   * Verifies current A & catalog, re-wraps same masterKey with new salt/nonce,
   * re-encrypts catalog with new H, verifies round-trip, persists atomically.
   * Caller should re-lock session after success.
   */
  async changePassphrase(
    sessionData,
    { currentPassphrase, newPassphrase, confirmNewPassphrase, checkCancelled = null }
  ) {
    return this._serialize(async () => {
      assertNotCancelled(checkCancelled);
      if (typeof currentPassphrase !== 'string' || currentPassphrase.length === 0) {
        throw new FormatError('EMPTY_PASSPHRASE', '現在のパスフレーズを入力してください。');
      }
      const check = validateNewPassphrase(newPassphrase, confirmNewPassphrase);
      if (!check.ok) {
        throw new FormatError('INVALID_PASSPHRASE', check.errors[0]);
      }

      const currentActive = await this._store.readActiveBytes();
      assertNotCancelled(checkCancelled);
      if (!currentActive || !constantTimeEqual(currentActive, sessionData.activeBytes)) {
        throw new StoreError(
          'CONFLICT',
          'ほかの画面または別操作で内容が更新されています。開き直して確認してください。'
        );
      }

      const { header: curHeader, catalogBox: curCatalogBox } = parseVaultActiveRecord(currentActive);
      const curPassBytes = encodeUtf8Strict(currentPassphrase);
      const newPassBytes = encodeUtf8Strict(newPassphrase);
      let curWrapKey = null;
      let masterKey = null;
      let newWrapKey = null;

      try {
        curWrapKey = await this._argon2.derive(curPassBytes, curHeader.kdf);
        assertNotCancelled(checkCancelled);
        const curAadA = buildAadA(curHeader.fixedF, curHeader.publicP);
        try {
          masterKey = await aesGcmDecrypt(curWrapKey, curHeader.boxA, curAadA);
        } catch (err) {
          if (err instanceof CryptoError && err.code === 'AUTH_TAG_MISMATCH') {
            throw new FormatError(
              'AUTH_OR_KEY_ERROR',
              '現在のパスフレーズが違うか、保管庫の鍵情報を確認できません。'
            );
          }
          throw err;
        }

        // Verify current catalog
        const hkdfBaseKey = await importHkdfBaseKey(masterKey);
        const curCatKey = await deriveCatalogKey(hkdfBaseKey, curHeader.vaultId);
        const curCatPlain = await aesGcmDecrypt(
          curCatKey,
          curCatalogBox,
          buildAadCatalog(curHeader.rawHeader)
        );
        const verifiedCatalog = decodeCatalog(curCatPlain);
        zeroize(curCatPlain);
        assertNotCancelled(checkCancelled);

        // Re-wrap same masterKey with new salt & nonce
        const newSalt = randomBytes(KDF_PARAMS.saltLength);
        const newKdf = {
          version: KDF_PARAMS.version,
          memoryKiB: KDF_PARAMS.memoryKiB,
          iterations: KDF_PARAMS.iterations,
          parallelism: KDF_PARAMS.parallelism,
          salt: newSalt
        };
        const newPublicP = encodePublicP(newKdf);
        const newAadA = buildAadA(curHeader.fixedF, newPublicP);
        newWrapKey = await this._argon2.derive(newPassBytes, newKdf);
        assertNotCancelled(checkCancelled);
        const newBoxA = await aesGcmEncrypt(newWrapKey, masterKey, newAadA, this._usedNonces);
        const { rawHeader: newRawHeader } = encodeHeaderH({
          kind: 'db',
          vaultId: curHeader.vaultId,
          salt: newSalt,
          boxA: newBoxA
        });

        // Re-encrypt catalog bound to newRawHeader
        const newCatPlain = encodeCatalog({
          autoLockMinutes: verifiedCatalog.autoLockMinutes,
          entries: verifiedCatalog.entries
        });
        const newCatalogBox = await aesGcmEncrypt(
          curCatKey,
          newCatPlain,
          buildAadCatalog(newRawHeader),
          this._usedNonces
        );
        zeroize(newCatPlain);

        // Self-verify new A + new catalog before persisting (N11: pre-commit classification)
        const reopenedMaster = await aesGcmDecrypt(newWrapKey, newBoxA, newAadA);
        try {
          if (!constantTimeEqual(reopenedMaster, masterKey)) {
            throw new FormatError(
              'PRE_COMMIT_VERIFY_FAILED',
              '保存前の新しい封筒検証に失敗しました。データは変更していません。'
            );
          }
          const verifyHkdf = await importHkdfBaseKey(reopenedMaster);
          const verifyCatKey = await deriveCatalogKey(verifyHkdf, curHeader.vaultId);
          const verifyCatPt = await aesGcmDecrypt(
            verifyCatKey,
            newCatalogBox,
            buildAadCatalog(newRawHeader)
          );
          try {
            assertCatalogMatches(decodeCatalog(verifyCatPt).entries, verifiedCatalog.entries);
          } finally {
            zeroize(verifyCatPt);
          }
        } finally {
          zeroize(reopenedMaster);
        }

        const newActiveBytes = encodeVaultActiveRecord(newRawHeader, newCatalogBox);
        assertNotCancelled(checkCancelled);
        await this._store.updateActiveOnly({
          expectedActiveBytes: sessionData.activeBytes,
          newActiveBytes,
          checkCancelled
        });

        return { ok: true };
      } finally {
        zeroize(curPassBytes);
        zeroize(newPassBytes);
        if (curWrapKey) zeroize(curWrapKey);
        if (masterKey) zeroize(masterKey);
        if (newWrapKey) zeroize(newWrapKey);
      }
    });
  }

  /**
   * Exports an encrypted .mymemo backup (Design 2.1, Override #4):
   * - Re-verifies current passphrase against terminal A & catalog
   * - Verifies all stored notes from the same snapshot
   * - Re-encrypts everything under a brand new backup vaultId, masterKey, salt, nonces
   * - Reads back & fully verifies the produced .mymemo bytes before returning
   */
  async exportBackup(
    sessionData,
    { currentPassphrase, nowDate = new Date(), checkCancelled = null, usedFilenames = null }
  ) {
    return this._serialize(async () => {
      assertNotCancelled(checkCancelled);
      if (typeof currentPassphrase !== 'string' || currentPassphrase.length === 0) {
        throw new FormatError('EMPTY_PASSPHRASE', '現在のパスフレーズを入力してください。');
      }

      const snapshot = await this._store.readSnapshot();
      assertNotCancelled(checkCancelled);
      if (!snapshot.activeBytes || !constantTimeEqual(snapshot.activeBytes, sessionData.activeBytes)) {
        throw new StoreError(
          'CONFLICT',
          '書き出し中に保管庫の状態が変化しました。開き直してから再試行してください。'
        );
      }

      const { header: termHeader, catalogBox: termCatalogBox } = parseVaultActiveRecord(
        snapshot.activeBytes
      );
      const passBytes = encodeUtf8Strict(currentPassphrase);
      let termWrapKey = null;
      let termMasterKey = null;
      let bkMasterKey = null;
      let bkWrapKey = null;

      try {
        // 1. Re-authenticate current passphrase against terminal A
        termWrapKey = await this._argon2.derive(passBytes, termHeader.kdf);
        assertNotCancelled(checkCancelled);
        const termAadA = buildAadA(termHeader.fixedF, termHeader.publicP);
        try {
          termMasterKey = await aesGcmDecrypt(termWrapKey, termHeader.boxA, termAadA);
        } catch (err) {
          if (err instanceof CryptoError && err.code === 'AUTH_TAG_MISMATCH') {
            throw new FormatError(
              'AUTH_OR_KEY_ERROR',
              'パスフレーズが違うか、保管庫の鍵情報を確認できません。'
            );
          }
          throw err;
        }

        // 2. Verify terminal catalog and all stored notes from this snapshot
        const termHkdf = await importHkdfBaseKey(termMasterKey);
        zeroize(termMasterKey);
        termMasterKey = null;
        zeroize(termWrapKey);
        termWrapKey = null;

        const termCatKey = await deriveCatalogKey(termHkdf, termHeader.vaultId);
        const termCatPt = await aesGcmDecrypt(
          termCatKey,
          termCatalogBox,
          buildAadCatalog(termHeader.rawHeader)
        );
        const termCatalog = decodeCatalog(termCatPt);
        zeroize(termCatPt);

        if (snapshot.noteEntries.length !== termCatalog.count) {
          throw new FormatError(
            'CORRUPT_VAULT',
            '保管庫の整合性を確認できないため書き出しを中止しました。'
          );
        }

        const verifiedNotes = [];
        for (let i = 0; i < termCatalog.count; i++) {
          assertNotCancelled(checkCancelled);
          const catEntry = termCatalog.entries[i];
          const dbEntry = snapshot.noteEntries[i];
          if (!constantTimeEqual(catEntry.noteId, dbEntry.noteId)) {
            throw new FormatError(
              'CORRUPT_VAULT',
              '保管庫の整合性を確認できないため書き出しを中止しました。'
            );
          }
          const noteBox = parseNoteRecord(dbEntry.recordBytes);
          const hash = await sha256(noteBox);
          if (!constantTimeEqual(hash, catEntry.boxSha256)) {
            throw new FormatError(
              'CORRUPT_VAULT',
              '保管庫の整合性を確認できないため書き出しを中止しました。'
            );
          }
          const noteKey = await deriveNoteKey(termHkdf, termHeader.vaultId, catEntry.noteId);
          const pt = await aesGcmDecrypt(
            noteKey,
            noteBox,
            buildAadNote(termHeader.fixedF, catEntry.noteId)
          );
          zeroize(noteBox);
          snapshot.noteEntries[i] = null;
          let noteObj;
          try {
            noteObj = decodeNote(pt);
          } finally {
            zeroize(pt);
          }
          verifiedNotes.push({
            noteId: catEntry.noteId.slice(),
            ...layout(catEntry),
            ...noteObj
          });
        }

        // 3. Generate brand new backup vaultId, masterKey, salt, envelope A
        assertNotCancelled(checkCancelled);
        const bkVaultId = randomBytes(VAULT_ID_LENGTH);
        bkMasterKey = randomBytes(AES_KEY_LENGTH);
        const bkSalt = randomBytes(KDF_PARAMS.saltLength);
        const bkKdf = {
          version: KDF_PARAMS.version,
          memoryKiB: KDF_PARAMS.memoryKiB,
          iterations: KDF_PARAMS.iterations,
          parallelism: KDF_PARAMS.parallelism,
          salt: bkSalt
        };
        const bkFixedF = encodeFixedF('backup', bkVaultId);
        const bkPublicP = encodePublicP(bkKdf);
        const bkAadA = buildAadA(bkFixedF, bkPublicP);

        bkWrapKey = await this._argon2.derive(passBytes, bkKdf);
        assertNotCancelled(checkCancelled);
        const bkBoxA = await aesGcmEncrypt(bkWrapKey, bkMasterKey, bkAadA, this._usedNonces);
        const { rawHeader: bkRawHeader } = encodeHeaderH({
          kind: 'backup',
          vaultId: bkVaultId,
          salt: bkSalt,
          boxA: bkBoxA
        });

        const bkHkdf = await importHkdfBaseKey(bkMasterKey);
        zeroize(bkMasterKey);
        bkMasterKey = null;
        zeroize(bkWrapKey);
        bkWrapKey = null;

        // 4. Re-encrypt all notes in catalog order (already strictly ascending by noteId)
        const bkNoteRecords = [];
        const bkCatalogEntries = [];

        for (const n of verifiedNotes) {
          assertNotCancelled(checkCancelled);
          const notePt = encodeNote(n);
          const bkNoteKey = await deriveNoteKey(bkHkdf, bkVaultId, n.noteId);
          const bkAadNote = buildAadNote(bkFixedF, n.noteId);
          let bkNoteBox;
          try {
            bkNoteBox = await aesGcmEncrypt(bkNoteKey, notePt, bkAadNote, this._usedNonces);
          } finally {
            zeroize(notePt);
          }
          const bkBoxSha = await sha256(bkNoteBox);
          bkNoteRecords.push({ noteId: n.noteId, noteBox: bkNoteBox });
          bkCatalogEntries.push({ ...layout(n), noteId: n.noteId, boxSha256: bkBoxSha });
        }

        const bkCatPlain = encodeCatalog({
          autoLockMinutes: termCatalog.autoLockMinutes,
          entries: bkCatalogEntries
        });
        const bkCatKey = await deriveCatalogKey(bkHkdf, bkVaultId);
        let bkCatalogBox;
        try {
          bkCatalogBox = await aesGcmEncrypt(
            bkCatKey,
            bkCatPlain,
            buildAadCatalog(bkRawHeader),
            this._usedNonces
          );
        } finally {
          zeroize(bkCatPlain);
        }

        const backupBytes = await packBackupBytes({
          rawHeader: bkRawHeader,
          catalogBox: bkCatalogBox,
          noteRecords: bkNoteRecords
        });
        assertNotCancelled(checkCancelled);

        // 5. Read back & fully verify the generated .mymemo bytes (Design 2.1)
        const verified = await this.verifyBackupBytes(backupBytes, currentPassphrase, {
          checkCancelled
        });
        assertNotCancelled(checkCancelled);
        if (
          verified.autoLockMinutes !== termCatalog.autoLockMinutes ||
          verified.notes.length !== verifiedNotes.length
        ) {
          throw new FormatError('PRE_COMMIT_VERIFY_FAILED', '書き出しファイルの照合に失敗しました。');
        }
        for (let i = 0; i < verifiedNotes.length; i++) {
          const a = verifiedNotes[i];
          const b = verified.notes[i];
          if (
            !constantTimeEqual(a.noteId, b.noteId) ||
            a.createdAt !== b.createdAt ||
            a.updatedAt !== b.updatedAt ||
            !sameLayout(a, b) ||
            a.title !== b.title ||
            a.body !== b.body
          ) {
            throw new FormatError('PRE_COMMIT_VERIFY_FAILED', '書き出しメモの照合に失敗しました。');
          }
        }

        // 6. Ensure terminal DB did not change mid-export
        const latestActive = await this._store.readActiveBytes();
        assertNotCancelled(checkCancelled);
        if (!latestActive || !constantTimeEqual(latestActive, sessionData.activeBytes)) {
          throw new StoreError(
            'CONFLICT',
            '書き出し中に保管庫が更新されました。もう一度書き出してください。'
          );
        }

        let filename = generateBackupFilename(nowDate, randomBytes(4));
        if (usedFilenames instanceof Set) {
          for (let attempt = 0; attempt < 8 && usedFilenames.has(filename); attempt++) {
            filename = generateBackupFilename(nowDate, randomBytes(4));
          }
          usedFilenames.add(filename);
        }

        return {
          bytes: backupBytes,
          filename,
          noteCount: verifiedNotes.length,
          autoLockMinutes: termCatalog.autoLockMinutes
        };
      } finally {
        zeroize(passBytes);
        if (termWrapKey) zeroize(termWrapKey);
        if (termMasterKey) zeroize(termMasterKey);
        if (bkMasterKey) zeroize(bkMasterKey);
        if (bkWrapKey) zeroize(bkWrapKey);
      }
    });
  }

  /**
   * Stages 1 & 2 of backup inspection (structure + ascending IDs + trailing SHA-256).
   * Does NOT run Argon2id.
   */
  async inspectBackupFile(fileBytes, { checkCancelled = null } = {}) {
    assertNotCancelled(checkCancelled);
    const structure = inspectBackupStructure(fileBytes);
    await verifyBackupTrailerChecksum(structure);
    assertNotCancelled(checkCancelled);
    return {
      structure,
      declaredCount: structure.declaredCount
    };
  }

  /**
   * Full 4-stage backup verification (Design 2.1):
   *  Stage 1: Structure, magic, version, KDF params, hasB=0, ascending non-duplicate IDs, exact bounds
   *  Stage 2: Trailing SHA-256 checksum
   *  Stage 3: Argon2id + Envelope A GCM tag (AUTH_OR_KEY_ERROR on mismatch)
   *  Stage 4: Catalog tag/structure + every note ID, SHA-256, GCM tag, UTF-8, timestamps (CONTENT_TAMPERED on failure)
   */
  async verifyBackupBytes(fileBytes, passphrase, { checkCancelled = null } = {}) {
    assertNotCancelled(checkCancelled);
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
      throw new FormatError('EMPTY_PASSPHRASE', 'パスフレーズを入力してください。');
    }

    // Stage 1 & 2
    const structure = inspectBackupStructure(fileBytes);
    await verifyBackupTrailerChecksum(structure);
    assertNotCancelled(checkCancelled);

    // Stage 3: Envelope A
    const passBytes = encodeUtf8Strict(passphrase);
    let wrapKey = null;
    let masterKey = null;

    try {
      wrapKey = await this._argon2.derive(passBytes, structure.header.kdf);
      assertNotCancelled(checkCancelled);
      const aadA = buildAadA(structure.header.fixedF, structure.header.publicP);
      try {
        masterKey = await aesGcmDecrypt(wrapKey, structure.header.boxA, aadA);
      } catch (err) {
        if (err instanceof CryptoError && err.code === 'AUTH_TAG_MISMATCH') {
          throw new FormatError(
            'AUTH_OR_KEY_ERROR',
            'パスフレーズが違うか、ファイルの鍵情報が壊れています。'
          );
        }
        throw err;
      }

      if (masterKey.length !== AES_KEY_LENGTH) {
        throw new FormatError(
          'CONTENT_TAMPERED',
          '内容の破損または改ざんを検出しました。取り込みを中止しました。'
        );
      }

      const hkdf = await importHkdfBaseKey(masterKey);
      zeroize(masterKey);
      masterKey = null;
      zeroize(wrapKey);
      wrapKey = null;

      assertNotCancelled(checkCancelled);

      // Stage 4: Catalog & all notes
      let catalog;
      try {
        const catKey = await deriveCatalogKey(hkdf, structure.header.vaultId);
        const catPt = await aesGcmDecrypt(
          catKey,
          structure.catalogBox,
          buildAadCatalog(structure.header.rawHeader)
        );
        try {
          catalog = decodeCatalog(catPt);
        } finally {
          zeroize(catPt);
        }
      } catch {
        throw new FormatError(
          'CONTENT_TAMPERED',
          '内容の破損または改ざんを検出しました。取り込みを中止しました。'
        );
      }

      if (catalog.count !== structure.noteRecords.length) {
        throw new FormatError(
          'CONTENT_TAMPERED',
          '内容の破損または改ざんを検出しました。取り込みを中止しました。'
        );
      }

      const notes = [];
      for (let i = 0; i < catalog.count; i++) {
        assertNotCancelled(checkCancelled);
        const catEntry = catalog.entries[i];
        const fileRec = structure.noteRecords[i];

        if (!constantTimeEqual(catEntry.noteId, fileRec.noteId)) {
          throw new FormatError(
            'CONTENT_TAMPERED',
            '内容の破損または改ざんを検出しました。取り込みを中止しました。'
          );
        }

        const actualHash = await sha256(fileRec.noteBox);
        if (!constantTimeEqual(actualHash, catEntry.boxSha256)) {
          throw new FormatError(
            'CONTENT_TAMPERED',
            '内容の破損または改ざんを検出しました。取り込みを中止しました。'
          );
        }

        let noteData;
        try {
          const noteKey = await deriveNoteKey(hkdf, structure.header.vaultId, catEntry.noteId);
          const notePt = await aesGcmDecrypt(
            noteKey,
            fileRec.noteBox,
            buildAadNote(structure.header.fixedF, catEntry.noteId)
          );
          try {
            noteData = decodeNote(notePt);
          } finally {
            zeroize(notePt);
          }
        } catch {
          throw new FormatError(
            'CONTENT_TAMPERED',
            '内容の破損または改ざんを検出しました。取り込みを中止しました。'
          );
        }

        notes.push({
          idHex: bytesToHex(catEntry.noteId),
          noteId: catEntry.noteId.slice(),
          boxSha256: catEntry.boxSha256.slice(),
          createdAt: noteData.createdAt,
          updatedAt: noteData.updatedAt,
          ...layout(catEntry),
          title: noteData.title,
          body: noteData.body
        });
      }

      assertNotCancelled(checkCancelled);
      return {
        autoLockMinutes: catalog.autoLockMinutes,
        notes,
        count: notes.length,
        entries: catalog.entries.map((e) => ({
          idHex: bytesToHex(e.noteId),
          noteId: e.noteId.slice(),
          boxSha256: e.boxSha256.slice()
        }))
      };
    } finally {
      zeroize(passBytes);
      if (wrapKey) zeroize(wrapKey);
      if (masterKey) zeroize(masterKey);
    }
  }

  /**
   * Commits a verified backup into the terminal store with brand-new terminal vaultId,
   * masterKey, salt, nonces, immutable snapshot lock-in (A01), pre-write generation check (B06),
   * pre-write self-verification, atomic replacement (incl. auth-state reset B04), and post-tx readback.
   */
  async commitRestore({
    verifiedBackup = null,
    approvedSnapshot = null,
    passphrase,
    expectedSnapshot,
    checkCancelled = null
  }) {
    // Capture immutable target snapshot synchronously BEFORE queuing or awaiting anything (A01)
    const targetSnapshot = approvedSnapshot
      ? approvedSnapshot
      : createApprovedRestoreSnapshot(verifiedBackup);

    if (
      !targetSnapshot ||
      !Array.isArray(targetSnapshot.notes) ||
      !Array.isArray(targetSnapshot.entries) ||
      targetSnapshot.notes.length !== targetSnapshot.count ||
      targetSnapshot.entries.length !== targetSnapshot.count
    ) {
      throw new FormatError('RESTORE_SNAPSHOT_MISMATCH', '復元対象スナップショットが不正です。');
    }

    return this._serialize(async () => {
      assertNotCancelled(checkCancelled);

      const passBytes = encodeUtf8Strict(passphrase);
      const newVaultId = randomBytes(VAULT_ID_LENGTH);
      const newMasterKey = randomBytes(AES_KEY_LENGTH);
      const newSalt = randomBytes(KDF_PARAMS.saltLength);
      let newWrapKey = null;

      try {
        const kdf = {
          version: KDF_PARAMS.version,
          memoryKiB: KDF_PARAMS.memoryKiB,
          iterations: KDF_PARAMS.iterations,
          parallelism: KDF_PARAMS.parallelism,
          salt: newSalt
        };
        const fixedF = encodeFixedF('db', newVaultId);
        const publicP = encodePublicP(kdf);
        const aadA = buildAadA(fixedF, publicP);

        newWrapKey = await this._argon2.derive(passBytes, kdf);
        assertNotCancelled(checkCancelled);

        const boxA = await aesGcmEncrypt(newWrapKey, newMasterKey, aadA, this._usedNonces);
        const { rawHeader } = encodeHeaderH({
          kind: 'db',
          vaultId: newVaultId,
          salt: newSalt,
          boxA
        });

        const hkdfBaseKey = await importHkdfBaseKey(newMasterKey);

        // Use ONLY the immutable snapshot (already sorted strictly ascending by noteId)
        const sortedNotes = targetSnapshot.notes;

        const newNoteRecords = [];
        const newCatalogEntries = [];

        for (const n of sortedNotes) {
          assertNotCancelled(checkCancelled);
          const notePt = encodeNote(n);
          const noteKey = await deriveNoteKey(hkdfBaseKey, newVaultId, n.noteId);
          const aadNote = buildAadNote(fixedF, n.noteId);
          let noteBox;
          try {
            noteBox = await aesGcmEncrypt(noteKey, notePt, aadNote, this._usedNonces);
          } finally {
            zeroize(notePt);
          }
          const boxSha = await sha256(noteBox);
          const recordBytes = encodeNoteRecord(noteBox);
          newNoteRecords.push({ noteId: n.noteId.slice(), recordBytes, noteBox });
          newCatalogEntries.push({ ...layout(n), noteId: n.noteId.slice(), boxSha256: boxSha });
        }

        const catPlain = encodeCatalog({
          autoLockMinutes: targetSnapshot.autoLockMinutes,
          entries: newCatalogEntries
        });
        const catKey = await deriveCatalogKey(hkdfBaseKey, newVaultId);
        const aadCat = buildAadCatalog(rawHeader);
        let newCatalogBox;
        try {
          newCatalogBox = await aesGcmEncrypt(catKey, catPlain, aadCat, this._usedNonces);
        } finally {
          zeroize(catPlain);
        }

        assertNotCancelled(checkCancelled);

        // Pre-write self-verification from new Envelope A (Design 2.2 item 4, N10 & N11)
        const checkMaster = await aesGcmDecrypt(newWrapKey, boxA, aadA);
        try {
          if (!constantTimeEqual(checkMaster, newMasterKey)) {
            throw new FormatError(
              'PRE_COMMIT_VERIFY_FAILED',
              '保存前の復元用封筒検証に失敗しました。既存データは変更していません。'
            );
          }
          const checkHkdf = await importHkdfBaseKey(checkMaster);
          const checkCatKey = await deriveCatalogKey(checkHkdf, newVaultId);
          const checkCatPt = await aesGcmDecrypt(checkCatKey, newCatalogBox, aadCat);
          const checkCat = decodeCatalog(checkCatPt);
          zeroize(checkCatPt);
          if (
            checkCat.autoLockMinutes !== targetSnapshot.autoLockMinutes ||
            checkCat.count !== targetSnapshot.count
          ) {
            throw new FormatError(
              'PRE_COMMIT_VERIFY_FAILED',
              '保存前の復元用目録検証に失敗しました。既存データは変更していません。'
            );
          }
          for (let i = 0; i < sortedNotes.length; i++) {
            assertNotCancelled(checkCancelled);
            const approvedNote = sortedNotes[i];
            const approvedId = approvedNote.noteId;
            if (
              !sameLayout(checkCat.entries[i], approvedNote) ||
              !constantTimeEqual(checkCat.entries[i].noteId, approvedId) ||
              !constantTimeEqual(checkCat.entries[i].boxSha256, newCatalogEntries[i].boxSha256)
            ) {
              throw new FormatError(
                'PRE_COMMIT_VERIFY_FAILED',
                '保存前の復元用目録照合に失敗しました。既存データは変更していません。'
              );
            }
            const actualNewBoxSha = await sha256(newNoteRecords[i].noteBox);
            if (!constantTimeEqual(actualNewBoxSha, checkCat.entries[i].boxSha256)) {
              throw new FormatError(
                'PRE_COMMIT_VERIFY_FAILED',
                '保存前の復元ダイジェスト照合に失敗しました。既存データは変更していません。'
              );
            }
            const nk = await deriveNoteKey(checkHkdf, newVaultId, approvedId);
            const pt = await aesGcmDecrypt(
              nk,
              newNoteRecords[i].noteBox,
              buildAadNote(fixedF, approvedId)
            );
            let dec;
            try {
              dec = decodeNote(pt);
            } finally {
              zeroize(pt);
            }
            if (
              dec.title !== approvedNote.title ||
              dec.body !== approvedNote.body ||
              dec.createdAt !== approvedNote.createdAt ||
              dec.updatedAt !== approvedNote.updatedAt
            ) {
              throw new FormatError(
                'PRE_COMMIT_VERIFY_FAILED',
                '保存前の復元メモ照合に失敗しました。既存データは変更していません。'
              );
            }
          }
        } finally {
          zeroize(checkMaster);
        }

        // Strict pre-commit check: newly built records & catalog match approved immutable snapshot (A01, N10)
        if (
          newNoteRecords.length !== targetSnapshot.count ||
          newCatalogEntries.length !== targetSnapshot.count ||
          targetSnapshot.entries.length !== targetSnapshot.count
        ) {
          throw new FormatError(
            'RESTORE_SNAPSHOT_MISMATCH',
            '確認済みの復元件数と一致しないため置換を中止しました。'
          );
        }
        for (let i = 0; i < targetSnapshot.count; i++) {
          const expectedEntry = targetSnapshot.entries[i];
          const expectedId = expectedEntry.noteId;
          if (
            !constantTimeEqual(newNoteRecords[i].noteId, expectedId) ||
            !constantTimeEqual(newCatalogEntries[i].noteId, expectedId) ||
            bytesToHex(newNoteRecords[i].noteId) !== expectedEntry.idHex
          ) {
            throw new FormatError(
              'RESTORE_SNAPSHOT_MISMATCH',
              '確認済みの復元対象IDと一致しないため置換を中止しました。'
            );
          }
        }

        // Release temporary noteBox copies after pre-write check
        for (const r of newNoteRecords) {
          zeroize(r.noteBox);
        }

        const newActiveBytes = encodeVaultActiveRecord(rawHeader, newCatalogBox);

        // Generation check immediately BEFORE storage replacement (A01, B06, Q05)
        assertNotCancelled(checkCancelled);

        // Atomic replacement in DB (preserves old state on any failure; resets control.attempts for B04;
        // checks cancellation inside store before clear & commit for Q05)
        await this._store.replaceVaultAll({
          expectedActiveBytes: expectedSnapshot ? expectedSnapshot.activeBytes : null,
          expectedNoteEntries: expectedSnapshot ? expectedSnapshot.noteEntries : null,
          newActiveBytes,
          newNoteRecords: newNoteRecords.map((r) => ({
            noteId: r.noteId,
            recordBytes: r.recordBytes
          })),
          checkCancelled
        });

        const parsed = parseVaultActiveRecord(newActiveBytes);
        return {
          hkdfBaseKey,
          header: parsed.header,
          autoLockMinutes: targetSnapshot.autoLockMinutes,
          notes: sortedNotes.map((n) => ({
            idHex: bytesToHex(n.noteId),
            noteId: n.noteId.slice(),
            createdAt: n.createdAt,
            updatedAt: n.updatedAt,
            ...layout(n),
            title: n.title,
            body: n.body
          })),
          activeBytes: newActiveBytes,
          catalogEntries: newCatalogEntries
        };
      } finally {
        zeroize(passBytes);
        zeroize(newMasterKey);
        if (newWrapKey) zeroize(newWrapKey);
      }
    });
  }

  async wipeAll({
    onStorageCleared = null,
    checkCancelled = null,
    beforeClear = null,
    expectedLeaseOwnerId = null
  } = {}) {
    return this._serialize(async () => {
      assertNotCancelled(checkCancelled);
      const runBeforeClear = async () => {
        assertNotCancelled(checkCancelled);
        if (typeof beforeClear === 'function') {
          await beforeClear();
        }
      };
      await runBeforeClear();
      this._usedNonces.clear();
      await this._store.wipeAllAndVerify({
        onStorageCleared,
        beforeClear: runBeforeClear,
        expectedLeaseOwnerId,
        nowMs: this._now()
      });
    });
  }
}
