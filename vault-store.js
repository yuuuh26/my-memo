/**
 * My Memo v1.0.5 — Storage Persistence Layer
 * Implements Design Chapter 3:
 * - IndexedDB (`my-memo`, schema v1) with stores `vault`, `notes`, `control`
 * - Atomic baseline conflict check + in-transaction readback + separate post-tx readback
 * - Storage Persist request & state reporting (Design 3.4)
 * - In-memory `MemoryVaultStore` sharing the exact interface for Node automated tests
 */

import { constantTimeEqual } from './core-crypto.js';
import { bytesToHex, compareBytes, hexToBytes } from './core-format.js';

export const DB_NAME = 'my-memo';
export const DB_VERSION = 1;
export const STORE_VAULT = 'vault';
export const STORE_NOTES = 'notes';
export const STORE_CONTROL = 'control';

export const KEY_ACTIVE = 'active';
export const KEY_ATTEMPTS = 'attempts';
export const KEY_PERSIST = 'persist';
export const KEY_LEASE = 'session_lease';

// Tracks stores where navigator.storage.persist() was executed in this session
// but writing KEY_PERSIST failed, so status does not regress to 'unrequested' (N09, C01).
// IndexedDbVaultStore is tracked strictly by dbName (F04: no stale per-object WeakSet entry
// surviving a wipe of the same DB name); MemoryVaultStore uses per-instance WeakSet isolation.
// Stored on a Symbol.for slot on globalThis so separate module instances in the same realm
// share per-DB-name wipe epochs and write-failure flags (Q07 / F04).
const SHARED_VAULT_STORE_STATE_KEY = Symbol.for('my-memo.vault-store.shared-state.v1');
function getSharedVaultStoreState() {
  let state = globalThis[SHARED_VAULT_STORE_STATE_KEY];
  if (!state || typeof state !== 'object') {
    state = {
      persistAttemptWriteFailedMemoryStores: new WeakSet(),
      persistAttemptWriteFailedDbNames: new Set(),
      idbWipeEpochsByName: new Map()
    };
    try {
      globalThis[SHARED_VAULT_STORE_STATE_KEY] = state;
    } catch {
      // Fallback to module-local state if globalThis is non-extensible
    }
  }
  return state;
}

const sharedVaultStoreState = getSharedVaultStoreState();
const persistAttemptWriteFailedMemoryStores =
  sharedVaultStoreState.persistAttemptWriteFailedMemoryStores;
const persistAttemptWriteFailedDbNames =
  sharedVaultStoreState.persistAttemptWriteFailedDbNames;
// Tracks wipe generation per IndexedDB name within the same runtime as defense-in-depth (Q07).
const idbWipeEpochsByName = sharedVaultStoreState.idbWipeEpochsByName;

function getIdbSharedWipeEpoch(dbName) {
  return idbWipeEpochsByName.get(dbName) || 0;
}

function bumpIdbSharedWipeEpoch(dbName) {
  const next = getIdbSharedWipeEpoch(dbName) + 1;
  idbWipeEpochsByName.set(dbName, next);
  return next;
}

function isNamedIdbStore(store) {
  return Boolean(store && typeof store._dbName === 'string' && store._dbName.length > 0);
}

function markPersistWriteFailed(store) {
  if (!store) return;
  if (isNamedIdbStore(store)) {
    persistAttemptWriteFailedDbNames.add(store._dbName);
    return;
  }
  persistAttemptWriteFailedMemoryStores.add(store);
}

function clearPersistWriteFailed(store) {
  if (!store) return;
  if (isNamedIdbStore(store)) {
    persistAttemptWriteFailedDbNames.delete(store._dbName);
    return;
  }
  persistAttemptWriteFailedMemoryStores.delete(store);
}

function hasPersistWriteFailed(store) {
  if (!store) return false;
  if (isNamedIdbStore(store)) {
    return persistAttemptWriteFailedDbNames.has(store._dbName);
  }
  return persistAttemptWriteFailedMemoryStores.has(store);
}

function checkStoreCancelled(checkCancelled, tx = null, txDone = null) {
  if (typeof checkCancelled !== 'function') return;
  try {
    checkCancelled();
  } catch (err) {
    if (tx) {
      if (txDone && typeof txDone.catch === 'function') {
        txDone.catch(() => {});
      }
      try {
        tx.abort();
      } catch {
        // ignore if transaction already finished or aborted
      }
    }
    throw err;
  }
}

export class StoreError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StoreError';
    this.code = code;
  }
}

export function createDefaultAttempts() {
  return {
    a: { failures: 0, retryAfterMs: 0, inProgress: false },
    restoreA: { failures: 0, retryAfterMs: 0, inProgress: false }
  };
}

function cloneAttempts(rec) {
  const base = createDefaultAttempts();
  if (!rec || typeof rec !== 'object') return base;
  for (const key of ['a', 'restoreA']) {
    if (rec[key] && typeof rec[key] === 'object') {
      base[key] = {
        failures: Number.isInteger(rec[key].failures) && rec[key].failures >= 0 ? rec[key].failures : 0,
        retryAfterMs: Number.isFinite(rec[key].retryAfterMs) && rec[key].retryAfterMs >= 0 ? rec[key].retryAfterMs : 0,
        inProgress: Boolean(rec[key].inProgress)
      };
    }
  }
  return base;
}

function toUint8Array(val) {
  if (val == null) return null;
  if (val instanceof Uint8Array) return val.slice();
  if (val instanceof ArrayBuffer) return new Uint8Array(val).slice();
  if (ArrayBuffer.isView(val)) {
    return new Uint8Array(val.buffer, val.byteOffset, val.byteLength).slice();
  }
  return null;
}

function bytesEqualOrBothNull(a, b) {
  if (a === null && b === null) return true;
  if (a === null || b === null) return false;
  return constantTimeEqual(a, b);
}

function isQuotaError(err) {
  if (!err) return false;
  const name = err.name || '';
  const msg = err.message || '';
  return name === 'QuotaExceededError' || /quota/i.test(name) || /quota/i.test(msg);
}

function wrapDbError(err, fallbackMsg = 'データベース操作に失敗しました。') {
  if (err instanceof StoreError) return err;
  if (err && err.code === 'CANCELLED') return err;
  if (isQuotaError(err)) {
    return new StoreError(
      'QUOTA_EXCEEDED',
      '空き容量が足りず保存できません。空きを増やして再試行してください。'
    );
  }
  return new StoreError('DB_ERROR', fallbackMsg);
}

function idbReq(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('IDBRequest failed'));
  });
}

function idbTxDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error('IDBTransaction error'));
    tx.onabort = () => reject(tx.error || new Error('IDBTransaction aborted'));
  });
}

function readAllNotesFromStore(notesStore) {
  return new Promise((resolve, reject) => {
    const entries = [];
    const req = notesStore.openCursor();
    req.onsuccess = (event) => {
      const cursor = event.target.result;
      if (!cursor) {
        entries.sort((x, y) => compareBytes(x.noteId, y.noteId));
        resolve(entries);
        return;
      }
      const noteId = toUint8Array(cursor.key);
      const recordBytes = toUint8Array(cursor.value);
      if (!noteId || !recordBytes) {
        reject(new StoreError('DB_ERROR', '保存データの型が想定と一致しません。'));
        return;
      }
      entries.push({ noteId, recordBytes });
      cursor.continue();
    };
    req.onerror = () => reject(req.error || new Error('Cursor failed'));
  });
}

/**
 * Browser IndexedDB implementation (`my-memo`, schema v1).
 */
export class IndexedDbVaultStore {
  constructor(dbName = DB_NAME) {
    this._dbName = dbName;
    this._db = null;
    this._wipeEpoch = getIdbSharedWipeEpoch(dbName);
  }

  getWipeEpoch() {
    const shared = getIdbSharedWipeEpoch(this._dbName);
    if (shared > this._wipeEpoch) {
      this._wipeEpoch = shared;
    }
    return this._wipeEpoch;
  }

  noteExternalWipe() {
    const next = Math.max(this.getWipeEpoch() + 1, bumpIdbSharedWipeEpoch(this._dbName));
    this._wipeEpoch = next;
    idbWipeEpochsByName.set(this._dbName, next);
    clearPersistWriteFailed(this);
  }

  async open() {
    if (this._db) return this._db;
    if (typeof indexedDB === 'undefined') {
      throw new StoreError('DB_ERROR', 'この環境ではIndexedDBを利用できません。');
    }

    const db = await new Promise((resolve, reject) => {
      let req;
      try {
        req = indexedDB.open(this._dbName, DB_VERSION);
      } catch (err) {
        reject(wrapDbError(err, 'データベースを開けません。'));
        return;
      }

      req.onupgradeneeded = (event) => {
        const upgradeDb = event.target.result;
        if (!upgradeDb.objectStoreNames.contains(STORE_VAULT)) {
          upgradeDb.createObjectStore(STORE_VAULT);
        }
        if (!upgradeDb.objectStoreNames.contains(STORE_NOTES)) {
          upgradeDb.createObjectStore(STORE_NOTES);
        }
        if (!upgradeDb.objectStoreNames.contains(STORE_CONTROL)) {
          upgradeDb.createObjectStore(STORE_CONTROL);
        }
      };

      req.onblocked = () => {
        reject(
          new StoreError(
            'CONFLICT',
            'ほかの画面でデータベースを使用中です。そちらを閉じて再試行してください。'
          )
        );
      };

      req.onerror = () => {
        reject(wrapDbError(req.error, 'データベースを開けません。'));
      };

      req.onsuccess = () => {
        resolve(req.result);
      };
    });

    // Validate exact schema store set
    const names = Array.from(db.objectStoreNames).sort();
    const expected = [STORE_CONTROL, STORE_NOTES, STORE_VAULT];
    if (names.length !== expected.length || names.some((n, i) => n !== expected[i])) {
      db.close();
      throw new StoreError(
        'SCHEMA_ERROR',
        'データベースの構成が想定と一致しません。データは変更していません。'
      );
    }

    db.onversionchange = () => {
      db.close();
      if (this._db === db) this._db = null;
    };

    this._db = db;
    return db;
  }

  close() {
    if (this._db) {
      try {
        this._db.close();
      } catch {
        // ignore
      }
      this._db = null;
    }
  }

  async readSnapshot() {
    const db = await this.open();
    try {
      const tx = db.transaction([STORE_VAULT, STORE_NOTES], 'readonly');
      const vaultStore = tx.objectStore(STORE_VAULT);
      const notesStore = tx.objectStore(STORE_NOTES);

      const [rawActive, noteEntries] = await Promise.all([
        idbReq(vaultStore.get(KEY_ACTIVE)),
        readAllNotesFromStore(notesStore)
      ]);
      await idbTxDone(tx);

      const activeBytes = rawActive === undefined ? null : toUint8Array(rawActive);
      if (rawActive !== undefined && !activeBytes) {
        throw new StoreError('DB_ERROR', '保管庫ヘッダーのデータ型が不正です。');
      }
      return { activeBytes, noteEntries };
    } catch (err) {
      throw wrapDbError(err, '保管庫の読み込みに失敗しました。');
    }
  }

  async readActiveBytes() {
    const db = await this.open();
    try {
      const tx = db.transaction([STORE_VAULT], 'readonly');
      const raw = await idbReq(tx.objectStore(STORE_VAULT).get(KEY_ACTIVE));
      await idbTxDone(tx);
      if (raw === undefined) return null;
      const bytes = toUint8Array(raw);
      if (!bytes) throw new StoreError('DB_ERROR', '保管庫データの型が不正です。');
      return bytes;
    } catch (err) {
      throw wrapDbError(err, '保管庫の確認に失敗しました。');
    }
  }

  async readNoteRecord(noteId) {
    const db = await this.open();
    const noteIdCopy = noteId.slice();
    try {
      const tx = db.transaction([STORE_NOTES], 'readonly');
      const raw = await idbReq(tx.objectStore(STORE_NOTES).get(noteIdCopy));
      await idbTxDone(tx);
      if (raw === undefined) return null;
      const bytes = toUint8Array(raw);
      if (!bytes) throw new StoreError('DB_ERROR', '保存データの型が想定と一致しません。');
      return bytes;
    } catch (err) {
      throw wrapDbError(err, '対象メモの読み込みに失敗しました。');
    }
  }

  async createVault({ activeBytes, checkCancelled = null }) {
    checkStoreCancelled(checkCancelled);
    const db = await this.open();
    checkStoreCancelled(checkCancelled);
    const copy = activeBytes.slice();

    // 1. Atomic write + in-tx readback
    try {
      const tx = db.transaction([STORE_VAULT, STORE_NOTES], 'readwrite');
      const done = idbTxDone(tx);
      const vaultStore = tx.objectStore(STORE_VAULT);
      const notesStore = tx.objectStore(STORE_NOTES);

      const existingActive = await idbReq(vaultStore.get(KEY_ACTIVE));
      const existingNoteCount = await idbReq(notesStore.count());
      checkStoreCancelled(checkCancelled, tx, done);
      if (existingActive !== undefined || existingNoteCount !== 0) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError(
          'CONFLICT',
          'すでに保管庫が存在します。画面を再読み込みして確認してください。'
        );
      }

      await idbReq(vaultStore.put(copy, KEY_ACTIVE));

      const verifyInTx = toUint8Array(await idbReq(vaultStore.get(KEY_ACTIVE)));
      const verifyCount = await idbReq(notesStore.count());
      checkStoreCancelled(checkCancelled, tx, done);
      if (!verifyInTx || !constantTimeEqual(verifyInTx, copy) || verifyCount !== 0) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError('DB_ERROR', '保存前検証に失敗したため中止しました。');
      }
      await done;
    } catch (err) {
      throw wrapDbError(err, '保管庫の作成を保存できませんでした。');
    }

    // 2. Post-tx separate readonly verification
    try {
      const tx2 = db.transaction([STORE_VAULT, STORE_NOTES], 'readonly');
      const verifyOut = toUint8Array(await idbReq(tx2.objectStore(STORE_VAULT).get(KEY_ACTIVE)));
      const verifyCount = await idbReq(tx2.objectStore(STORE_NOTES).count());
      await idbTxDone(tx2);
      if (!verifyOut || !constantTimeEqual(verifyOut, copy) || verifyCount !== 0) {
        throw new StoreError(
          'VERIFY_FAILED',
          '保存結果を確認できません。開き直して確認してください。'
        );
      }
    } catch (err) {
      if (err instanceof StoreError) throw err;
      throw new StoreError(
        'VERIFY_FAILED',
        '保存結果を確認できません。開き直して確認してください。'
      );
    }
  }

  async putNoteAndActive({
    expectedActiveBytes,
    newActiveBytes,
    noteId,
    expectedNoteBytes,
    newNoteBytes,
    checkCancelled = null
  }) {
    checkStoreCancelled(checkCancelled);
    const db = await this.open();
    checkStoreCancelled(checkCancelled);
    const activeCopy = newActiveBytes.slice();
    const noteIdCopy = noteId.slice();
    const noteCopy = newNoteBytes.slice();

    // 1. Atomic write + in-tx verification
    try {
      const tx = db.transaction([STORE_VAULT, STORE_NOTES], 'readwrite');
      const done = idbTxDone(tx);
      const vaultStore = tx.objectStore(STORE_VAULT);
      const notesStore = tx.objectStore(STORE_NOTES);

      const curActive = toUint8Array(await idbReq(vaultStore.get(KEY_ACTIVE)));
      checkStoreCancelled(checkCancelled, tx, done);
      if (!bytesEqualOrBothNull(curActive, expectedActiveBytes)) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError(
          'CONFLICT',
          'ほかの画面または別操作で内容が更新されています。開き直して確認してください。'
        );
      }

      const curNote = toUint8Array(await idbReq(notesStore.get(noteIdCopy)));
      checkStoreCancelled(checkCancelled, tx, done);
      if (!bytesEqualOrBothNull(curNote, expectedNoteBytes)) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError(
          'CONFLICT',
          '対象メモの状態が変化しています。開き直して確認してください。'
        );
      }

      await idbReq(notesStore.put(noteCopy, noteIdCopy));
      await idbReq(vaultStore.put(activeCopy, KEY_ACTIVE));

      const checkActive = toUint8Array(await idbReq(vaultStore.get(KEY_ACTIVE)));
      const checkNote = toUint8Array(await idbReq(notesStore.get(noteIdCopy)));
      checkStoreCancelled(checkCancelled, tx, done);
      if (
        !checkActive ||
        !constantTimeEqual(checkActive, activeCopy) ||
        !checkNote ||
        !constantTimeEqual(checkNote, noteCopy)
      ) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError('DB_ERROR', '書き込み照合に失敗したため中止しました。');
      }
      await done;
    } catch (err) {
      throw wrapDbError(err, 'メモを保存できませんでした。');
    }

    // 2. Post-tx readback in separate readonly transaction
    try {
      const tx2 = db.transaction([STORE_VAULT, STORE_NOTES], 'readonly');
      const checkActive = toUint8Array(await idbReq(tx2.objectStore(STORE_VAULT).get(KEY_ACTIVE)));
      const checkNote = toUint8Array(await idbReq(tx2.objectStore(STORE_NOTES).get(noteIdCopy)));
      await idbTxDone(tx2);
      if (
        !checkActive ||
        !constantTimeEqual(checkActive, activeCopy) ||
        !checkNote ||
        !constantTimeEqual(checkNote, noteCopy)
      ) {
        throw new StoreError(
          'VERIFY_FAILED',
          '保存結果を確認できません。開き直して確認してください。'
        );
      }
    } catch (err) {
      if (err instanceof StoreError) throw err;
      throw new StoreError(
        'VERIFY_FAILED',
        '保存結果を確認できません。開き直して確認してください。'
      );
    }
  }

  async deleteNoteAndActive({
    expectedActiveBytes,
    newActiveBytes,
    noteId,
    expectedNoteBytes,
    checkCancelled = null
  }) {
    checkStoreCancelled(checkCancelled);
    const db = await this.open();
    checkStoreCancelled(checkCancelled);
    const activeCopy = newActiveBytes.slice();
    const noteIdCopy = noteId.slice();

    try {
      const tx = db.transaction([STORE_VAULT, STORE_NOTES], 'readwrite');
      const done = idbTxDone(tx);
      const vaultStore = tx.objectStore(STORE_VAULT);
      const notesStore = tx.objectStore(STORE_NOTES);

      const curActive = toUint8Array(await idbReq(vaultStore.get(KEY_ACTIVE)));
      checkStoreCancelled(checkCancelled, tx, done);
      if (!bytesEqualOrBothNull(curActive, expectedActiveBytes)) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError(
          'CONFLICT',
          'ほかの画面または別操作で内容が更新されています。開き直して確認してください。'
        );
      }

      const curNote = toUint8Array(await idbReq(notesStore.get(noteIdCopy)));
      checkStoreCancelled(checkCancelled, tx, done);
      if (!bytesEqualOrBothNull(curNote, expectedNoteBytes)) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError(
          'CONFLICT',
          '削除対象メモの状態が変化しています。開き直して確認してください。'
        );
      }

      await idbReq(notesStore.delete(noteIdCopy));
      await idbReq(vaultStore.put(activeCopy, KEY_ACTIVE));

      const checkActive = toUint8Array(await idbReq(vaultStore.get(KEY_ACTIVE)));
      const checkNote = await idbReq(notesStore.get(noteIdCopy));
      checkStoreCancelled(checkCancelled, tx, done);
      if (!checkActive || !constantTimeEqual(checkActive, activeCopy) || checkNote !== undefined) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError('DB_ERROR', '削除照合に失敗したため中止しました。');
      }
      await done;
    } catch (err) {
      throw wrapDbError(err, 'メモを削除できませんでした。');
    }

    try {
      const tx2 = db.transaction([STORE_VAULT, STORE_NOTES], 'readonly');
      const checkActive = toUint8Array(await idbReq(tx2.objectStore(STORE_VAULT).get(KEY_ACTIVE)));
      const checkNote = await idbReq(tx2.objectStore(STORE_NOTES).get(noteIdCopy));
      await idbTxDone(tx2);
      if (!checkActive || !constantTimeEqual(checkActive, activeCopy) || checkNote !== undefined) {
        throw new StoreError(
          'VERIFY_FAILED',
          '保存結果を確認できません。開き直して確認してください。'
        );
      }
    } catch (err) {
      if (err instanceof StoreError) throw err;
      throw new StoreError(
        'VERIFY_FAILED',
        '保存結果を確認できません。開き直して確認してください。'
      );
    }
  }

  async updateActiveOnly({ expectedActiveBytes, newActiveBytes, checkCancelled = null }) {
    checkStoreCancelled(checkCancelled);
    const db = await this.open();
    checkStoreCancelled(checkCancelled);
    const activeCopy = newActiveBytes.slice();

    try {
      const tx = db.transaction([STORE_VAULT], 'readwrite');
      const done = idbTxDone(tx);
      const vaultStore = tx.objectStore(STORE_VAULT);

      const curActive = toUint8Array(await idbReq(vaultStore.get(KEY_ACTIVE)));
      checkStoreCancelled(checkCancelled, tx, done);
      if (!bytesEqualOrBothNull(curActive, expectedActiveBytes)) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError(
          'CONFLICT',
          'ほかの画面または別操作で内容が更新されています。開き直して確認してください。'
        );
      }

      await idbReq(vaultStore.put(activeCopy, KEY_ACTIVE));

      const checkActive = toUint8Array(await idbReq(vaultStore.get(KEY_ACTIVE)));
      checkStoreCancelled(checkCancelled, tx, done);
      if (!checkActive || !constantTimeEqual(checkActive, activeCopy)) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError('DB_ERROR', '設定変更の照合に失敗したため中止しました。');
      }
      await done;
    } catch (err) {
      throw wrapDbError(err, '変更を保存できませんでした。');
    }

    try {
      const tx2 = db.transaction([STORE_VAULT], 'readonly');
      const checkActive = toUint8Array(await idbReq(tx2.objectStore(STORE_VAULT).get(KEY_ACTIVE)));
      await idbTxDone(tx2);
      if (!checkActive || !constantTimeEqual(checkActive, activeCopy)) {
        throw new StoreError(
          'VERIFY_FAILED',
          '保存結果を確認できません。開き直して確認してください。'
        );
      }
    } catch (err) {
      if (err instanceof StoreError) throw err;
      throw new StoreError(
        'VERIFY_FAILED',
        '保存結果を確認できません。開き直して確認してください。'
      );
    }
  }

  async replaceVaultAll({
    expectedActiveBytes,
    expectedNoteEntries = null,
    newActiveBytes,
    newNoteRecords,
    checkCancelled = null
  }) {
    // Q05 (Principle 9): Check cancellation before opening DB and before transaction start
    checkStoreCancelled(checkCancelled);
    const db = await this.open();
    checkStoreCancelled(checkCancelled);
    const activeCopy = newActiveBytes.slice();
    const noteCopies = newNoteRecords.map((r) => ({
      noteId: r.noteId.slice(),
      recordBytes: r.recordBytes.slice()
    }));

    // 1. Atomic replacement in single readwrite tx (including resetting old auth state in control)
    const freshAttempts = createDefaultAttempts();
    try {
      const tx = db.transaction([STORE_VAULT, STORE_NOTES, STORE_CONTROL], 'readwrite');
      const done = idbTxDone(tx);
      const vaultStore = tx.objectStore(STORE_VAULT);
      const notesStore = tx.objectStore(STORE_NOTES);
      const controlStore = tx.objectStore(STORE_CONTROL);

      const curActive = toUint8Array(await idbReq(vaultStore.get(KEY_ACTIVE)));
      checkStoreCancelled(checkCancelled, tx, done);
      if (!bytesEqualOrBothNull(curActive, expectedActiveBytes)) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError(
          'CONFLICT',
          '復元開始後に保管庫の状態が変化しました。もう一度お試しください。'
        );
      }

      if (Array.isArray(expectedNoteEntries)) {
        const curNotes = await readAllNotesFromStore(notesStore);
        // Q05: Checkpoint immediately after reading old note set, BEFORE clear()
        checkStoreCancelled(checkCancelled, tx, done);
        if (curNotes.length !== expectedNoteEntries.length) {
          done.catch(() => {});
          tx.abort();
          throw new StoreError(
            'CONFLICT',
            '復元開始後にメモ件数が変化しました。もう一度お試しください。'
          );
        }
        for (let i = 0; i < curNotes.length; i++) {
          if (
            !constantTimeEqual(curNotes[i].noteId, expectedNoteEntries[i].noteId) ||
            !constantTimeEqual(curNotes[i].recordBytes, expectedNoteEntries[i].recordBytes)
          ) {
            done.catch(() => {});
            tx.abort();
            throw new StoreError(
              'CONFLICT',
              '復元開始後に既存メモが変化しました。もう一度お試しください。'
            );
          }
        }
      }

      // Q05: Checkpoint immediately before clearing existing notes
      checkStoreCancelled(checkCancelled, tx, done);
      await idbReq(notesStore.clear());
      for (const rec of noteCopies) {
        checkStoreCancelled(checkCancelled, tx, done);
        await idbReq(notesStore.put(rec.recordBytes, rec.noteId));
      }
      checkStoreCancelled(checkCancelled, tx, done);
      await idbReq(vaultStore.put(activeCopy, KEY_ACTIVE));
      await idbReq(controlStore.put(freshAttempts, KEY_ATTEMPTS));

      // In-tx readback verification
      const checkActive = toUint8Array(await idbReq(vaultStore.get(KEY_ACTIVE)));
      const checkCount = await idbReq(notesStore.count());
      const checkAttempts = cloneAttempts(await idbReq(controlStore.get(KEY_ATTEMPTS)));
      checkStoreCancelled(checkCancelled, tx, done);
      const attemptsResetOk =
        checkAttempts.a.failures === 0 &&
        checkAttempts.a.retryAfterMs === 0 &&
        !checkAttempts.a.inProgress &&
        checkAttempts.restoreA.failures === 0 &&
        checkAttempts.restoreA.retryAfterMs === 0 &&
        !checkAttempts.restoreA.inProgress;
      if (
        !checkActive ||
        !constantTimeEqual(checkActive, activeCopy) ||
        checkCount !== noteCopies.length ||
        !attemptsResetOk
      ) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError('DB_ERROR', '置換照合に失敗したため旧状態を維持しました。');
      }
      for (const rec of noteCopies) {
        const stored = toUint8Array(await idbReq(notesStore.get(rec.noteId)));
        checkStoreCancelled(checkCancelled, tx, done);
        if (!stored || !constantTimeEqual(stored, rec.recordBytes)) {
          done.catch(() => {});
          tx.abort();
          throw new StoreError('DB_ERROR', 'メモ置換照合に失敗したため旧状態を維持しました。');
        }
      }
      // Q05: Final checkpoint immediately before transaction commit settlement
      checkStoreCancelled(checkCancelled, tx, done);
      await done;
    } catch (err) {
      throw wrapDbError(err, '復元の書き込みに失敗したため旧状態を維持しました。');
    }

    // 2. Post-tx verification in separate readonly tx
    try {
      const tx2 = db.transaction([STORE_VAULT, STORE_NOTES, STORE_CONTROL], 'readonly');
      const vaultStore = tx2.objectStore(STORE_VAULT);
      const notesStore = tx2.objectStore(STORE_NOTES);
      const controlStore = tx2.objectStore(STORE_CONTROL);

      const checkActive = toUint8Array(await idbReq(vaultStore.get(KEY_ACTIVE)));
      const checkCount = await idbReq(notesStore.count());
      const checkAttempts = cloneAttempts(await idbReq(controlStore.get(KEY_ATTEMPTS)));
      const attemptsResetOk =
        checkAttempts.a.failures === 0 &&
        checkAttempts.a.retryAfterMs === 0 &&
        !checkAttempts.a.inProgress &&
        checkAttempts.restoreA.failures === 0 &&
        checkAttempts.restoreA.retryAfterMs === 0 &&
        !checkAttempts.restoreA.inProgress;
      if (
        !checkActive ||
        !constantTimeEqual(checkActive, activeCopy) ||
        checkCount !== noteCopies.length ||
        !attemptsResetOk
      ) {
        throw new StoreError(
          'RESTORE_VERIFY_FAILED',
          '置換結果を確認できません。再度開いて確認してください。'
        );
      }
      for (const rec of noteCopies) {
        const stored = toUint8Array(await idbReq(notesStore.get(rec.noteId)));
        if (!stored || !constantTimeEqual(stored, rec.recordBytes)) {
          throw new StoreError(
            'RESTORE_VERIFY_FAILED',
            '置換結果を確認できません。再度開いて確認してください。'
          );
        }
      }
      await idbTxDone(tx2);
    } catch (err) {
      if (err instanceof StoreError) throw err;
      throw new StoreError(
        'RESTORE_VERIFY_FAILED',
        '置換結果を確認できません。再度開いて確認してください。'
      );
    }
  }

  async readAttempts() {
    const db = await this.open();
    try {
      const tx = db.transaction([STORE_CONTROL], 'readonly');
      const raw = await idbReq(tx.objectStore(STORE_CONTROL).get(KEY_ATTEMPTS));
      await idbTxDone(tx);
      return cloneAttempts(raw);
    } catch (err) {
      throw wrapDbError(err, '待機情報の読み込みに失敗しました。');
    }
  }

  async writeAttempts(attempts, options = {}) {
    const expectedWipeEpoch =
      options && Number.isInteger(options.expectedWipeEpoch) ? options.expectedWipeEpoch : null;
    if (expectedWipeEpoch !== null && expectedWipeEpoch !== this.getWipeEpoch()) {
      throw new StoreError('WIPED', '全消し後に古い待機記録の書き込みを中止しました。');
    }
    const db = await this.open();
    if (expectedWipeEpoch !== null && expectedWipeEpoch !== this.getWipeEpoch()) {
      throw new StoreError('WIPED', '全消し後に古い待機記録の書き込みを中止しました。');
    }
    const clean = cloneAttempts(attempts);
    try {
      const tx = db.transaction([STORE_CONTROL], 'readwrite');
      const done = idbTxDone(tx);
      if (expectedWipeEpoch !== null && expectedWipeEpoch !== this.getWipeEpoch()) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError('WIPED', '全消し後に古い待機記録の書き込みを中止しました。');
      }
      await idbReq(tx.objectStore(STORE_CONTROL).put(clean, KEY_ATTEMPTS));
      if (expectedWipeEpoch !== null && expectedWipeEpoch !== this.getWipeEpoch()) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError('WIPED', '全消し後に古い待機記録の書き込みを中止しました。');
      }
      await done;
    } catch (err) {
      throw wrapDbError(err, '待機情報を保存できないため操作を中止しました。');
    }
  }

  async readPersistRequested() {
    const db = await this.open();
    try {
      const tx = db.transaction([STORE_CONTROL], 'readonly');
      const raw = await idbReq(tx.objectStore(STORE_CONTROL).get(KEY_PERSIST));
      await idbTxDone(tx);
      return Boolean(raw && raw.requested === true);
    } catch (err) {
      throw wrapDbError(err, '永続化申請記録を読み込めませんでした。');
    }
  }

  async writePersistRequested(requested, options = {}) {
    const expectedWipeEpoch =
      options && Number.isInteger(options.expectedWipeEpoch) ? options.expectedWipeEpoch : null;
    if (expectedWipeEpoch !== null && expectedWipeEpoch !== this.getWipeEpoch()) {
      throw new StoreError('WIPED', '全消し後に古い永続化申請記録の書き込みを中止しました。');
    }
    const db = await this.open();
    if (expectedWipeEpoch !== null && expectedWipeEpoch !== this.getWipeEpoch()) {
      throw new StoreError('WIPED', '全消し後に古い永続化申請記録の書き込みを中止しました。');
    }
    try {
      const tx = db.transaction([STORE_CONTROL], 'readwrite');
      const done = idbTxDone(tx);
      if (expectedWipeEpoch !== null && expectedWipeEpoch !== this.getWipeEpoch()) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError('WIPED', '全消し後に古い永続化申請記録の書き込みを中止しました。');
      }
      await idbReq(tx.objectStore(STORE_CONTROL).put({ requested: Boolean(requested) }, KEY_PERSIST));
      if (expectedWipeEpoch !== null && expectedWipeEpoch !== this.getWipeEpoch()) {
        done.catch(() => {});
        tx.abort();
        throw new StoreError('WIPED', '全消し後に古い永続化申請記録の書き込みを中止しました。');
      }
      await done;
      if (requested) {
        clearPersistWriteFailed(this);
      }
    } catch (err) {
      throw wrapDbError(err, '永続化申請記録を保存できませんでした。');
    }
  }

  async hasOtherActiveLease(ownerId, nowMs = Date.now()) {
    const db = await this.open();
    try {
      const tx = db.transaction([STORE_CONTROL], 'readonly');
      const cur = await idbReq(tx.objectStore(STORE_CONTROL).get(KEY_LEASE));
      await idbTxDone(tx);
      return Boolean(cur && cur.ownerId && cur.ownerId !== ownerId && Number(cur.expiresAtMs) > nowMs);
    } catch {
      return false;
    }
  }

  async acquireLease(ownerId, ttlMs, nowMs = Date.now()) {
    const db = await this.open();
    try {
      const tx = db.transaction([STORE_CONTROL], 'readwrite');
      const done = idbTxDone(tx);
      const cs = tx.objectStore(STORE_CONTROL);
      const cur = await idbReq(cs.get(KEY_LEASE));
      if (cur && cur.ownerId && cur.ownerId !== ownerId && Number(cur.expiresAtMs) > nowMs) {
        await done;
        return false;
      }
      await idbReq(cs.put({ ownerId, expiresAtMs: nowMs + ttlMs }, KEY_LEASE));
      await done;
      return true;
    } catch {
      return false;
    }
  }

  async renewLease(ownerId, ttlMs, nowMs = Date.now()) {
    const db = await this.open();
    try {
      const tx = db.transaction([STORE_CONTROL], 'readwrite');
      const done = idbTxDone(tx);
      const cs = tx.objectStore(STORE_CONTROL);
      const cur = await idbReq(cs.get(KEY_LEASE));
      if (!cur || cur.ownerId !== ownerId || Number(cur.expiresAtMs) <= nowMs) {
        await done;
        return false;
      }
      await idbReq(cs.put({ ownerId, expiresAtMs: nowMs + ttlMs }, KEY_LEASE));
      await done;
      return true;
    } catch {
      return false;
    }
  }

  async releaseLease(ownerId) {
    const db = await this.open();
    try {
      const tx = db.transaction([STORE_CONTROL], 'readwrite');
      const done = idbTxDone(tx);
      const cs = tx.objectStore(STORE_CONTROL);
      const cur = await idbReq(cs.get(KEY_LEASE));
      if (cur && cur.ownerId === ownerId) {
        await idbReq(cs.delete(KEY_LEASE));
      }
      await done;
    } catch {
      // ignore release failure
    }
  }

  async cleanupResurrectedControlAfterWipe() {
    clearPersistWriteFailed(this);
    const db = await this.open();
    try {
      const tx = db.transaction([STORE_VAULT, STORE_NOTES, STORE_CONTROL], 'readwrite');
      const done = idbTxDone(tx);
      const vc = await idbReq(tx.objectStore(STORE_VAULT).count());
      const nc = await idbReq(tx.objectStore(STORE_NOTES).count());
      // Q07 remainder: Only remove resurrected control records when vault & notes are still empty
      // (never disturb a newly created or restored vault).
      if (vc === 0 && nc === 0) {
        await idbReq(tx.objectStore(STORE_CONTROL).clear());
      }
      await done;
      return vc === 0 && nc === 0;
    } catch {
      return false;
    }
  }

  async wipeAllAndVerify({
    onStorageCleared = null,
    beforeClear = null,
    expectedLeaseOwnerId = null,
    nowMs = Date.now()
  } = {}) {
    if (typeof beforeClear === 'function') {
      await beforeClear();
    }
    const db = await this.open();
    if (typeof beforeClear === 'function') {
      await beforeClear();
    }
    try {
      const tx = db.transaction([STORE_VAULT, STORE_NOTES, STORE_CONTROL], 'readwrite');
      const done = idbTxDone(tx);
      if (expectedLeaseOwnerId) {
        const curLease = await idbReq(tx.objectStore(STORE_CONTROL).get(KEY_LEASE));
        if (
          curLease &&
          curLease.ownerId &&
          curLease.ownerId !== expectedLeaseOwnerId &&
          Number(curLease.expiresAtMs) > nowMs
        ) {
          done.catch(() => {});
          tx.abort();
          throw new StoreError(
            'WIPE_BLOCKED',
            '他の画面で My Memo が開かれているため全消しを実行できません。他の画面を閉じてから実行してください。'
          );
        }
      }
      await idbReq(tx.objectStore(STORE_VAULT).clear());
      await idbReq(tx.objectStore(STORE_NOTES).clear());
      await idbReq(tx.objectStore(STORE_CONTROL).clear());
      await done;
    } catch (err) {
      if (err instanceof StoreError) throw err;
      if (err && (err.code === 'CANCELLED' || err.code === 'WIPE_BLOCKED')) throw err;
      throw new StoreError(
        'WIPE_CONFLICT',
        '全消しが完了していません。ほかの画面を閉じて再試行してください。'
      );
    }

    // Q07 (Principle 11): Advance wipeEpoch (both instance and DB-name shared epoch) and invoke
    // immediate lease/state invalidation right as storage is cleared, BEFORE reconnecting.
    const nextWipeEpoch = Math.max(this.getWipeEpoch() + 1, bumpIdbSharedWipeEpoch(this._dbName));
    this._wipeEpoch = nextWipeEpoch;
    idbWipeEpochsByName.set(this._dbName, nextWipeEpoch);
    clearPersistWriteFailed(this);
    if (typeof onStorageCleared === 'function') {
      onStorageCleared();
    }

    // Close and reopen fresh connection to verify total absence (Design 4.6 item 4)
    this.close();
    try {
      const freshDb = await this.open();
      const tx2 = freshDb.transaction([STORE_VAULT, STORE_NOTES, STORE_CONTROL], 'readonly');
      const vs = tx2.objectStore(STORE_VAULT);
      const ns = tx2.objectStore(STORE_NOTES);
      const cs = tx2.objectStore(STORE_CONTROL);

      const [vc, nc, cc, activeVal, attemptsVal, persistVal, leaseVal] = await Promise.all([
        idbReq(vs.count()),
        idbReq(ns.count()),
        idbReq(cs.count()),
        idbReq(vs.get(KEY_ACTIVE)),
        idbReq(cs.get(KEY_ATTEMPTS)),
        idbReq(cs.get(KEY_PERSIST)),
        idbReq(cs.get(KEY_LEASE))
      ]);
      await idbTxDone(tx2);

      if (
        vc !== 0 ||
        nc !== 0 ||
        cc !== 0 ||
        activeVal !== undefined ||
        attemptsVal !== undefined ||
        persistVal !== undefined ||
        leaseVal !== undefined
      ) {
        throw new StoreError(
          'WIPE_VERIFY_FAILED',
          '全消しの完了を確認できませんでした。再確認してください。'
        );
      }
    } catch (err) {
      if (err instanceof StoreError) throw err;
      throw new StoreError(
        'WIPE_VERIFY_FAILED',
        '全消しの完了を確認できませんでした。再確認してください。'
      );
    }
  }
}

/**
 * In-memory implementation of the exact VaultStore interface for Node automated tests.
 * Includes optional fault-injection and test-inspection helpers prefixed with `debug`.
 */
export class MemoryVaultStore {
  constructor() {
    this._active = null;
    this._notes = new Map(); // hex(noteId) -> Uint8Array
    this._attempts = null;
    this._persistRequested = null;
    this._lease = null;
    this._faults = {};
    this._wipeEpoch = 0;
  }

  getWipeEpoch() {
    return this._wipeEpoch;
  }

  noteExternalWipe() {
    this._wipeEpoch += 1;
    clearPersistWriteFailed(this);
  }

  async open() {
    if (this._faults.openError) throw this._faults.openError;
    return this;
  }

  close() {}

  async readSnapshot() {
    if (this._faults.readError) throw this._faults.readError;
    const noteEntries = [];
    for (const [hexId, bytes] of this._notes.entries()) {
      noteEntries.push({
        noteId: hexToBytes(hexId),
        recordBytes: bytes.slice()
      });
    }
    noteEntries.sort((a, b) => compareBytes(a.noteId, b.noteId));
    return {
      activeBytes: this._active ? this._active.slice() : null,
      noteEntries
    };
  }

  async readActiveBytes() {
    if (this._faults.readError) throw this._faults.readError;
    return this._active ? this._active.slice() : null;
  }

  async readNoteRecord(noteId) {
    if (this._faults.readError) throw this._faults.readError;
    const key = bytesToHex(noteId);
    const rec = this._notes.get(key);
    return rec ? rec.slice() : null;
  }

  async createVault({ activeBytes, checkCancelled = null }) {
    checkStoreCancelled(checkCancelled);
    if (this._faults.writeError) throw this._faults.writeError;
    if (this._active !== null || this._notes.size !== 0) {
      throw new StoreError(
        'CONFLICT',
        'すでに保管庫が存在します。画面を再読み込みして確認してください。'
      );
    }
    checkStoreCancelled(checkCancelled);
    this._active = activeBytes.slice();
    if (this._faults.postVerifyFail) {
      throw new StoreError(
        'VERIFY_FAILED',
        '保存結果を確認できません。開き直して確認してください。'
      );
    }
  }

  async putNoteAndActive({
    expectedActiveBytes,
    newActiveBytes,
    noteId,
    expectedNoteBytes,
    newNoteBytes,
    checkCancelled = null
  }) {
    checkStoreCancelled(checkCancelled);
    if (this._faults.writeError) throw this._faults.writeError;
    if (!bytesEqualOrBothNull(this._active, expectedActiveBytes)) {
      throw new StoreError(
        'CONFLICT',
        'ほかの画面または別操作で内容が更新されています。開き直して確認してください。'
      );
    }
    const key = bytesToHex(noteId);
    const existing = this._notes.get(key) || null;
    if (!bytesEqualOrBothNull(existing, expectedNoteBytes)) {
      throw new StoreError(
        'CONFLICT',
        '対象メモの状態が変化しています。開き直して確認してください。'
      );
    }
    checkStoreCancelled(checkCancelled);
    this._notes.set(key, newNoteBytes.slice());
    this._active = newActiveBytes.slice();
    if (this._faults.postVerifyFail) {
      throw new StoreError(
        'VERIFY_FAILED',
        '保存結果を確認できません。開き直して確認してください。'
      );
    }
  }

  async deleteNoteAndActive({
    expectedActiveBytes,
    newActiveBytes,
    noteId,
    expectedNoteBytes,
    checkCancelled = null
  }) {
    checkStoreCancelled(checkCancelled);
    if (this._faults.writeError) throw this._faults.writeError;
    if (!bytesEqualOrBothNull(this._active, expectedActiveBytes)) {
      throw new StoreError(
        'CONFLICT',
        'ほかの画面または別操作で内容が更新されています。開き直して確認してください。'
      );
    }
    const key = bytesToHex(noteId);
    const existing = this._notes.get(key) || null;
    if (!bytesEqualOrBothNull(existing, expectedNoteBytes)) {
      throw new StoreError(
        'CONFLICT',
        '削除対象メモの状態が変化しています。開き直して確認してください。'
      );
    }
    checkStoreCancelled(checkCancelled);
    this._notes.delete(key);
    this._active = newActiveBytes.slice();
    if (this._faults.postVerifyFail) {
      throw new StoreError(
        'VERIFY_FAILED',
        '保存結果を確認できません。開き直して確認してください。'
      );
    }
  }

  async updateActiveOnly({ expectedActiveBytes, newActiveBytes, checkCancelled = null }) {
    checkStoreCancelled(checkCancelled);
    if (this._faults.writeError) throw this._faults.writeError;
    if (!bytesEqualOrBothNull(this._active, expectedActiveBytes)) {
      throw new StoreError(
        'CONFLICT',
        'ほかの画面または別操作で内容が更新されています。開き直して確認してください。'
      );
    }
    checkStoreCancelled(checkCancelled);
    this._active = newActiveBytes.slice();
    if (this._faults.postVerifyFail) {
      throw new StoreError(
        'VERIFY_FAILED',
        '保存結果を確認できません。開き直して確認してください。'
      );
    }
  }

  async replaceVaultAll({
    expectedActiveBytes,
    expectedNoteEntries = null,
    newActiveBytes,
    newNoteRecords,
    checkCancelled = null
  }) {
    // Q05 (Principle 9): Check cancellation at entry, after old-set read, and right before commit
    checkStoreCancelled(checkCancelled);
    if (this._faults.writeError) throw this._faults.writeError;
    if (!bytesEqualOrBothNull(this._active, expectedActiveBytes)) {
      throw new StoreError(
        'CONFLICT',
        '復元開始後に保管庫の状態が変化しました。もう一度お試しください。'
      );
    }
    if (Array.isArray(expectedNoteEntries)) {
      const snap = await this.readSnapshot();
      // Q05: Checkpoint immediately after reading old note set
      checkStoreCancelled(checkCancelled);
      if (!bytesEqualOrBothNull(this._active, expectedActiveBytes)) {
        throw new StoreError(
          'CONFLICT',
          '復元開始後に保管庫の状態が変化しました。もう一度お試しください。'
        );
      }
      if (snap.noteEntries.length !== expectedNoteEntries.length) {
        throw new StoreError(
          'CONFLICT',
          '復元開始後にメモ件数が変化しました。もう一度お試しください。'
        );
      }
      for (let i = 0; i < snap.noteEntries.length; i++) {
        if (
          !constantTimeEqual(snap.noteEntries[i].noteId, expectedNoteEntries[i].noteId) ||
          !constantTimeEqual(snap.noteEntries[i].recordBytes, expectedNoteEntries[i].recordBytes)
        ) {
          throw new StoreError(
            'CONFLICT',
            '復元開始後に既存メモが変化しました。もう一度お試しください。'
          );
        }
      }
    }

    // Q05: Final checkpoint immediately before replacing in-memory stores
    checkStoreCancelled(checkCancelled);

    const nextNotes = new Map();
    for (const rec of newNoteRecords) {
      nextNotes.set(bytesToHex(rec.noteId), rec.recordBytes.slice());
    }
    this._notes = nextNotes;
    this._active = newActiveBytes.slice();
    this._attempts = createDefaultAttempts();

    if (this._faults.postVerifyFail) {
      throw new StoreError(
        'RESTORE_VERIFY_FAILED',
        '置換結果を確認できません。再度開いて確認してください。'
      );
    }
  }

  async readAttempts() {
    if (this._faults.readAttemptsError) throw this._faults.readAttemptsError;
    return cloneAttempts(this._attempts);
  }

  async writeAttempts(attempts, options = {}) {
    if (
      options &&
      Number.isInteger(options.expectedWipeEpoch) &&
      options.expectedWipeEpoch !== this._wipeEpoch
    ) {
      throw new StoreError('WIPED', '全消し後に古い待機記録の書き込みを中止しました。');
    }
    if (this._faults.writeAttemptsError) throw this._faults.writeAttemptsError;
    this._attempts = cloneAttempts(attempts);
  }

  async readPersistRequested() {
    if (this._faults.readPersistError) throw this._faults.readPersistError;
    return Boolean(this._persistRequested);
  }

  async writePersistRequested(requested, options = {}) {
    if (
      options &&
      Number.isInteger(options.expectedWipeEpoch) &&
      options.expectedWipeEpoch !== this._wipeEpoch
    ) {
      throw new StoreError('WIPED', '全消し後に古い永続化申請記録の書き込みを中止しました。');
    }
    if (this._faults.writePersistError) throw this._faults.writePersistError;
    this._persistRequested = Boolean(requested);
    if (requested) {
      clearPersistWriteFailed(this);
    }
  }

  async hasOtherActiveLease(ownerId, nowMs = Date.now()) {
    if (this._faults.leaseError) return false;
    return Boolean(this._lease && this._lease.ownerId !== ownerId && this._lease.expiresAtMs > nowMs);
  }

  async acquireLease(ownerId, ttlMs, nowMs = Date.now()) {
    if (this._faults.leaseError) return false;
    if (this._lease && this._lease.ownerId !== ownerId && this._lease.expiresAtMs > nowMs) {
      return false;
    }
    this._lease = { ownerId, expiresAtMs: nowMs + ttlMs };
    return true;
  }

  async renewLease(ownerId, ttlMs, nowMs = Date.now()) {
    if (this._faults.renewLeaseError) throw this._faults.renewLeaseError;
    if (this._faults.renewLeaseFail) return false;
    if (!this._lease || this._lease.ownerId !== ownerId || this._lease.expiresAtMs <= nowMs) {
      return false;
    }
    this._lease = { ownerId, expiresAtMs: nowMs + ttlMs };
    return true;
  }

  async releaseLease(ownerId) {
    if (this._lease && this._lease.ownerId === ownerId) {
      this._lease = null;
    }
  }

  async cleanupResurrectedControlAfterWipe() {
    clearPersistWriteFailed(this);
    if (this._active === null && this._notes.size === 0) {
      this._attempts = null;
      this._persistRequested = null;
      this._lease = null;
      return true;
    }
    return false;
  }

  async wipeAllAndVerify({
    onStorageCleared = null,
    beforeClear = null,
    expectedLeaseOwnerId = null,
    nowMs = Date.now()
  } = {}) {
    if (typeof beforeClear === 'function') {
      await beforeClear();
    }
    if (this._faults.wipeError) throw this._faults.wipeError;
    if (
      expectedLeaseOwnerId &&
      this._lease &&
      this._lease.ownerId &&
      this._lease.ownerId !== expectedLeaseOwnerId &&
      this._lease.expiresAtMs > nowMs
    ) {
      throw new StoreError(
        'WIPE_BLOCKED',
        '他の画面で My Memo が開かれているため全消しを実行できません。他の画面を閉じてから実行してください。'
      );
    }
    this._active = null;
    this._notes.clear();
    this._attempts = null;
    this._persistRequested = null;
    this._lease = null;
    // Q07 (Principle 11): Advance wipeEpoch and invalidate memory-side lease immediately upon clear
    this._wipeEpoch += 1;
    clearPersistWriteFailed(this);
    if (typeof onStorageCleared === 'function') {
      onStorageCleared();
    }
    if (this._faults.wipeVerifyFail) {
      throw new StoreError(
        'WIPE_VERIFY_FAILED',
        '全消しの完了を確認できませんでした。再確認してください。'
      );
    }
  }

  // --- Test helpers ---
  debugClone() {
    const copy = new MemoryVaultStore();
    copy._active = this._active ? this._active.slice() : null;
    for (const [k, v] of this._notes.entries()) {
      copy._notes.set(k, v.slice());
    }
    copy._attempts = this._attempts ? cloneAttempts(this._attempts) : null;
    copy._persistRequested = this._persistRequested;
    return copy;
  }

  debugCorruptNoteAt(index, byteOffsetFromEnd = 1) {
    const keys = Array.from(this._notes.keys()).sort();
    const key = keys[index];
    if (!key) throw new Error('Note index out of bounds');
    const data = this._notes.get(key).slice();
    const pos = Math.max(0, data.length - byteOffsetFromEnd);
    data[pos] ^= 0xff;
    this._notes.set(key, data);
  }

  debugDeleteNoteAt(index) {
    const keys = Array.from(this._notes.keys()).sort();
    const key = keys[index];
    if (!key) throw new Error('Note index out of bounds');
    this._notes.delete(key);
  }

  debugSetActiveRaw(bytes) {
    this._active = bytes ? bytes.slice() : null;
  }

  debugSetFaults(faults) {
    this._faults = { ...faults };
  }
}

// --- Storage Persist API wrapper (Design 3.4) ---

export const STORAGE_PERSIST_ADVICE =
  '閲覧履歴とサイトデータは別です。サイトデータの全消しに備え、暗号化バックアップを端末の外にも保存してください。';

export async function queryStoragePersistState(store) {
  const storage = globalThis.navigator && globalThis.navigator.storage;
  if (!storage || typeof storage.persisted !== 'function') {
    return {
      status: 'unsupported',
      message: 'この環境では永続化の状態を確認できません。',
      advice: STORAGE_PERSIST_ADVICE
    };
  }
  try {
    const granted = await storage.persisted();
    if (granted) {
      if (store && hasPersistWriteFailed(store)) {
        return {
          status: 'granted',
          attempted: true,
          recordWriteFailed: true,
          message:
            '永続化は許可されています（ただし申請履歴の保存には失敗しました）。現在の許可自体は有効ですが、将来ブラウザ側で許可が外れた場合は再起動後に申請履歴を確認できず「未申請」として表示される場合があります。サイトデータを消すとメモも消えることがあります。',
          advice: STORAGE_PERSIST_ADVICE
        };
      }
      return {
        status: 'granted',
        message: '永続化は許可されています。サイトデータを消すとメモも消えることがあります。',
        advice: STORAGE_PERSIST_ADVICE
      };
    }
    let requested;
    try {
      requested = store ? await store.readPersistRequested() : false;
    } catch {
      return {
        status: 'unknown',
        message: '現在は未許可です。申請履歴を確認できませんでした。',
        advice: STORAGE_PERSIST_ADVICE
      };
    }
    if (requested) {
      return {
        status: 'denied',
        message: '永続化は許可されていません。容量不足などで消える可能性があります。',
        advice: STORAGE_PERSIST_ADVICE
      };
    }
    if (store && hasPersistWriteFailed(store)) {
      return {
        status: 'denied',
        attempted: true,
        recordWriteFailed: true,
        message:
          '永続化を申請しましたが許可されていません（申請履歴の保存に失敗しました）。再起動後は申請履歴を確認できず「未申請」として表示が変わる場合があります。容量不足などで消える可能性があります。',
        advice: STORAGE_PERSIST_ADVICE
      };
    }
    return {
      status: 'unrequested',
      message: '永続化は未申請です（現在は未許可です。申請履歴を確認できない場合があります）。',
      advice: STORAGE_PERSIST_ADVICE
    };
  } catch {
    return {
      status: 'unsupported',
      message: 'この環境では永続化の状態を確認できません。',
      advice: STORAGE_PERSIST_ADVICE
    };
  }
}

export async function requestStoragePersist(store) {
  const storage = globalThis.navigator && globalThis.navigator.storage;
  if (!storage || typeof storage.persisted !== 'function') {
    return queryStoragePersistState(store);
  }
  const startWipeEpoch =
    store && typeof store.getWipeEpoch === 'function' ? store.getWipeEpoch() : null;
  const isWipedSinceStart = () =>
    startWipeEpoch !== null &&
    store &&
    typeof store.getWipeEpoch === 'function' &&
    store.getWipeEpoch() !== startWipeEpoch;
  let attemptedPersist = false;
  let persistThrew = false;
  let recordWriteFailed = false;
  try {
    const already = await storage.persisted();
    if (!already && typeof storage.persist === 'function') {
      attemptedPersist = true;
      await storage.persist();
      if (store && !isWipedSinceStart()) {
        try {
          await store.writePersistRequested(true, {
            expectedWipeEpoch: startWipeEpoch
          });
          if (!isWipedSinceStart()) {
            clearPersistWriteFailed(store);
          }
        } catch (writeErr) {
          // F04 remainder: Re-check wipeEpoch at failure time so a pre-wipe write error
          // settling after wipe NEVER re-registers persistAttemptWriteFailed.
          if ((!writeErr || writeErr.code !== 'WIPED') && !isWipedSinceStart()) {
            recordWriteFailed = true;
            markPersistWriteFailed(store);
          }
        }
      }
    }
  } catch {
    persistThrew = true;
  }

  const state = await queryStoragePersistState(store);
  if (isWipedSinceStart()) {
    return state;
  }
  if (attemptedPersist && recordWriteFailed) {
    if (state.status === 'granted') {
      return {
        ...state,
        attempted: true,
        recordWriteFailed: true,
        message:
          '永続化は許可されています（ただし申請履歴の保存には失敗しました）。現在の許可自体は有効ですが、将来ブラウザ側で許可が外れた場合は再起動後に申請履歴を確認できず「未申請」として表示される場合があります。サイトデータを消すとメモも消えることがあります。',
        advice: STORAGE_PERSIST_ADVICE
      };
    }
    if (state.status === 'unrequested') {
      return {
        status: 'denied',
        attempted: true,
        recordWriteFailed: true,
        message:
          '永続化を申請しましたが許可されていません（申請履歴の保存に失敗しました）。再起動後は申請履歴を確認できず「未申請」として表示が変わる場合があります。容量不足などで消える可能性があります。',
        advice: STORAGE_PERSIST_ADVICE
      };
    }
    return {
      ...state,
      attempted: true,
      recordWriteFailed: true
    };
  }
  if (persistThrew && state.status === 'unrequested') {
    return {
      status: 'unknown',
      message: 'この環境では永続化の状態を確認できません。',
      advice: STORAGE_PERSIST_ADVICE
    };
  }
  return state;
}
