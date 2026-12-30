/**
 * My Memo v1.3.0 — Main Application Controller
 * Coordinates boot inspection, Service Worker registration, visibility/auto-lock lifecycle,
 * screen routing, Android back handling, explicit clipboard actions (without auto-clear), and modals.
 */

import { Argon2Client, CryptoError, constantTimeEqual, zeroize } from './core-crypto.js';
import { HEADER_SIZE, MAGIC_BK } from './core-format.js';
import {
  IndexedDbVaultStore,
  queryStoragePersistState,
  requestStoragePersist
} from './vault-store.js';
import { VaultService, createApprovedRestoreSnapshot } from './vault.js';
import { SessionManager } from './session.js';
import { buildSheetCopyHtml } from './search.js';
import {
  ModalManager,
  clearContainer,
  openWipeAllThreeStepModal,
  renderBackupExportView,
  renderBackupRestoreView,
  renderCreateVaultView,
  renderEditorView,
  renderErrorView,
  renderGeneratorView,
  renderListView,
  renderLoadingView,
  renderLockedView,
  renderSettingsView,
  renderSetupDoneView,
  renderUnsetView
} from './ui-views.js';

function isPostCommitVerifyError(err) {
  return Boolean(err && (err.code === 'VERIFY_FAILED' || err.code === 'RESTORE_VERIFY_FAILED'));
}

function disposeSessionData(data) {
  if (!data) return;
  if (data.activeBytes instanceof Uint8Array) {
    zeroize(data.activeBytes);
  }
  if (Array.isArray(data.notes)) {
    for (const n of data.notes) {
      if (n && n.noteId instanceof Uint8Array) zeroize(n.noteId);
    }
    data.notes.length = 0;
  }
  if (Array.isArray(data.catalogEntries)) {
    for (const e of data.catalogEntries) {
      if (e && e.noteId instanceof Uint8Array) zeroize(e.noteId);
      if (e && e.boxSha256 instanceof Uint8Array) zeroize(e.boxSha256);
    }
    data.catalogEntries.length = 0;
  }
  data.hkdfBaseKey = null;
}

export function createAppController(overrides = {}) {
  const doc = overrides.document || document;
  const win = overrides.window || window;
  const nav = overrides.navigator || navigator;

  const curtainEl = overrides.curtainEl || doc.getElementById('privacy-curtain');
  const appRoot = overrides.appRoot || doc.getElementById('app-root');
  const modalRoot = overrides.modalRoot || doc.getElementById('modal-root');

  const store = overrides.store || new IndexedDbVaultStore();
  const argon2Client =
    overrides.argon2Client || new Argon2Client({ workerUrl: './argon2-worker.js' });
  const nowProvider = overrides.wallNow || (() => Date.now());
  const monoNow = overrides.monoNow || (() => performance.now());
  const vaultService =
    overrides.vaultService || new VaultService({ store, argon2Client, nowProvider });
  const modal = new ModalManager(modalRoot, { backgroundRoot: appRoot });

  let activeViewCleanup = null;
  let activeEditorHandle = null;
  let activeExportHandle = null;
  let activeListHandle = null;
  let currentRoute = 'boot';
  let viewEpoch = 0;
  let persistQuerySeq = 0;
  let lastStorageInspect = null;
  let lastPersistState = null;
  let editorDraft = null;
  let favoritesOnly = false;
  let archiveOpen = false;
  let editorNoteIdHex = null;
  let generatorReturnRoute = 'list';
  let restoreReturnRoute = 'unset';
  let bootSeq = 0;
  let bootNeedsRestart = false;
  let activeWipePrecheckOp = null;
  let restoreCommitInFlight = null; // { settled: Promise<void>, op }
  let disposed = false;
  const activeCommits = new Set(); // { op, isActive: () => boolean }
  const activeOperations = new Set(); // { kind, op, isActive: () => boolean }
  const usedExportFilenames = new Set();

  function isWipePrecheckActive() {
    return Boolean(activeWipePrecheckOp && activeWipePrecheckOp.isValid());
  }

  // F02: Tie commit-in-progress status to active operation generation rather than a global counter
  // so stale/cancelled commit operations from an older session never block a newer session's UI.
  function isCommitting({ excludeCommitEntry = null } = {}) {
    for (const entry of activeCommits) {
      if (entry === excludeCommitEntry) continue;
      if (entry.isActive()) return true;
    }
    return false;
  }

  async function withCommitGuard(fn, { op = null, isActive = null } = {}) {
    const boundOp = op || session.beginOperation();
    const entry = {
      op: boundOp,
      isActive: isActive || (() => entry.op.isValid())
    };
    activeCommits.add(entry);
    try {
      return await fn(entry);
    } finally {
      activeCommits.delete(entry);
    }
  }

  function trackActiveOp(kind, op, isActiveFn = null) {
    const token = {
      kind,
      op,
      isActive: isActiveFn || (() => (op ? op.isValid() : true))
    };
    activeOperations.add(token);
    return () => {
      activeOperations.delete(token);
    };
  }

  function hasActiveProcessing({ excludeCommitEntry = null } = {}) {
    if (isCommitting({ excludeCommitEntry })) return true;
    if (
      session.state === 'restoring' ||
      session.state === 'restore_committed' ||
      session.state === 'rechecking' ||
      session.state === 'wiping'
    ) {
      return true;
    }
    if (session._unlockingCount > 0) return true;
    for (const token of activeOperations) {
      if (token.isActive()) return true;
    }
    return false;
  }

  // F03: Unify monotonic sequence + operation-generation + extra guard checks across all
  // storage-persist query/request paths so stale responses never overwrite newer internal state.
  function beginPersistQuery(op = null) {
    const seq = ++persistQuerySeq;
    return {
      seq,
      commit(state, { checkExtra = null } = {}) {
        if (disposed || seq !== persistQuerySeq) return false;
        if (op && !op.isValid()) return false;
        if (typeof checkExtra === 'function' && !checkExtra()) return false;
        lastPersistState = state;
        return true;
      }
    };
  }

  function setPrivacyCurtain(visible) {
    if (!curtainEl) return;
    curtainEl.hidden = !visible;
    if (typeof curtainEl.setAttribute === 'function') {
      curtainEl.setAttribute('aria-hidden', visible ? 'false' : 'true');
    }
  }

  function cleanupCurrentView() {
    if (typeof activeViewCleanup === 'function') {
      try {
        activeViewCleanup();
      } catch {
        // ignore
      }
      activeViewCleanup = null;
    }
    activeEditorHandle = null;
    activeExportHandle = null;
    activeListHandle = null;
  }

  function peekSessionPendingNotice(defaultType = 'info') {
    if (!session.pendingNotice) return null;
    return { type: session.pendingNoticeType || defaultType, text: session.pendingNotice };
  }

  function consumeSessionPendingNotice(expectedText) {
    if (expectedText && session.pendingNotice === expectedText) {
      session.pendingNotice = null;
      session.pendingNoticeType = null;
    }
  }

  const session = new SessionManager({
    vaultService,
    store,
    argon2Client,
    wallNow: nowProvider,
    monoNow,
    isHidden: () => Boolean(doc.hidden),
    leaseTtlMs: overrides.leaseTtlMs,
    leaseRenewMs: overrides.leaseRenewMs,
    onPrivacyCover: (covered) => {
      setPrivacyCurtain(covered);
    },
    onStateChange: (nextState, meta = {}) => {
      viewEpoch += 1;
      favoritesOnly = false;
      archiveOpen = false;
      modal.close(null, { silent: true });
      editorDraft = null;
      editorNoteIdHex = null;
      cleanupCurrentView();
      clearContainer(appRoot);

      if (meta && meta.reason === 'wiped_elsewhere') {
        lastStorageInspect = { status: 'unset', canReplaceFromBackup: true };
        lastPersistState = null;
        generatorReturnRoute = 'list';
        restoreReturnRoute = 'unset';
        usedExportFilenames.clear();
      }

      // Q09 / N06 remainder: NEVER consume session.pendingNotice here before async rendering completes.
      // Each target view (locked / unset / list) consumes pendingNotice ONLY when synchronously painted.
      if (nextState === 'locked') {
        // N03: Leave old route immediately before async lock-screen wait lookup
        currentRoute = 'locked-loading';
        showLockedScreen();
      } else if (nextState === 'rechecking') {
        // Q04 remainder: Restore from unset was interrupted before result settled;
        // NEVER show unset ('新しく作る') until storage re-inspection completes.
        currentRoute = 'restore-rechecking';
        runInterruptedRestoreRecheck();
      } else if (nextState === 'unset') {
        showUnsetScreen();
      }
    }
  });

  function handlePostCommitVerifyFailure(err) {
    const isRestore = Boolean(err && err.code === 'RESTORE_VERIFY_FAILED');
    const notice = isRestore
      ? '置換結果を確認できません。再度開いて確認してください。'
      : '結果を確認できません。再度開いて確認してください。';
    session.lock({
      reason: isRestore ? 'restore_verify_failed' : 'post_verify_failed',
      targetState: 'locked',
      notice,
      noticeType: 'error'
    });
  }

  async function readWaitState(channel) {
    try {
      const st = await session.attempts.getChannelState(channel);
      return { remainingMs: st.remainingMs, error: null };
    } catch (err) {
      return {
        remainingMs: 0,
        error: err && err.message ? err.message : '待機情報の読み込みに失敗しました。'
      };
    }
  }

  // --- Clipboard helpers (no auto-clear, reads only on explicit paste/check) ---

  const SHEET_COPY_OK_MSG =
    '表計算用にコピーしました。自動では消えません。貼り付け後はクリップボードにご注意ください。';
  const SHEET_COPY_FALLBACK_MSG =
    'この環境では表形式でコピーできなかったため、通常のテキストとしてコピーしました。自動では消えません。貼り付け後はクリップボードにご注意ください。';

  async function writeClipboardText(text, successMessage) {
    if (!nav.clipboard || typeof nav.clipboard.writeText !== 'function') {
      return {
        ok: false,
        message: 'コピーできません。クリップボードの利用許可を確認してください。'
      };
    }
    try {
      await nav.clipboard.writeText(text);
      return { ok: true, message: successMessage };
    } catch {
      return {
        ok: false,
        message: 'コピーできません。クリップボードの利用許可を確認してください。'
      };
    }
  }

  async function writeClipboardSheet(plainText, htmlText) {
    if (!nav.clipboard) {
      return {
        ok: false,
        message: 'コピーできません。クリップボードの利用許可を確認してください。'
      };
    }
    const ClipboardItemCtor =
      (win && typeof win.ClipboardItem === 'function' && win.ClipboardItem) ||
      (typeof globalThis.ClipboardItem === 'function' ? globalThis.ClipboardItem : null);

    if (
      ClipboardItemCtor &&
      typeof nav.clipboard.write === 'function' &&
      typeof htmlText === 'string' &&
      htmlText.length > 0
    ) {
      try {
        const item = new ClipboardItemCtor({
          'text/plain': new Blob([plainText], { type: 'text/plain' }),
          'text/html': new Blob([htmlText], { type: 'text/html' })
        });
        await nav.clipboard.write([item]);
        return { ok: true, message: SHEET_COPY_OK_MSG };
      } catch {
        // Fall back to plain text below when ClipboardItem / text/html is unsupported or fails
      }
    }

    if (typeof nav.clipboard.writeText === 'function') {
      try {
        await nav.clipboard.writeText(plainText);
        return { ok: true, message: SHEET_COPY_FALLBACK_MSG };
      } catch {
        return {
          ok: false,
          message: 'コピーできません。クリップボードの利用許可を確認してください。'
        };
      }
    }

    return {
      ok: false,
      message: 'コピーできません。クリップボードの利用許可を確認してください。'
    };
  }

  // --- Navigation & Android Back support ---

  function pushRouteHistory(routeName) {
    currentRoute = routeName;
    try {
      if (win.history && typeof win.history.pushState === 'function') {
        win.history.pushState({ myMemoRoute: routeName }, '');
      }
    } catch {
      // ignore history errors in restricted environments
    }
  }

  function handleBackNavigation() {
    // A01: Block all screen transitions while any commit operation is in progress
    if (isCommitting()) {
      return;
    }
    if (modal.isOpen()) {
      if (modal.canCancel()) {
        modal.close(null);
      }
      return;
    }
    if (currentRoute === 'edit' && activeEditorHandle) {
      if (typeof activeEditorHandle.isSaving === 'function' && activeEditorHandle.isSaving()) {
        return;
      }
      handleEditorBack({
        isDirty: activeEditorHandle.isDirty(),
        saveNow: activeEditorHandle.saveNow
      });
      return;
    }
    if (currentRoute === 'generator') {
      session.clearGeneratorResult();
      if (generatorReturnRoute === 'edit') {
        showEditorScreen(editorNoteIdHex, editorDraft);
      } else {
        showListScreen();
      }
      return;
    }
    if (currentRoute === 'backup-export') {
      const downloaded =
        activeExportHandle && typeof activeExportHandle.wasDownloaded === 'function'
          ? activeExportHandle.wasDownloaded()
          : false;
      // Q02 (Principle 6): Synchronously invalidate export view & download buttons before async transition
      if (activeExportHandle && typeof activeExportHandle.invalidate === 'function') {
        activeExportHandle.invalidate();
      }
      currentRoute = 'settings-loading';
      renderLoadingView(appRoot, {
        title: '設定・情報を読み込み中',
        message: '設定画面を読み込んでいます（永続化状態を確認中）…',
        hint: '書き出し用の一時データは破棄済みです。応答に時間がかかる場合はページを再読み込みしてください（再読み込みすると未保存入力は失われ、再読み込み後はロック画面から開き直して状態を確認できます）。'
      });
      session.cancelPendingOps();
      session.clearBackupExportStaging();
      showSettingsScreen(
        downloaded ? null : { type: 'info', text: '書き出しを取り消しました。' }
      );
      return;
    }
    if (currentRoute === 'backup-restore') {
      cancelRestoreAndReturn();
      return;
    }
    if (currentRoute === 'settings') {
      showListScreen();
      return;
    }
    if (currentRoute === 'create') {
      session.cancelPendingOps();
      session.stopTimedWorkflow();
      showUnsetScreen();
    }
  }

  function cancelRestoreAndReturn() {
    if (isCommitting()) return;
    session.cancelPendingOps();
    session.clearRestoreStaging();
    if (session.state !== 'unlocked') {
      session.stopTimedWorkflow();
      session.releaseExclusiveSession();
    }
    returnFromRestore();
  }

  // --- Event listener registration (tracked for clean dispose) ---
  const listenerCleanups = [];
  function addManagedListener(target, eventName, handler, options) {
    if (!target || typeof target.addEventListener !== 'function') return;
    target.addEventListener(eventName, handler, options);
    listenerCleanups.push(() => {
      if (typeof target.removeEventListener === 'function') {
        target.removeEventListener(eventName, handler, options);
      }
    });
  }

  // A01 + C05: popstate blocked during commit; passes to open modal on ANY screen including locked/unset/error
  addManagedListener(win, 'popstate', () => {
    if (isCommitting()) {
      pushRouteHistory(currentRoute);
      return;
    }
    if (modal.isOpen()) {
      if (modal.canCancel()) {
        modal.close(null);
      }
      return;
    }
    if (
      currentRoute !== 'list' &&
      currentRoute !== 'locked' &&
      currentRoute !== 'locked-loading' &&
      currentRoute !== 'settings-loading' &&
      currentRoute !== 'create-finishing' &&
      currentRoute !== 'restore-rechecking' &&
      currentRoute !== 'unset' &&
      currentRoute !== 'error' &&
      currentRoute !== 'boot'
    ) {
      handleBackNavigation();
    }
  });

  // --- Foreground activity & visibility lifecycle (Design 7.3, C05) ---
  // Only genuine user-initiated foreground input updates the inactivity clock (no indiscriminate scroll)
  const USER_ACTIVITY_EVENTS = ['pointerdown', 'keydown', 'compositionend', 'wheel', 'touchmove'];
  for (const evName of USER_ACTIVITY_EVENTS) {
    addManagedListener(
      win,
      evName,
      (ev) => {
        if (!ev || !ev.isTrusted || doc.hidden) return;
        session.recordUserActivity();
      },
      { capture: true, passive: true }
    );
  }

  function handleForegroundReturn() {
    if (disposed) return;
    // Q04 remainder: If interrupted-restore recheck was cancelled by another pagehide,
    // resume runInterruptedRestoreRecheck() directly so restoreCommitInFlight is inherited.
    if (bootNeedsRestart && session.state === 'rechecking') {
      bootNeedsRestart = false;
      runInterruptedRestoreRecheck();
      return;
    }
    // F01: If boot was cancelled by pagehide, restart cleanly
    if (bootNeedsRestart && session.state === 'booting') {
      boot();
      return;
    }
    session.handleResume();
  }

  addManagedListener(doc, 'visibilitychange', () => {
    if (doc.hidden) {
      session.handleHidden();
    } else {
      handleForegroundReturn();
    }
  });

  addManagedListener(win, 'focus', () => {
    if (!doc.hidden) {
      handleForegroundReturn();
    }
  });

  addManagedListener(win, 'pageshow', () => {
    if (!doc.hidden) {
      handleForegroundReturn();
    }
  });

  addManagedListener(win, 'pagehide', () => {
    if (session.state === 'booting' || session.state === 'rechecking') {
      bootNeedsRestart = true;
    }
    // Q01 (Principle 5): Page-leave intervenes across ALL flows (unlock, create, restore, export, etc.)
    session.handlePageHide();
  });

  // --- Shared Wipe-All Execution (Compromise A: single-instance & idle-only precondition + 3-step confirmation + Q07 wipeEpoch) ---

  function showWipeBlockedModal(reasonMessage) {
    modal.open({
      title: '全消しを実行できません',
      bodyNodes: [
        reasonMessage ||
          '他の画面で My Memo が開かれているか、処理が進行中のため全消しを実行できません。他の画面を閉じてから実行してください。'
      ],
      actions: [
        {
          label: '閉じる',
          className: 'btn-primary',
          isDefault: true,
          onClick: () => modal.close('ok')
        }
      ]
    });
  }

  async function checkWipePreconditions() {
    if (hasActiveProcessing()) {
      return {
        ok: false,
        reason: 'active_operation',
        message:
          '現在ほかの処理が進行中のため全消しを実行できません。処理が完了するか中止してから、再度実行してください。'
      };
    }
    const instCheck = await session.checkOtherInstancesForWipe();
    if (!instCheck.ok) {
      return instCheck;
    }
    if (hasActiveProcessing()) {
      return {
        ok: false,
        reason: 'active_operation',
        message:
          '現在ほかの処理が進行中のため全消しを実行できません。処理が完了するか中止してから、再度実行してください。'
      };
    }
    return { ok: true, reason: null, message: null };
  }

  async function triggerWipeAllFlow() {
    if (disposed || isWipePrecheckActive() || isCommitting()) {
      if (!disposed && !isWipePrecheckActive() && isCommitting()) {
        showWipeBlockedModal(
          '現在ほかの処理が進行中のため全消しを実行できません。処理が完了するか中止してから、再度実行してください。'
        );
      }
      return;
    }
    const entryViewEpoch = viewEpoch;
    const entryOp = session.beginOperation();
    activeWipePrecheckOp = entryOp;
    let pre;
    try {
      pre = await checkWipePreconditions();
    } finally {
      if (activeWipePrecheckOp === entryOp) activeWipePrecheckOp = null;
    }
    if (disposed || entryViewEpoch !== viewEpoch || !entryOp.isValid()) return;
    if (!pre.ok) {
      showWipeBlockedModal(pre.message);
      return;
    }

    openWipeAllThreeStepModal(modal, async () => {
      if (disposed || isWipePrecheckActive() || isCommitting()) {
        if (!disposed && !isWipePrecheckActive() && isCommitting()) {
          showWipeBlockedModal(
            '現在ほかの処理が進行中のため全消しを実行できません。処理が完了するか中止してから、再度実行してください。'
          );
        }
        return;
      }
      if (hasActiveProcessing()) {
        showWipeBlockedModal(
          '現在ほかの処理が進行中のため全消しを実行できません。処理が完了するか中止してから、再度実行してください。'
        );
        return;
      }

      await withCommitGuard(async (commitEntry) => {
        const preWipeOp = commitEntry.op;
        const preWipeState = session.state;
        const preWipeErrorInfo =
          preWipeState === 'error'
            ? {
                message:
                  (lastStorageInspect && lastStorageInspect.errorMessage) ||
                  '保管庫を開けません。再読み込みして確認してください。',
                canReplaceFromBackup: Boolean(
                  lastStorageInspect && lastStorageInspect.canReplaceFromBackup
                ),
                canWipe: true
              }
            : null;
        let myLockGen = null;
        let gotLock = false;
        let gotScopeExclusive = false;
        session.beginWipePresenceWatch();
        setPrivacyCurtain(true);
        try {
          // G01: Acquire exclusive session lock BEFORE final solo verification so concurrent
          // unlock/boot/wipe operations are serialized with the check.
          gotLock = await session.acquireExclusiveSession();
          if (gotLock) myLockGen = session.getExclusiveLockGen();
          if (!preWipeOp.isValid()) {
            if (gotLock) await session.releaseExclusiveSessionIfGen(myLockGen);
            if (!doc.hidden) setPrivacyCurtain(false);
            return;
          }
          if (!gotLock) {
            if (!doc.hidden) setPrivacyCurtain(false);
            showWipeBlockedModal(
              '他の画面で My Memo が開かれているため全消しを実行できません。他の画面を閉じてから実行してください。'
            );
            return;
          }

          // G01: Acquire exclusive Web Lock on the DB scope (when Web Locks is available)
          // so solo verification and destructive clear are mutually exclusive with other screens.
          const scopeRes = await session.acquireWipeScopeExclusiveLock();
          gotScopeExclusive = Boolean(scopeRes.acquired);
          if (!preWipeOp.isValid()) {
            if (gotScopeExclusive) {
              gotScopeExclusive = false;
              await session.releaseWipeScopeExclusiveLock();
            }
            await session.releaseExclusiveSessionIfGen(myLockGen);
            if (!doc.hidden) setPrivacyCurtain(false);
            return;
          }
          if (!scopeRes.ok) {
            await session.releaseExclusiveSessionIfGen(myLockGen);
            if (!doc.hidden) setPrivacyCurtain(false);
            showWipeBlockedModal(scopeRes.message);
            return;
          }

          // G01 & G02: Verify idle & solo AFTER holding exclusive locks (re-checks registry,
          // held/pending Web Locks, BroadcastChannel ping/announce, and send/query exceptions).
          if (hasActiveProcessing({ excludeCommitEntry: commitEntry })) {
            if (gotScopeExclusive) {
              gotScopeExclusive = false;
              await session.releaseWipeScopeExclusiveLock();
            }
            await session.releaseExclusiveSessionIfGen(myLockGen);
            if (!doc.hidden) setPrivacyCurtain(false);
            showWipeBlockedModal(
              '現在ほかの処理が進行中のため全消しを実行できません。処理が完了するか中止してから、再度実行してください。'
            );
            return;
          }

          const finalSolo = await session.verifySoloForWipeFinal();
          if (!preWipeOp.isValid()) {
            if (gotScopeExclusive) {
              gotScopeExclusive = false;
              await session.releaseWipeScopeExclusiveLock();
            }
            await session.releaseExclusiveSessionIfGen(myLockGen);
            if (!doc.hidden) setPrivacyCurtain(false);
            return;
          }
          if (!finalSolo.ok) {
            if (gotScopeExclusive) {
              gotScopeExclusive = false;
              await session.releaseWipeScopeExclusiveLock();
            }
            await session.releaseExclusiveSessionIfGen(myLockGen);
            if (!doc.hidden) setPrivacyCurtain(false);
            showWipeBlockedModal(finalSolo.message);
            return;
          }

          if (hasActiveProcessing({ excludeCommitEntry: commitEntry })) {
            if (gotScopeExclusive) {
              gotScopeExclusive = false;
              await session.releaseWipeScopeExclusiveLock();
            }
            await session.releaseExclusiveSessionIfGen(myLockGen);
            if (!doc.hidden) setPrivacyCurtain(false);
            showWipeBlockedModal(
              '現在ほかの処理が進行中のため全消しを実行できません。処理が完了するか中止してから、再度実行してください。'
            );
            return;
          }

          const expectedLeaseOwnerId =
            session.getExclusiveLockMode() === 'storage-lease'
              ? session.getExclusiveLockOwnerId()
              : null;

          // Clear in-memory secrets while keeping exclusive locks until wipe & absence verification finish
          session.lock({
            reason: 'wiping',
            targetState: 'wiping',
            keepExclusiveLock: true
          });
          setPrivacyCurtain(true);
          session.pauseExclusiveLeaseRenewal();
          const wipeOp = session.beginOperation();
          // Rebind commit guard token to post-lock wipeOp & wiping state (F02)
          commitEntry.op = wipeOp;
          commitEntry.isActive = () => session.state === 'wiping' || commitEntry.op.isValid();

          // Clears all 3 stores with final pre-clear solo/generation check (G01),
          // immediately invalidates storage lease & wipe epoch on clear (Q07),
          // and verifies total absence on a fresh DB connection.
          await vaultService.wipeAll({
            checkCancelled: () => wipeOp.assertValid(),
            expectedLeaseOwnerId,
            beforeClear: async () => {
              wipeOp.assertValid();
              const preClearSolo = await session.verifySoloForWipeFinal({
                skipBroadcastProbe: true
              });
              if (!preClearSolo.ok) {
                const err = new Error(preClearSolo.message);
                err.code = 'WIPE_BLOCKED';
                throw err;
              }
            },
            onStorageCleared: () => {
              session.invalidateClearedStorageLease();
              session.attempts.bumpWipeEpoch();
              session.promptNewBackupBanner = false;
            }
          });

          // Safety idempotent cleanup (G05: clear all old-vault display flags & cached state)
          session.invalidateClearedStorageLease();
          session.promptNewBackupBanner = false;
          lastStorageInspect = { status: 'unset', canReplaceFromBackup: true };
          lastPersistState = null;
          generatorReturnRoute = 'list';
          restoreReturnRoute = 'unset';
          usedExportFilenames.clear();

          // ONLY after absence is verified: clear in-memory backoff and notify other tabs
          session.attempts.clearInMemoryDeadlines();
          session.notifyBroadcast('wiped');
          if (gotScopeExclusive) {
            gotScopeExclusive = false;
            await session.releaseWipeScopeExclusiveLock();
          }
          session.state = 'wiped';
          session.lock({
            reason: 'wiped',
            targetState: 'unset',
            notice: 'この端末のMy Memoのデータを全て消しました。',
            noticeType: 'ok'
          });
          if (!doc.hidden) setPrivacyCurtain(false);
        } catch (err) {
          if (gotScopeExclusive) {
            gotScopeExclusive = false;
            await session.releaseWipeScopeExclusiveLock();
          }
          await session.releaseExclusiveSessionIfGen(myLockGen);
          if (!doc.hidden) setPrivacyCurtain(false);
          if (err && err.code === 'WIPE_BLOCKED') {
            if (session.state === 'wiping') {
              if (preWipeErrorInfo) {
                showErrorScreen(preWipeErrorInfo);
              } else {
                session.state = 'locked';
                await showLockedScreen();
              }
            }
            showWipeBlockedModal(err.message);
            return;
          }
          // Q07(3): Transition cleanly out of 'wiping' into 'error' via showErrorScreen
          showErrorScreen({
            message:
              err && err.message
                ? err.message
                : '全消しの完了を確認できませんでした。再確認してください。',
            canReplaceFromBackup: false,
            canWipe: true
          });
        } finally {
          if (gotScopeExclusive) {
            gotScopeExclusive = false;
            await session.releaseWipeScopeExclusiveLock();
          }
          session.endWipePresenceWatch();
        }
      });
    });
  }

  // Q04 remainder: Re-inspect storage when empty-vault restore is interrupted before result returns.
  // Never displays unset ('新しく作る') while storage state or in-flight commit outcome is unknown.
  async function runInterruptedRestoreRecheck(notice = null) {
    const myViewEpoch = ++viewEpoch;
    const mySessionEpoch = session.epoch;
    const recheckOp = session.beginOperation();
    const stopTrack = trackActiveOp('restore-recheck', recheckOp);
    cleanupCurrentView();
    currentRoute = 'restore-rechecking';

    renderLoadingView(appRoot, {
      title: '復元の状態を確認中',
      message: '復元処理が中断されました。保存状態を再確認しています…',
      hint: '再確認が終わるまで初回画面は表示しません。画面上の未保存入力はすでに破棄されています。確認結果により、復元の保存が完了していればロック画面へ、未保存（空）であれば初回画面へ戻ります。応答に時間がかかる場合はページを再読み込みし、ロック画面になった場合は復元したバックアップのパスフレーズで開いてメモ件数を確認してください。'
    });
    if (!doc.hidden) setPrivacyCurtain(false);

    try {
      let info = await vaultService.inspectStorageState();
      if (
        disposed ||
        myViewEpoch !== viewEpoch ||
        session.epoch !== mySessionEpoch ||
        !recheckOp.isValid()
      ) {
        if (session.state === 'rechecking') bootNeedsRestart = true;
        return;
      }

      // If storage still looks empty while the interrupted commitRestore call has not settled yet,
      // wait until the in-flight commit settles before concluding unset vs locked.
      while (info.status === 'unset' && restoreCommitInFlight) {
        const pending = restoreCommitInFlight;
        await pending.settled;
        if (
          disposed ||
          myViewEpoch !== viewEpoch ||
          session.epoch !== mySessionEpoch ||
          !recheckOp.isValid()
        ) {
          if (session.state === 'rechecking') bootNeedsRestart = true;
          return;
        }
        info = await vaultService.inspectStorageState();
        if (
          disposed ||
          myViewEpoch !== viewEpoch ||
          session.epoch !== mySessionEpoch ||
          !recheckOp.isValid()
        ) {
          if (session.state === 'rechecking') bootNeedsRestart = true;
          return;
        }
      }

      lastStorageInspect = info;
      if (info.status === 'locked') {
        session.state = 'locked';
        // G03: Lift curtain when visible at recheck completion (never while hidden — Q03)
        if (!doc.hidden) setPrivacyCurtain(false);
        await showLockedScreen(notice);
        if (!disposed && session.epoch === mySessionEpoch && session.state === 'locked' && !doc.hidden) {
          setPrivacyCurtain(false);
        }
      } else if (info.status === 'unset') {
        session.state = 'unset';
        showUnsetScreen(notice);
        if (!doc.hidden) setPrivacyCurtain(false);
      } else if (info.status === 'unsupported_version') {
        showErrorScreen({
          message: info.errorMessage,
          canReplaceFromBackup: false,
          canWipe: false
        });
        if (!doc.hidden) setPrivacyCurtain(false);
      } else {
        showErrorScreen({
          message: info.errorMessage,
          canReplaceFromBackup: info.status === 'corrupted' ? info.canReplaceFromBackup : false,
          canWipe: info.status === 'corrupted'
        });
        if (!doc.hidden) setPrivacyCurtain(false);
      }
    } catch (err) {
      if (disposed || myViewEpoch !== viewEpoch || session.epoch !== mySessionEpoch) return;
      showErrorScreen({
        message:
          err && err.message
            ? err.message
            : '復元後の保存状態を確認できませんでした。再読み込みして確認してください。',
        canReplaceFromBackup: false,
        canWipe: false
      });
      if (!doc.hidden) setPrivacyCurtain(false);
    } finally {
      stopTrack();
    }
  }

  // --- Screen Transitions ---

  async function boot() {
    const myBootSeq = ++bootSeq;
    const myViewEpoch = ++viewEpoch;
    bootNeedsRestart = false;
    session.state = 'booting';
    cleanupCurrentView();
    currentRoute = 'boot';
    // Q12 & F01: Render visible boot progress & accurate recovery guidance (never hidden behind curtain when visible)
    renderLoadingView(appRoot, {
      title: 'My Memo',
      message: '保管庫の状態と排他ロックを確認しています…',
      hint: 'メモ本文の変更は行っていません（起動確認のため、排他ロックの取得・解放や前回中断分の待機記録の精算のみ行う場合があります）。未保存の入力はありません。応答に時間がかかる場合はページを再読み込みして、初回画面またはロック画面で状態を確認してください。'
    });
    setPrivacyCurtain(Boolean(doc.hidden));

    const bootOp = session.beginOperation();
    // G04: Generation-bound boot tracking — stops counting immediately once superseded, cancelled, or handed off to locked/unset/error
    const stopBootTrack = trackActiveOp(
      'boot',
      bootOp,
      () =>
        myBootSeq === bootSeq &&
        myViewEpoch === viewEpoch &&
        bootOp.isValid() &&
        session.state === 'booting'
    );

    try {
      const info = await vaultService.inspectStorageState();
      if (disposed || myViewEpoch !== viewEpoch || !bootOp.isValid()) {
        if (!disposed && myBootSeq === bootSeq && session.state === 'booting') {
          bootNeedsRestart = true;
        }
        return;
      }
      lastStorageInspect = info;

      if (info.status === 'db_error') {
        if (!doc.hidden) setPrivacyCurtain(false);
        showErrorScreen({
          message: info.errorMessage,
          canReplaceFromBackup: false,
          canWipe: false
        });
        return;
      }

      // C01 & F03: Query storage persist state at startup via unified sequence/generation guard
      const bootPersistQuery = beginPersistQuery(bootOp);
      try {
        const queriedPersist = await queryStoragePersistState(store);
        if (disposed || myViewEpoch !== viewEpoch || !bootOp.isValid()) {
          if (!disposed && myBootSeq === bootSeq && session.state === 'booting') {
            bootNeedsRestart = true;
          }
          return;
        }
        bootPersistQuery.commit(queriedPersist, { checkExtra: () => myViewEpoch === viewEpoch });
      } catch {
        if (disposed || myViewEpoch !== viewEpoch || !bootOp.isValid()) {
          if (!disposed && myBootSeq === bootSeq && session.state === 'booting') {
            bootNeedsRestart = true;
          }
          return;
        }
        bootPersistQuery.commit(null, { checkExtra: () => myViewEpoch === viewEpoch });
      }

      // B07 & B08: Acquire exclusive lock BEFORE reconciling interrupted attempts, and surface any errors
      let startupNotice = null;
      const gotLock = await session.acquireExclusiveSession();
      const bootLockGen = gotLock ? session.getExclusiveLockGen() : null;
      if (disposed || myViewEpoch !== viewEpoch || !bootOp.isValid()) {
        if (gotLock) await session.releaseExclusiveSessionIfGen(bootLockGen);
        if (!disposed && myBootSeq === bootSeq && session.state === 'booting') {
          bootNeedsRestart = true;
        }
        return;
      }
      if (!gotLock) {
        startupNotice = {
          type: 'warn',
          text: 'ほかの画面で開いています。そちらをロックしてから操作してください。'
        };
      } else {
        try {
          const rec = await session.attempts.reconcileInterruptedAttempts({
            checkCancelled: () => bootOp.assertValid()
          });
          if (rec.interrupted) {
            startupNotice = { type: 'warn', text: '前回の確認が中断されました。' };
          }
        } catch (err) {
          if (!err || err.code !== 'CANCELLED') {
            startupNotice = {
              type: 'error',
              text: `待機記録の読み込みまたは中断精算に失敗しました（${err && err.message ? err.message : 'データベースエラー'}）。再読み込みして確認してください。`
            };
          }
        } finally {
          await session.releaseExclusiveSessionIfGen(bootLockGen);
        }
      }
      if (disposed || myViewEpoch !== viewEpoch || !bootOp.isValid()) {
        if (!disposed && myBootSeq === bootSeq && session.state === 'booting') {
          bootNeedsRestart = true;
        }
        return;
      }

      if (!doc.hidden) setPrivacyCurtain(false);

      if (info.status === 'unset') {
        // Q04 remainder: Even if boot() is invoked while an interrupted restore commit is still
        // pending, NEVER display unset ('新しく作る') until the in-flight commit settles.
        if (restoreCommitInFlight) {
          session.state = 'rechecking';
          currentRoute = 'restore-rechecking';
          await runInterruptedRestoreRecheck(startupNotice);
          return;
        }
        session.state = 'unset';
        showUnsetScreen(startupNotice);
      } else if (info.status === 'locked') {
        session.state = 'locked';
        await showLockedScreen(startupNotice);
      } else if (info.status === 'unsupported_version') {
        session.state = 'error';
        showErrorScreen({
          message: info.errorMessage,
          canReplaceFromBackup: false,
          canWipe: false
        });
      } else {
        session.state = 'error';
        showErrorScreen({
          message: info.errorMessage,
          canReplaceFromBackup: info.canReplaceFromBackup,
          canWipe: true
        });
      }
    } finally {
      stopBootTrack();
    }
  }

  function showUnsetScreen(notice = null) {
    // N03 & Q04: Never render unset/initial setup screen while vault is locked, restoring, rechecking,
    // or while an interrupted restore commit is still unsettled.
    if (session.state === 'locked' || session.state === 'restore_committed') {
      showLockedScreen(notice);
      return;
    }
    if (session.state === 'restoring' || session.state === 'rechecking') {
      return;
    }
    if (restoreCommitInFlight) {
      session.state = 'rechecking';
      currentRoute = 'restore-rechecking';
      runInterruptedRestoreRecheck(notice);
      return;
    }
    viewEpoch += 1;
    cleanupCurrentView();
    currentRoute = 'unset';
    session.stopTimedWorkflow();
    const queued = peekSessionPendingNotice('info');
    const primaryNotice = notice || queued;
    const secondaryNotice = notice && queued && notice.text !== queued.text ? queued : null;
    renderUnsetView(appRoot, {
      notice: primaryNotice,
      secondaryNotice,
      onCreateNew: () => showCreateScreen(),
      onRestore: () => {
        restoreReturnRoute = 'unset';
        showRestoreScreen({ hasExistingVault: false, currentCountKnown: true, currentCount: 0 });
      }
    });
    if (queued) {
      consumeSessionPendingNotice(queued.text);
    }
  }

  function showCreateScreen() {
    viewEpoch += 1;
    cleanupCurrentView();
    pushRouteHistory('create');
    // B05: Apply default 30-min auto-lock timer during initial vault setup input
    session.startTimedWorkflow('create');

    const createHandle = renderCreateVaultView(appRoot, {
      onBack: () => {
        if (isCommitting()) return;
        session.cancelPendingOps();
        session.stopTimedWorkflow();
        showUnsetScreen();
      },
      onSubmit: async (passphrase, confirmPassphrase) => {
        return withCommitGuard(async (commitEntry) => {
          // Principle 1: Capture operation generation BEFORE awaiting exclusive lock
          const op = commitEntry.op;
          const stopTrack = trackActiveOp('create', op);
          const startWipeEpoch =
            typeof store.getWipeEpoch === 'function' ? store.getWipeEpoch() : null;
          let gotLock = false;
          let myLockGen = null;
          try {
            gotLock = await session.acquireExclusiveSession();
            if (gotLock) myLockGen = session.getExclusiveLockGen();
            if (!op.isValid()) {
              if (gotLock) await session.releaseExclusiveSessionIfGen(myLockGen);
              return { handled: true };
            }
            if (!gotLock) {
              throw new Error('ほかの画面で開いています。そちらをロックしてください。');
            }
            const created = await vaultService.createVault({
              passphrase,
              confirmPassphrase,
              checkCancelled: () => op.assertValid()
            });
            if (startWipeEpoch === null || store.getWipeEpoch() === startWipeEpoch) {
              lastStorageInspect = { status: 'locked', canReplaceFromBackup: true };
            }
            if (!op.isValid() || !session.hasExclusiveLock()) {
              disposeSessionData(created);
              // Principle 8: Only lock same-epoch session (or stale 'unset' after commit)
              if (session.epoch === op.epoch) {
                if (session.state !== 'locked') {
                  session.lock({ reason: 'stale_create', targetState: 'locked' });
                }
              } else if (session.state === 'unset') {
                session.lock({ reason: 'stale_create', targetState: 'locked' });
              }
              return { handled: true };
            }
            // G05: A newly created vault must never inherit an old passphrase-change banner
            session.promptNewBackupBanner = false;
            session.activateUnlockedSession(created);
            // Q12: Show clear in-progress state + long-wait guidance while Storage Persist is pending
            currentRoute = 'create-finishing';
            renderLoadingView(appRoot, {
              title: '保管庫の作成完了処理中',
              message: '保管庫の作成と保存は完了しています。保存領域の永続化状態を確認しています…',
              hint: '応答に時間がかかる場合はページを再読み込みして確認してください（保管庫自体は保存済みです。再読み込みすると画面上の未保存入力は失われますが、再読み込み後に設定したパスフレーズで開いて結果を確認できます）。'
            });
            // F03: Guard lastPersistState assignment behind sequence + op generation + state checks
            const pq = beginPersistQuery(op);
            const persistState = await requestStoragePersist(store);
            if (!op.isValid() || session.state !== 'unlocked' || !session.hasExclusiveLock()) {
              return { handled: true };
            }
            pq.commit(persistState, {
              checkExtra: () => session.state === 'unlocked' && session.hasExclusiveLock()
            });
            showSetupDoneScreen(persistState);
            return { handled: true };
          } catch (err) {
            // B02: Unify post-commit verification failure to lock + reload screen without writing to old view
            if (isPostCommitVerifyError(err)) {
              if (session.epoch === op.epoch || session.state === 'unset') {
                handlePostCommitVerifyFailure(err);
              }
              return { handled: true };
            }
            // Pre-commit error: release lock and keep create screen mounted so error displays in-place
            if (gotLock) {
              await session.releaseExclusiveSessionIfGen(myLockGen);
            }
            throw err;
          } finally {
            stopTrack();
          }
        });
      }
    });
    activeViewCleanup = createHandle && createHandle.cleanup ? createHandle.cleanup : null;
  }

  function showSetupDoneScreen(persistState) {
    if (session.state !== 'unlocked' || !session.data || !session.hasExclusiveLock()) {
      session.lock({ reason: 'guard' });
      return;
    }
    viewEpoch += 1;
    cleanupCurrentView();
    currentRoute = 'setup-done';
    renderSetupDoneView(appRoot, {
      persistState,
      onContinue: () => showListScreen(),
      onLock: () => session.lock({ reason: 'manual' })
    });
  }

  async function showLockedScreen(notice = null) {
    const myViewEpoch = ++viewEpoch;
    const mySessionEpoch = session.epoch;
    cleanupCurrentView();
    session.stopTimedWorkflow();
    // N03: Clear old route immediately while waiting for async wait-state read
    currentRoute = 'locked-loading';
    // Q12: Show clear loading status + long-wait guidance (including pending-notice reload caveat when applicable)
    const hasPendingNotice = Boolean(notice || session.pendingNotice);
    const baseLockedHint =
      'ロック自体は完了しており、鍵・メモ表示・未保存の入力はすでに破棄済みです。応答に時間がかかる場合はページを再読み込みし、ロック画面が表示されることを確認してください。';
    renderLoadingView(appRoot, {
      title: 'ロック中',
      message: '待機状態を確認しています…',
      hint: hasPendingNotice
        ? `${baseLockedHint}なお、表示待ちの通知がある場合は再読み込みすると失われることがあります。`
        : baseLockedHint
    });

    const initWait = await readWaitState('a');
    if (
      disposed ||
      myViewEpoch !== viewEpoch ||
      session.epoch !== mySessionEpoch ||
      session.state !== 'locked'
    ) {
      return;
    }

    // Q09 / N06 remainder: Consume queued pendingNotice ONLY right when lock screen actually renders
    const queued = peekSessionPendingNotice('info');
    const primaryNotice = notice || queued;
    const secondaryNotice = notice && queued && notice.text !== queued.text ? queued : null;

    const handle = renderLockedView(appRoot, {
      notice: primaryNotice,
      secondaryNotice,
      initialWaitMs: initWait.remainingMs,
      initialWaitError: initWait.error,
      getWaitMs: async () => (await readWaitState('a')).remainingMs,
      getWaitState: () => readWaitState('a'),
      onBeginUnlockAttempt: () => {
        const op = session.beginOperation();
        const stopTrack = trackActiveOp('unlock-wait', op);
        const endUnlock = session.beginUnlocking(op);
        return {
          op,
          end: () => {
            stopTrack();
            endUnlock();
          }
        };
      },
      onCancelUnlock: () => {
        session.cancelPendingOps();
      },
      onUnlock: async (passphrase, onProgress, existingOp = null) => {
        // N04 & Q01 (Principles 1 & 5): Capture generation BEFORE awaiting exclusive lock acquisition
        const op = existingOp || session.beginOperation();
        const stopTrack = trackActiveOp('unlock', op);
        const endUnlock = session.beginUnlocking(op);
        let myLockGen = null;
        try {
          const gotLock = await session.acquireExclusiveSession();
          if (gotLock) myLockGen = session.getExclusiveLockGen();
          if (!op.isValid() || session.state !== 'locked') {
            if (gotLock) {
              await session.releaseExclusiveSessionIfGen(myLockGen);
            }
            throw new CryptoError('CANCELLED', '処理を中止しました。');
          }
          if (!gotLock) {
            throw new Error('ほかの画面で開いています。そちらをロックしてください。');
          }
          let postAttemptsErr = null;
          try {
            const unlocked = await session.attempts.runProtectedAuth(
              'a',
              () =>
                vaultService.unlockVault({
                  passphrase,
                  onProgress,
                  checkCancelled: () => op.assertValid()
                }),
              {
                checkCancelled: () => op.assertValid(),
                onPostSuccessAttemptsError: (err) => {
                  postAttemptsErr = err;
                }
              }
            );
            if (!op.isValid() || session.state !== 'locked' || !session.hasExclusiveLock()) {
              disposeSessionData(unlocked);
              await session.releaseExclusiveSessionIfGen(myLockGen);
              throw new CryptoError('CANCELLED', '処理を中止しました。');
            }
            const unlockNotice = postAttemptsErr
              ? `ロックを解除しました。（注意：付随する待機記録の更新には失敗しました：${postAttemptsErr.message || '保存エラー'}）`
              : null;
            session.activateUnlockedSession(unlocked, {
              notice: unlockNotice,
              noticeType: postAttemptsErr ? 'warn' : null
            });
            showListScreen();
          } catch (err) {
            await session.releaseExclusiveSessionIfGen(myLockGen);
            if (err && err.code === 'CORRUPT_VAULT') {
              if (!op.isValid() || session.state !== 'locked') {
                throw new CryptoError('CANCELLED', '処理を中止しました。');
              }
              const inspected = await vaultService.inspectStorageState();
              if (!op.isValid() || session.state !== 'locked') {
                throw new CryptoError('CANCELLED', '処理を中止しました。');
              }
              lastStorageInspect = inspected;
              // Q06 (Principle 10): showErrorScreen sets session.state = 'error' consistently
              showErrorScreen({
                message: err.message,
                canReplaceFromBackup: lastStorageInspect
                  ? lastStorageInspect.canReplaceFromBackup !== false
                  : true,
                canWipe: true
              });
              return;
            }
            throw err;
          }
        } finally {
          stopTrack();
          endUnlock();
        }
      },
      onRestoreReplace: async () => {
        const myEpoch = viewEpoch;
        const navOp = session.beginOperation();
        const stopTrack = trackActiveOp('restore-nav', navOp);
        try {
          const inspected = await vaultService.inspectStorageState();
          if (disposed || myEpoch !== viewEpoch || !navOp.isValid() || session.state !== 'locked') return;
          lastStorageInspect = inspected;
          restoreReturnRoute = 'locked';
          showRestoreScreen({
            hasExistingVault: true,
            currentCountKnown: false,
            currentCount: null
          });
        } finally {
          stopTrack();
        }
      },
      onWipeAll: () => triggerWipeAllFlow()
    });

    if (queued) {
      consumeSessionPendingNotice(queued.text);
    }
    currentRoute = 'locked';
    activeViewCleanup = handle.cleanup;
    if (!doc.hidden) setPrivacyCurtain(false);
  }

  function showErrorScreen({ message, canReplaceFromBackup, canWipe }) {
    viewEpoch += 1;
    cleanupCurrentView();
    // Q06 & Q07(3) (Principle 10): Unify state assignment across all paths entering error screen
    session.state = 'error';
    currentRoute = 'error';
    session.stopTimedWorkflow();
    const errHandle = renderErrorView(appRoot, {
      message,
      canReplaceFromBackup,
      canWipe,
      onRetry: () => boot(),
      onRestoreReplace: async () => {
        const myEpoch = viewEpoch;
        const navOp = session.beginOperation();
        const stopTrack = trackActiveOp('restore-nav', navOp);
        try {
          const inspected = await vaultService.inspectStorageState();
          if (disposed || myEpoch !== viewEpoch || !navOp.isValid() || session.state !== 'error') return;
          lastStorageInspect = inspected;
          restoreReturnRoute = 'error';
          showRestoreScreen({
            hasExistingVault: true,
            currentCountKnown: false,
            currentCount: null
          });
        } finally {
          stopTrack();
        }
      },
      onWipeAll: () => triggerWipeAllFlow()
    });
    activeViewCleanup = errHandle && errHandle.cleanup ? errHandle.cleanup : null;
  }

  function showListScreen(notice = null) {
    if (session.state !== 'unlocked' || !session.data || !session.hasExclusiveLock()) {
      session.lock({ reason: 'guard' });
      return;
    }
    viewEpoch += 1;
    cleanupCurrentView();
    currentRoute = 'list';
    editorDraft = null;
    editorNoteIdHex = null;

    // Q09 / N06 remainder: Never discard queued pendingNotice when an explicit notice
    // (e.g. '保存済み' or '削除しました。') is also passed — display both and consume only once rendered.
    const queued = peekSessionPendingNotice('ok');
    const primaryNotice = notice || queued;
    const secondaryNotice = notice && queued && notice.text !== queued.text ? queued : null;

    const listEpoch = viewEpoch;
    const listHandle = renderListView(appRoot, {
      archiveOpen,
      onArchiveViewChange: (value) => { archiveOpen = value; },
      favoritesOnly,
      onFilterChange: (value) => { favoritesOnly = value; },
      onOrganize: async (idHex, action) => {
        if (isCommitting() || listEpoch !== viewEpoch || !session.recordUserActivity() ||
            session.state !== 'unlocked' || !session.data || !session.hasExclusiveLock()) return null;
        return withCommitGuard(async ({ op }) => {
          try {
            const result = await vaultService.organizeNote(session.data, idHex, action, {
              checkCancelled: () => op.assertValid()
            });
            if (!op.isValid() || !session.hasExclusiveLock() || listEpoch !== viewEpoch) return null;
            session.updateSessionData(result.sessionData);
            return session.data.notes;
          } catch (err) {
            if (isPostCommitVerifyError(err)) {
              if (session.epoch === op.epoch) handlePostCommitVerifyFailure(err);
              return null;
            }
            if (err?.code === 'CANCELLED') return null;
            throw err;
          }
        });
      },
      notes: session.data.notes,
      searchQuery: session.searchQuery,
      notice: primaryNotice,
      secondaryNotice,
      showBackupPrompt: session.promptNewBackupBanner,
      onSearchChange: (q) => {
        session.searchQuery = q;
      },
      onNewNote: () => showEditorScreen(null, null),
      onOpenNote: (idHex) =>
        showEditorScreen(idHex, null, {
          searchQuery: session.searchQuery && session.searchQuery.length > 0 ? session.searchQuery : ''
        }),
      onOpenGenerator: () => {
        if (isCommitting()) return;
        generatorReturnRoute = 'list';
        showGeneratorScreen(false);
      },
      onOpenSettings: () => { if (!isCommitting()) showSettingsScreen(); },
      onOpenBackup: () => {
        session.promptNewBackupBanner = false;
        showBackupExportScreen();
      },
      onLock: () => session.lock({ reason: 'manual' })
    });
    if (queued) {
      consumeSessionPendingNotice(queued.text);
    }
    activeListHandle = listHandle;
    activeViewCleanup = listHandle && listHandle.cleanup ? listHandle.cleanup : null;
  }

  function handleEditorBack({ isDirty, saveNow }) {
    if (isCommitting()) return;
    if (!isDirty) {
      editorDraft = null;
      editorNoteIdHex = null;
      showListScreen();
      return;
    }
    modal.open({
      title: '未保存の変更があります',
      bodyNodes: ['このまま戻ると未保存の変更は破棄されます。どうしますか？'],
      actions: [
        {
          label: '編集を続ける',
          className: 'btn-secondary',
          isDefault: true,
          onClick: () => modal.close('continue')
        },
        {
          label: '破棄する',
          className: 'btn-danger',
          onClick: () => {
            modal.close('discard');
            editorDraft = null;
            editorNoteIdHex = null;
            showListScreen();
          }
        },
        {
          label: '保存する',
          className: 'btn-primary',
          onClick: async () => {
            modal.close('save');
            const ok = await saveNow();
            if (ok && session.state === 'unlocked') {
              editorDraft = null;
              editorNoteIdHex = null;
              showListScreen({ type: 'ok', text: '保存済み' });
            }
          }
        }
      ]
    });
  }

  function showEditorScreen(noteIdHex, draft = null, { notice = null, searchQuery = '' } = {}) {
    if (session.state !== 'unlocked' || !session.data || !session.hasExclusiveLock()) {
      session.lock({ reason: 'guard' });
      return;
    }
    const myEditViewEpoch = ++viewEpoch;
    cleanupCurrentView();
    pushRouteHistory('edit');
    editorNoteIdHex = noteIdHex;
    editorDraft = draft;

    const note = noteIdHex ? session.data.notes.find((n) => n.idHex === noteIdHex) || null : null;

    activeEditorHandle = renderEditorView(appRoot, {
      note,
      draft,
      initialNotice: notice,
      searchQuery: !draft && typeof searchQuery === 'string' ? searchQuery : '',
      onDraftChange: (nextDraft) => {
        editorDraft = nextDraft;
      },
      onSave: async ({ noteId, title, body }) => {
        if (!session.recordUserActivity()) {
          return null;
        }
        if (
          myEditViewEpoch !== viewEpoch ||
          session.state !== 'unlocked' ||
          !session.data ||
          !session.hasExclusiveLock()
        ) {
          if (session.state === 'unlocked') session.lock({ reason: 'guard' });
          return null;
        }
        return withCommitGuard(async (commitEntry) => {
          const op = commitEntry.op;
          const stopTrack = trackActiveOp('save', op);
          try {
            const res = await vaultService.saveNote(session.data, {
              noteId,
              title,
              body,
              checkCancelled: () => op.assertValid()
            });
            if (
              !op.isValid() ||
              myEditViewEpoch !== viewEpoch ||
              session.state !== 'unlocked' ||
              !session.hasExclusiveLock()
            ) {
              return null;
            }
            session.updateSessionData(res.sessionData);
            editorNoteIdHex = res.savedNote.idHex;
            editorDraft = null;
            // B01: Return saved note for in-place UI update without discarding any displayed input
            return res.savedNote;
          } catch (err) {
            if (isPostCommitVerifyError(err)) {
              if (session.epoch === op.epoch) {
                handlePostCommitVerifyFailure(err);
              }
              return null;
            }
            if (err && err.code === 'CANCELLED') {
              return null;
            }
            throw err;
          } finally {
            stopTrack();
          }
        });
      },
      onDelete: ({ note: targetNote, heading, hasUnsavedChanges }) => {
        if (isCommitting() || myEditViewEpoch !== viewEpoch) return;
        const warningText = hasUnsavedChanges
          ? 'このメモを削除します。元に戻せません。未保存の変更も失われます。'
          : 'このメモを削除します。元に戻せません。';
        let delBtnRef = null;
        let cancelBtnRef = null;
        modal.open({
          title: 'メモを削除',
          bodyNodes: [`対象：${heading}`, warningText],
          actions: [
            {
              label: '取消',
              className: 'btn-secondary',
              isDefault: true,
              ref: (b) => {
                cancelBtnRef = b;
              },
              onClick: () => {
                if (!isCommitting()) modal.close('cancel');
              }
            },
            {
              label: '削除する',
              className: 'btn-danger',
              ref: (b) => {
                delBtnRef = b;
              },
              onClick: async () => {
                if (isCommitting()) return;
                modal.setAllowCancel(false);
                if (delBtnRef) {
                  delBtnRef.disabled = true;
                  delBtnRef.textContent = '削除中…';
                }
                if (cancelBtnRef) cancelBtnRef.disabled = true;
                await withCommitGuard(async (commitEntry) => {
                  const op = commitEntry.op;
                  const stopTrack = trackActiveOp('delete', op);
                  try {
                    if (
                      myEditViewEpoch !== viewEpoch ||
                      session.state !== 'unlocked' ||
                      !session.data ||
                      !session.hasExclusiveLock()
                    ) {
                      if (session.state === 'unlocked') session.lock({ reason: 'guard' });
                      return;
                    }
                    const res = await vaultService.deleteNote(session.data, targetNote.noteId, {
                      checkCancelled: () => op.assertValid()
                    });
                    if (
                      !op.isValid() ||
                      myEditViewEpoch !== viewEpoch ||
                      session.state !== 'unlocked' ||
                      !session.hasExclusiveLock()
                    ) {
                      return;
                    }
                    modal.close('delete', { silent: true });
                    session.updateSessionData(res.sessionData);
                    editorDraft = null;
                    editorNoteIdHex = null;
                    showListScreen({ type: 'ok', text: '削除しました。' });
                  } catch (err) {
                    if (isPostCommitVerifyError(err)) {
                      if (session.epoch === op.epoch) {
                        handlePostCommitVerifyFailure(err);
                      }
                      return;
                    }
                    // Q10 (Principle 2 & 3): Re-check generation, viewEpoch, route & unlocked state
                    // before touching or opening modals so stale failures never overlay lock screen.
                    if (
                      disposed ||
                      !op.isValid() ||
                      myEditViewEpoch !== viewEpoch ||
                      session.state !== 'unlocked' ||
                      currentRoute !== 'edit'
                    ) {
                      return;
                    }
                    modal.close('error', { silent: true });
                    if (err && err.code === 'CANCELLED') return;
                    modal.open({
                      title: '削除できませんでした',
                      bodyNodes: [
                        err && err.message
                          ? err.message
                          : 'メモの削除に失敗しました。データは維持されています。'
                      ],
                      actions: [
                        {
                          label: '閉じる',
                          className: 'btn-primary',
                          isDefault: true,
                          onClick: () => modal.close('ok')
                        }
                      ]
                    });
                  } finally {
                    stopTrack();
                  }
                });
              }
            }
          ]
        });
      },
      onReadClipboard: async () => {
        if (myEditViewEpoch !== viewEpoch || !session.recordUserActivity() ||
            session.state !== 'unlocked' || !session.hasExclusiveLock()) return null;
        const text = await nav.clipboard.readText();
        if (myEditViewEpoch !== viewEpoch || !session.recordUserActivity() ||
            session.state !== 'unlocked' || !session.hasExclusiveLock()) return null;
        return text;
      },
      onCopyPart: (part) => writeClipboardText(part, 'コピーしました。'),
      onCopyFull: (fullText) =>
        writeClipboardText(
          fullText,
          '全文をコピーしました。自動では消えません。貼り付け後はクリップボードにご注意ください。'
        ),
      onCopySheet: (fullText) => writeClipboardSheet(fullText, buildSheetCopyHtml(fullText)),
      onOpenGeneratorInsert: (currentDraft) => {
        if (isCommitting()) return;
        editorDraft = currentDraft;
        generatorReturnRoute = 'edit';
        showGeneratorScreen(true);
      },
      onBack: (info) => handleEditorBack(info),
      onLock: () => session.lock({ reason: 'manual' })
    });
    activeViewCleanup = activeEditorHandle && activeEditorHandle.cleanup ? activeEditorHandle.cleanup : null;
  }

  function showGeneratorScreen(canInsert) {
    if (session.state !== 'unlocked' || !session.data || !session.hasExclusiveLock()) {
      session.lock({ reason: 'guard' });
      return;
    }
    viewEpoch += 1;
    cleanupCurrentView();
    pushRouteHistory('generator');

    const genHandle = renderGeneratorView(appRoot, {
      canInsert,
      onResultChange: (val) => {
        session.generatorResult = val;
      },
      onCopyPassword: (pw) =>
        writeClipboardText(
          pw,
          '生成したパスワードをコピーしました。自動では消えません。貼り付け後はクリップボードにご注意ください。'
        ),
      onInsertPassword: (pw) => {
        session.clearGeneratorResult();
        const base = editorDraft || { title: '', body: '', selectionStart: 0, selectionEnd: 0 };
        const start = Math.max(0, Math.min(base.selectionStart ?? base.body.length, base.body.length));
        const end = Math.max(start, Math.min(base.selectionEnd ?? start, base.body.length));
        const nextBody = base.body.slice(0, start) + pw + base.body.slice(end);
        const nextDraft = {
          title: base.title,
          body: nextBody,
          dirty: true,
          cursorAfterInsert: start + pw.length
        };
        showEditorScreen(editorNoteIdHex, nextDraft);
      },
      onBack: () => {
        session.clearGeneratorResult();
        if (canInsert) {
          showEditorScreen(editorNoteIdHex, editorDraft);
        } else {
          showListScreen();
        }
      },
      onLock: () => session.lock({ reason: 'manual' })
    });
    activeViewCleanup = genHandle && genHandle.cleanup ? genHandle.cleanup : null;
  }

  async function showSettingsScreen(notice = null, { loadingHint = null } = {}) {
    if (session.state !== 'unlocked' || !session.data || !session.hasExclusiveLock()) {
      session.lock({ reason: 'guard' });
      return;
    }

    // Q12: Show settings-loading guidance on ALL paths entering settings (from list, export, or restore cancel).
    // When triggered from list, show non-destructive status inside list so user can still navigate to editor (N02).
    if (
      currentRoute === 'list' &&
      activeListHandle &&
      typeof activeListHandle.showLoadingNotice === 'function'
    ) {
      activeListHandle.showLoadingNotice({
        type: 'info',
        text: '設定画面を読み込んでいます（永続化状態を確認中）… 設定内容の変更はまだ行っていません。応答に時間がかかる場合は他の操作へ移るかページを再読み込みしてください（再読み込みすると画面上の未保存入力は失われ、再読み込み後はロック画面から開き直して状態を確認できます）。'
      });
    } else if (currentRoute !== 'settings-loading') {
      cleanupCurrentView();
      currentRoute = 'settings-loading';
      renderLoadingView(appRoot, {
        title: '設定・情報を読み込み中',
        message: '設定画面を読み込んでいます（永続化状態を確認中）…',
        hint:
          loadingHint ||
          '設定内容の変更はまだ行っていません。応答に時間がかかる場合はページを再読み込みしてください（再読み込みすると画面上の未保存入力は失われ、再読み込み後はロック画面から開き直して状態を確認できます）。'
      });
    }

    // N02 & F03 (Principles 3 & 7): Capture viewEpoch, opEpoch & persistQuerySeq BEFORE awaiting
    // persist lookup so stale responses neither render settings nor overwrite lastPersistState.
    const myViewEpoch = ++viewEpoch;
    const op = session.beginOperation();
    const pq = beginPersistQuery(op);
    const persistState = await queryStoragePersistState(store);
    if (
      disposed ||
      myViewEpoch !== viewEpoch ||
      !op.isValid() ||
      session.state !== 'unlocked' ||
      !session.data ||
      !session.hasExclusiveLock()
    ) {
      return;
    }
    pq.commit(persistState, {
      checkExtra: () => myViewEpoch === viewEpoch && session.state === 'unlocked'
    });

    cleanupCurrentView();
    pushRouteHistory('settings');

    const settingsHandle = renderSettingsView(appRoot, {
      autoLockMinutes: session.data.autoLockMinutes,
      persistState,
      notice,
      getWaitMs: async () => (await readWaitState('a')).remainingMs,
      getWaitState: async () => {
        const wOp = session.beginOperation();
        const stopTrack = trackActiveOp('passphrase-wait', wOp);
        try {
          return await readWaitState('a');
        } finally {
          stopTrack();
        }
      },
      onChangeAutoLock: async (mins) => {
        // C05: Record activity at user confirmation action BEFORE saving, NOT upon save completion
        if (!session.recordUserActivity()) {
          return { handled: true };
        }
        if (session.state !== 'unlocked' || !session.data || !session.hasExclusiveLock()) {
          if (session.state === 'unlocked') session.lock({ reason: 'guard' });
          return { handled: true };
        }
        return withCommitGuard(async (commitEntry) => {
          const saveOp = commitEntry.op;
          const stopTrack = trackActiveOp('autolock', saveOp);
          try {
            const res = await vaultService.updateAutoLockMinutes(session.data, mins, {
              checkCancelled: () => saveOp.assertValid()
            });
            if (!saveOp.isValid() || session.state !== 'unlocked' || !session.hasExclusiveLock()) {
              return { handled: true };
            }
            session.updateSessionData(res.sessionData);
            return { handled: false };
          } catch (err) {
            if (isPostCommitVerifyError(err)) {
              if (session.epoch === saveOp.epoch) {
                handlePostCommitVerifyFailure(err);
              }
              return { handled: true };
            }
            throw err;
          } finally {
            stopTrack();
          }
        });
      },
      onRefreshPersist: async () => {
        // Q11 & F03 (Principle 7): Track monotonic sequence + op generation across ALL persist queries
        const refreshOp = session.beginOperation();
        const stopTrack = trackActiveOp('persist-refresh', refreshOp);
        const pqRefresh = beginPersistQuery(refreshOp);
        try {
          const next = await queryStoragePersistState(store);
          const committed = pqRefresh.commit(next, {
            checkExtra: () => myViewEpoch === viewEpoch && session.state === 'unlocked'
          });
          if (!committed) return null;
          return next;
        } finally {
          stopTrack();
        }
      },
      onOpenExport: () => showBackupExportScreen(),
      onOpenRestore: () => {
        restoreReturnRoute = 'settings';
        showRestoreScreen({
          hasExistingVault: true,
          currentCountKnown: true,
          currentCount: session.data.notes.length
        });
      },
      onChangePassphrase: async ({ currentPassphrase, newPassphrase, confirmNewPassphrase }) => {
        if (session.state !== 'unlocked' || !session.data || !session.hasExclusiveLock()) {
          if (session.state === 'unlocked') session.lock({ reason: 'guard' });
          return { handled: true };
        }
        return withCommitGuard(async (commitEntry) => {
          const cpOp = commitEntry.op;
          const stopTrack = trackActiveOp('passphrase', cpOp);
          const startWipeEpoch =
            typeof store.getWipeEpoch === 'function' ? store.getWipeEpoch() : null;
          let postAttemptsErr = null;
          try {
            await session.attempts.runProtectedAuth(
              'a',
              () =>
                vaultService.changePassphrase(session.data, {
                  currentPassphrase,
                  newPassphrase,
                  confirmNewPassphrase,
                  checkCancelled: () => cpOp.assertValid()
                }),
              {
                checkCancelled: () => cpOp.assertValid(),
                onPostSuccessAttemptsError: (err) => {
                  postAttemptsErr = err;
                }
              }
            );
            // Ignore stale notifications if a full wipe happened after commit
            if (startWipeEpoch !== null && store.getWipeEpoch() !== startWipeEpoch) {
              return { handled: true };
            }
            // N06 & Q09 (Principles 4 & 8): Passphrase change is committed; deliver completion
            // and auxiliary attempts-record failure notice ONCE without breaking a newer session.
            session.promptNewBackupBanner = true;
            const baseNotice =
              'パスフレーズを変更しました。新しいパスフレーズで開き直してください。';
            const noticeText = postAttemptsErr
              ? `${baseNotice}（注意：付随する待機記録の更新には失敗しました：${postAttemptsErr.message || '保存エラー'}）`
              : baseNotice;
            const unlockedNoticeText = postAttemptsErr
              ? `パスフレーズを変更しました。（注意：付随する待機記録の更新には失敗しました：${postAttemptsErr.message || '保存エラー'}）`
              : 'パスフレーズを変更しました。';
            const noticeType = postAttemptsErr ? 'warn' : 'ok';

            if (!cpOp.isValid()) {
              if (session.state === 'locked') {
                // Q09(1) & N06: Lock intervened during post-success attempts write;
                // store in pendingNotice FIRST so if showLockedScreen is interrupted during readWait,
                // the notice survives until a lock screen actually paints it.
                session.pendingNotice = noticeText;
                session.pendingNoticeType = noticeType;
                if (currentRoute === 'locked' || currentRoute === 'locked-loading') {
                  showLockedScreen();
                }
              } else if (session.state === 'unlocked' && session.epoch !== cpOp.epoch) {
                // Q09 / N06 remainder: User already re-unlocked with the new passphrase before
                // the delayed 2nd attempts write settled. Never close the newer screen or disrupt
                // drafts/exclusive lock — deliver the result ONCE live on list, or queue for next
                // list/lock view if currently on another unlocked screen (e.g. editor).
                if (
                  currentRoute === 'list' &&
                  activeListHandle &&
                  typeof activeListHandle.showNotice === 'function'
                ) {
                  activeListHandle.showNotice({ type: noticeType, text: unlockedNoticeText });
                  if (typeof activeListHandle.showBackupPrompt === 'function') {
                    activeListHandle.showBackupPrompt();
                  }
                } else {
                  session.pendingNotice = unlockedNoticeText;
                  session.pendingNoticeType = noticeType;
                }
              } else if (session.epoch === cpOp.epoch && session.state !== 'locked') {
                session.lock({
                  reason: 'passphrase_changed',
                  targetState: 'locked',
                  notice: noticeText,
                  noticeType
                });
              }
              return { handled: true };
            }
            session.lock({
              reason: 'passphrase_changed',
              targetState: 'locked',
              notice: noticeText,
              noticeType
            });
            return { handled: true };
          } catch (err) {
            if (isPostCommitVerifyError(err)) {
              if (session.epoch === cpOp.epoch) {
                handlePostCommitVerifyFailure(err);
              }
              return { handled: true };
            }
            throw err;
          } finally {
            stopTrack();
          }
        });
      },
      onCopyPublicUrl: (url) => writeClipboardText(url, '公開URLをコピーしました。'),
      onWipeAll: () => triggerWipeAllFlow(),
      onBack: () => {
        if (!isCommitting()) showListScreen();
      },
      onLock: () => session.lock({ reason: 'manual' })
    });
    activeViewCleanup = settingsHandle && settingsHandle.cleanup ? settingsHandle.cleanup : null;
  }

  function showBackupExportScreen() {
    if (session.state !== 'unlocked' || !session.data || !session.hasExclusiveLock()) {
      session.lock({ reason: 'guard' });
      return;
    }
    const myExportViewEpoch = ++viewEpoch;
    cleanupCurrentView();
    pushRouteHistory('backup-export');

    activeExportHandle = renderBackupExportView(appRoot, {
      noteCount: session.data.notes.length,
      getWaitMs: async () => (await readWaitState('a')).remainingMs,
      getWaitState: () => readWaitState('a'),
      onGenerateBackup: async (currentPassphrase) => {
        if (
          myExportViewEpoch !== viewEpoch ||
          session.state !== 'unlocked' ||
          !session.data ||
          !session.hasExclusiveLock()
        ) {
          if (session.state === 'unlocked') session.lock({ reason: 'guard' });
          return null;
        }
        const op = session.beginOperation();
        const stopTrack = trackActiveOp('export', op);
        let postAttemptsErr = null;
        let exported;
        try {
          exported = await session.attempts.runProtectedAuth(
            'a',
            () =>
              vaultService.exportBackup(session.data, {
                currentPassphrase,
                usedFilenames: usedExportFilenames,
                checkCancelled: () => op.assertValid()
              }),
            {
              checkCancelled: () => op.assertValid(),
              onPostSuccessAttemptsError: (err) => {
                postAttemptsErr = err;
              }
            }
          );
        } finally {
          stopTrack();
        }
        if (
          !op.isValid() ||
          myExportViewEpoch !== viewEpoch ||
          session.state !== 'unlocked' ||
          !session.hasExclusiveLock()
        ) {
          if (exported && exported.bytes instanceof Uint8Array) zeroize(exported.bytes);
          return null;
        }
        session.clearBackupExportStaging();
        exported._op = op;
        exported._viewEpoch = myExportViewEpoch;
        session.backupExportStaging = exported;
        session.promptNewBackupBanner = false;
        if (postAttemptsErr) {
          exported.attemptsWarning = `注意：付随する待機記録の更新には失敗しました（${postAttemptsErr.message || '保存エラー'}）。バックアップ自体は作成されています。`;
        }
        return exported;
      },
      onDownloadBackup: async (exported) => {
        // Q02 (Principle 6): Re-verify current route, viewEpoch, session, staging ownership,
        // generation validity, and MYMEMOBK magic prefix IMMEDIATELY before creating Blob/ObjectURL.
        if (
          disposed ||
          currentRoute !== 'backup-export' ||
          myExportViewEpoch !== viewEpoch ||
          session.state !== 'unlocked' ||
          !session.data ||
          !session.hasExclusiveLock() ||
          !exported ||
          session.backupExportStaging !== exported ||
          !exported._op ||
          !exported._op.isValid() ||
          exported._viewEpoch !== myExportViewEpoch ||
          !(exported.bytes instanceof Uint8Array) ||
          exported.bytes.length < HEADER_SIZE ||
          !constantTimeEqual(exported.bytes.subarray(0, MAGIC_BK.length), MAGIC_BK)
        ) {
          return {
            ok: false,
            message: '書き出しデータが失効したため保存を中止しました。もう一度作成してください。'
          };
        }
        try {
          const blob = new Blob([exported.bytes], { type: 'application/octet-stream' });
          const url = URL.createObjectURL(blob);
          session.registerObjectUrl(url);

          const a = doc.createElement('a');
          a.href = url;
          a.download = exported.filename;
          a.rel = 'noopener';
          if (doc.body && typeof doc.body.appendChild === 'function') {
            doc.body.appendChild(a);
            a.click();
            if (typeof a.remove === 'function') a.remove();
          } else {
            a.click();
          }

          return {
            ok: true,
            message: '保存を開始しました。保存先でファイルを確認してください。'
          };
        } catch {
          return {
            ok: false,
            message: '書き出しを取り消したか、保存を開始できませんでした。'
          };
        }
      },
      onBack: ({ downloaded } = {}) => {
        // Q02 (Principle 6) & Q12: Synchronously invalidate export view and show clear loading guidance
        if (activeExportHandle && typeof activeExportHandle.invalidate === 'function') {
          activeExportHandle.invalidate();
        }
        currentRoute = 'settings-loading';
        renderLoadingView(appRoot, {
          title: '設定・情報を読み込み中',
          message: '設定画面を読み込んでいます（永続化状態を確認中）…',
          hint: '書き出し用の一時データは破棄済みです。応答に時間がかかる場合はページを再読み込みしてください（再読み込みすると未保存入力は失われ、再読み込み後はロック画面から開き直して状態を確認できます）。'
        });
        session.cancelPendingOps();
        session.clearBackupExportStaging();
        showSettingsScreen(
          downloaded ? null : { type: 'info', text: '書き出しを取り消しました。' }
        );
      },
      onLock: () => session.lock({ reason: 'manual' })
    });
    activeViewCleanup =
      activeExportHandle && activeExportHandle.cleanup ? activeExportHandle.cleanup : null;
  }

  function returnFromRestore() {
    // N03 (Principle 3): Always derive return destination from actual current session state,
    // never falling through to unset while a vault exists or session is locked.
    if (session.state === 'locked') {
      showLockedScreen();
      return;
    }
    if (session.state === 'unlocked' && session.data && session.hasExclusiveLock()) {
      if (restoreReturnRoute === 'settings') {
        showSettingsScreen(null, {
          loadingHint:
            '復元は取り消しており、保管庫の内容は変更していません。応答に時間がかかる場合はページを再読み込みしてください（再読み込みすると画面上の未保存入力は失われ、再読み込み後はロック画面から開き直して状態を確認できます）。'
        });
      } else {
        showListScreen();
      }
      return;
    }
    if (session.state === 'error' || restoreReturnRoute === 'error') {
      boot();
      return;
    }
    if (session.state === 'unset' && lastStorageInspect && lastStorageInspect.status === 'unset') {
      showUnsetScreen();
      return;
    }
    boot();
  }

  function deriveBaselineMeta(baselineSnapshot) {
    if (
      baselineSnapshot.activeBytes === null &&
      baselineSnapshot.noteEntries.length === 0
    ) {
      return {
        hasExistingVault: false,
        currentCountKnown: true,
        currentCount: 0
      };
    }
    if (
      session.state === 'unlocked' &&
      session.data &&
      baselineSnapshot.activeBytes &&
      constantTimeEqual(baselineSnapshot.activeBytes, session.data.activeBytes)
    ) {
      return {
        hasExistingVault: true,
        currentCountKnown: true,
        currentCount: session.data.notes.length
      };
    }
    return {
      hasExistingVault: true,
      currentCountKnown: false,
      currentCount: null
    };
  }

  function showRestoreScreen({ hasExistingVault, currentCountKnown, currentCount }) {
    viewEpoch += 1;
    cleanupCurrentView();
    pushRouteHistory('backup-restore');
    // B05: Apply default 30-min auto-lock timer when restoring from unset/locked/error
    if (session.state !== 'unlocked') {
      session.startTimedWorkflow('restore');
    } else {
      session.ensureActivityTimer();
    }

    const viewHandle = renderBackupRestoreView(appRoot, {
      hasExistingVault,
      currentCountKnown,
      currentCount,
      showLockBtn: session.state === 'unlocked',
      modal,
      getRestoreWaitMs: async () => (await readWaitState('restoreA')).remainingMs,
      getRestoreWaitState: () => readWaitState('restoreA'),
      onCaptureBaseline: async () => {
        // B04 (DESIGN 2.2 step 1): Capture baseline snapshot at file selection (change event),
        // strictly BEFORE file.arrayBuffer() runs.
        const op = session.beginOperation();
        session.clearRestoreStaging();
        const baselineSnapshot = await store.readSnapshot();
        if (!op.isValid()) return null;
        const baselineMeta = deriveBaselineMeta(baselineSnapshot);
        return { baselineSnapshot, baselineMeta, op };
      },
      onInspectFile: async (fileBytes, selectionBaseline = null) => {
        const op = session.beginOperation();
        const stopTrack = trackActiveOp('restore-inspect', op);
        try {
          let baselineSnapshot;
          let baselineMeta;
          if (selectionBaseline && selectionBaseline.baselineSnapshot) {
            if (selectionBaseline.op && !selectionBaseline.op.isValid()) {
              return null;
            }
            baselineSnapshot = selectionBaseline.baselineSnapshot;
            baselineMeta =
              selectionBaseline.baselineMeta || deriveBaselineMeta(baselineSnapshot);
          } else {
            session.clearRestoreStaging();
            baselineSnapshot = await store.readSnapshot();
            if (!op.isValid()) return null;
            baselineMeta = deriveBaselineMeta(baselineSnapshot);
          }

          const info = await vaultService.inspectBackupFile(fileBytes, {
            checkCancelled: () => op.assertValid()
          });
          if (!op.isValid()) return null;
          session.restoreStaging = {
            fileBytes,
            baselineSnapshot,
            baselineMeta
          };
          session.ensureActivityTimer();
          return info;
        } finally {
          stopTrack();
        }
      },
      onVerifyBackup: async (fileBytes, passphrase) => {
        // Principle 1: Capture operation generation BEFORE awaiting exclusive lock
        const op = session.beginOperation();
        const stopTrack = trackActiveOp('restore-verify', op);
        const wasUnlocked = session.state === 'unlocked';
        const prevStaging = session.restoreStaging;
        let acquiredHere = false;
        let myLockGen = null;

        try {
          // B07: Acquire exclusive lock BEFORE restore authentication when not already unlocked
          if (!wasUnlocked) {
            const gotLock = await session.acquireExclusiveSession();
            if (gotLock) myLockGen = session.getExclusiveLockGen();
            if (!op.isValid()) {
              if (gotLock) await session.releaseExclusiveSessionIfGen(myLockGen);
              throw new CryptoError('CANCELLED', '処理を中止しました。');
            }
            if (!gotLock) {
              throw new Error('ほかの画面で開いています。そちらをロックしてください。');
            }
            acquiredHere = true;
          } else if (!session.hasExclusiveLock()) {
            session.lock({ reason: 'guard' });
            throw new CryptoError('CANCELLED', '処理を中止しました。');
          }

          let postAttemptsErr = null;
          // B04: Reuse the exact baseline snapshot captured at file selection (DESIGN 2.2 step 1)
          const baselineSnapshot =
            prevStaging && prevStaging.baselineSnapshot
              ? prevStaging.baselineSnapshot
              : await store.readSnapshot();
          op.assertValid();
          const baselineMeta =
            prevStaging && prevStaging.baselineMeta
              ? prevStaging.baselineMeta
              : deriveBaselineMeta(baselineSnapshot);

          const verified = await session.attempts.runProtectedAuth(
            'restoreA',
            () =>
              vaultService.verifyBackupBytes(fileBytes, passphrase, {
                checkCancelled: () => op.assertValid()
              }),
            {
              checkCancelled: () => op.assertValid(),
              onPostSuccessAttemptsError: (err) => {
                postAttemptsErr = err;
              }
            }
          );
          if (!op.isValid() || !session.hasExclusiveLock()) {
            if (acquiredHere) await session.releaseExclusiveSessionIfGen(myLockGen);
            return null;
          }

          // A01: Freeze immutable approved snapshot at user confirmation time
          const approvedSnapshot = createApprovedRestoreSnapshot(verified);
          session.restoreStaging = {
            fileBytes,
            verifiedBackup: verified,
            approvedSnapshot,
            baselineSnapshot,
            baselineMeta
          };
          session.ensureActivityTimer();
          return {
            verifiedBackup: verified,
            approvedSnapshot,
            baselineMeta,
            attemptsWarning: postAttemptsErr
              ? `注意：付随する待機記録の更新には失敗しました（${postAttemptsErr.message || '保存エラー'}）。復元確認は続行できます。`
              : null
          };
        } catch (err) {
          if (acquiredHere) {
            await session.releaseExclusiveSessionIfGen(myLockGen);
          }
          throw err;
        } finally {
          stopTrack();
        }
      },
      onCommitRestore: async ({
        verifiedBackup,
        approvedSnapshot,
        passphrase,
        onStageMessage = null
      }) => {
        return withCommitGuard(async (commitEntry) => {
          // Principle 1: Capture operation generation BEFORE any await
          const op = commitEntry.op;
          const stopTrack = trackActiveOp('restore-commit', op);
          const startWipeEpoch =
            typeof store.getWipeEpoch === 'function' ? store.getWipeEpoch() : null;
          const prevState = session.state;
          const wasUnlocked = prevState === 'unlocked';
          let acquiredHere = false;
          let myLockGen = null;
          let resolveCommitSettled = null;
          let myInFlightToken = null;

          try {
            if (!wasUnlocked && !session.hasExclusiveLock()) {
              const gotLock = await session.acquireExclusiveSession();
              if (gotLock) myLockGen = session.getExclusiveLockGen();
              if (!op.isValid()) {
                if (gotLock) await session.releaseExclusiveSessionIfGen(myLockGen);
                return { handled: true };
              }
              if (!gotLock) {
                throw new Error('ほかの画面で開いています。そちらをロックしてください。');
              }
              acquiredHere = true;
            } else if (!session.hasExclusiveLock()) {
              if (session.epoch === op.epoch && session.state !== 'locked') {
                session.lock({ reason: 'guard', targetState: 'locked' });
              }
              return { handled: true };
            } else {
              myLockGen = session.getExclusiveLockGen();
            }

            const staging = session.restoreStaging;
            const expectedSnapshot =
              (staging && staging.baselineSnapshot) || (await store.readSnapshot());
            if (!op.isValid() || !session.hasExclusiveLock()) {
              if (acquiredHere) await session.releaseExclusiveSessionIfGen(myLockGen);
              return { handled: true };
            }
            const effectiveExisting =
              staging && staging.baselineMeta
                ? staging.baselineMeta.hasExistingVault
                : hasExistingVault;
            const frozenSnapshot =
              approvedSnapshot ||
              (staging && staging.approvedSnapshot) ||
              createApprovedRestoreSnapshot(verifiedBackup);

            // Q04: Mark explicit in-flight restoring state & track settle promise so interrupted
            // empty-vault restores never show unset ('新しく作る') while storage outcome is unknown.
            session.enterRestoringState(prevState);
            const settledPromise = new Promise((res) => {
              resolveCommitSettled = res;
            });
            myInFlightToken = { settled: settledPromise, op };
            restoreCommitInFlight = myInFlightToken;

            const nextSession = await vaultService.commitRestore({
              verifiedBackup,
              approvedSnapshot: frozenSnapshot,
              passphrase,
              expectedSnapshot,
              checkCancelled: () => op.assertValid()
            });
            if (restoreCommitInFlight === myInFlightToken) {
              restoreCommitInFlight = null;
            }
            if (resolveCommitSettled) {
              resolveCommitSettled();
              resolveCommitSettled = null;
            }
            if (startWipeEpoch === null || store.getWipeEpoch() === startWipeEpoch) {
              lastStorageInspect = { status: 'locked', canReplaceFromBackup: true };
            }

            // N01 & Q04 (Principles 2 & 8): Re-check generation & exclusive lock after commitRestore;
            // NEVER lock a newer re-authenticated session from a stale operation.
            if (!op.isValid() || !session.hasExclusiveLock()) {
              disposeSessionData(nextSession);
              if (session.epoch === op.epoch) {
                if (session.state !== 'locked') {
                  session.lock({ reason: 'stale_restore', targetState: 'locked' });
                }
              } else if (session.state === 'unset') {
                session.lock({ reason: 'stale_restore', targetState: 'locked' });
              }
              return { handled: true };
            }

            // Q04: Vault is now committed; switch from 'restoring' to 'restore_committed' BEFORE
            // awaiting Storage Persist so any timeout/leave locks to 'locked', NEVER 'unset'.
            session.markRestoreCommitted();
            // B04: Clear in-process backoff deadlines along with persisted attempts reset
            session.attempts.clearInMemoryDeadlines();
            if (typeof onStageMessage === 'function') {
              onStageMessage(
                '保管庫の置換と保存は完了しています。保存領域の永続化状態を確認しています…（応答に時間がかかる場合はページを再読み込みしてください。再読み込みすると未保存入力は失われますが、再読み込み後に復元したパスフレーズで開いて結果を確認できます）'
              );
            }
            // C01 & F03: Request/re-query persist via unified sequence + generation guard;
            // NEVER overwrite lastPersistState before verifying op generation & exclusive lock.
            const pq = beginPersistQuery(op);
            const nextPersistState = !effectiveExisting
              ? await requestStoragePersist(store)
              : await queryStoragePersistState(store);
            // N01, Q04 & F03 (Principles 2, 7 & 8): Re-check generation & exclusive lock AFTER persist await!
            if (!op.isValid() || !session.hasExclusiveLock()) {
              disposeSessionData(nextSession);
              if (session.epoch === op.epoch && session.state !== 'locked') {
                session.lock({ reason: 'stale_restore', targetState: 'locked' });
              }
              return { handled: true };
            }
            pq.commit(nextPersistState, {
              checkExtra: () => session.hasExclusiveLock()
            });
            modal.close('committed', { silent: true });
            // G05: Restored vault must never inherit an old passphrase-change banner
            session.promptNewBackupBanner = false;
            // C01: Include persist-history write-failure warning directly in restore completion notice
            let restoreNotice = `${nextSession.notes.length}件を復元しました。`;
            let restoreNoticeType = 'ok';
            if (nextPersistState && nextPersistState.recordWriteFailed) {
              restoreNoticeType = 'warn';
              if (nextPersistState.status === 'granted') {
                restoreNotice +=
                  '（注意：保存領域の永続化は許可されていますが、申請履歴の保存に失敗しました。将来許可が外れた場合、再起動後に「未申請」と表示されることがあります）';
              } else {
                restoreNotice +=
                  '（注意：保存領域の永続化は未許可で、申請履歴の保存にも失敗しました。再起動後は申請履歴を確認できず「未申請」として表示が変わる場合があります）';
              }
            }
            session.activateUnlockedSession(nextSession, {
              notice: restoreNotice,
              noticeType: restoreNoticeType
            });
            showListScreen();
            return { handled: true };
          } catch (err) {
            if (isPostCommitVerifyError(err)) {
              if (
                session.epoch === op.epoch ||
                session.state === 'unset' ||
                session.state === 'restoring' ||
                session.state === 'restore_committed' ||
                session.state === 'rechecking'
              ) {
                handlePostCommitVerifyFailure(err);
              }
              return { handled: true };
            }
            if (session.epoch === op.epoch && session.state === 'restoring') {
              session.state = prevState;
              session._restorePreCommitState = null;
            }
            if (session.epoch === op.epoch && (acquiredHere || !wasUnlocked)) {
              await session.releaseExclusiveSessionIfGen(myLockGen);
            }
            throw err;
          } finally {
            if (myInFlightToken && restoreCommitInFlight === myInFlightToken) {
              restoreCommitInFlight = null;
            }
            if (resolveCommitSettled) {
              resolveCommitSettled();
              resolveCommitSettled = null;
            }
            stopTrack();
          }
        });
      },
      onCancel: () => cancelRestoreAndReturn(),
      onLock: () => session.lock({ reason: 'manual' })
    });

    activeViewCleanup = viewHandle && viewHandle.cleanup ? viewHandle.cleanup : null;
  }

  // --- Service Worker Registration ---

  async function registerServiceWorker() {
    if (!nav || !('serviceWorker' in nav) || !nav.serviceWorker) return;
    try {
      await nav.serviceWorker.register('./sw.js', { scope: './' });
    } catch {
      // Non-fatal in non-SW environments
    }
  }

  function dispose() {
    if (disposed) return;
    disposed = true;
    for (const off of listenerCleanups.splice(0)) {
      off();
    }
    cleanupCurrentView();
    modal.destroy();
    session.dispose();
  }

  return {
    session,
    vaultService,
    store,
    modal,
    boot,
    registerServiceWorker,
    isCommitting,
    getCurrentRoute: () => currentRoute,
    getLastPersistState: () => lastPersistState,
    handleBackNavigation,
    dispose
  };
}

// Auto-boot in browser environments (unless explicitly skipped by test harness)
if (
  typeof document !== 'undefined' &&
  typeof window !== 'undefined' &&
  !globalThis.__MY_MEMO_SKIP_AUTOBOOT__ &&
  document.getElementById('app-root')
) {
  const controller = createAppController();
  controller.registerServiceWorker();
  controller.boot();
}
