/**
 * My Memo v1.0.5 — Session State Machine, Failure Backoff, Auto-Lock & Destruction Order
 * Implements Design Chapter 7 (Envelope A & restoreA only, no Envelope B).
 */

import { CryptoError, constantTimeEqual, randomBytes, zeroize } from './core-crypto.js';
import { DEFAULT_AUTOLOCK_MINUTES, bytesToHex } from './core-format.js';

export const WEB_LOCK_NAME = 'my-memo-unlocked-session';
export const INSTANCE_LOCK_PREFIX = 'my-memo-instance:';
export const SCOPE_LOCK_PREFIX = 'my-memo-scope:';
export const BROADCAST_CHANNEL_NAME = 'my-memo-sync';

const memoryStoreScopeIds = new WeakMap();
let nextMemoryStoreScopeId = 1;
const activeInstancesByScope = new Map(); // scopeKey -> Set<instanceId>

export function resolveStoreScopeKey(store) {
  if (!store || typeof store !== 'object') return 'default';
  if (typeof store._dbName === 'string' && store._dbName.length > 0) {
    return `idb:${store._dbName}`;
  }
  let id = memoryStoreScopeIds.get(store);
  if (!id) {
    id = nextMemoryStoreScopeId++;
    memoryStoreScopeIds.set(store, id);
  }
  return `mem:${id}`;
}

/**
 * Consecutive failure backoff table for Envelope A & Restore A (Design 7.2).
 * 1..2 -> 0s, 3..4 -> 5s, 5..6 -> 30s, 7..9 -> 2min, >=10 -> 5min.
 */
export function getBackoffMs(consecutiveFailures) {
  if (!Number.isInteger(consecutiveFailures) || consecutiveFailures <= 2) return 0;
  if (consecutiveFailures <= 4) return 5_000;
  if (consecutiveFailures <= 6) return 30_000;
  if (consecutiveFailures <= 9) return 120_000;
  return 300_000;
}

export function formatWaitDuration(ms) {
  const totalSec = Math.max(1, Math.ceil(ms / 1000));
  if (totalSec < 60) return `${totalSec}秒`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return secs === 0 ? `${mins}分` : `${mins}分${secs}秒`;
}

/**
 * Auto-lock expiration check using the larger of wall clock and monotonic clock elapsed time.
 * Any backwards clock jump or missing baseline safely triggers lock (Design 7.3).
 */
export function checkAutoLockExpired({
  lastActivityWallMs,
  lastActivityMonoMs,
  nowWallMs,
  nowMonoMs,
  limitMs
}) {
  if (
    !Number.isFinite(lastActivityWallMs) ||
    !Number.isFinite(lastActivityMonoMs) ||
    !Number.isFinite(nowWallMs) ||
    !Number.isFinite(nowMonoMs) ||
    !Number.isFinite(limitMs) ||
    limitMs <= 0
  ) {
    return { expired: true, remainingMs: 0, reason: 'missing_baseline' };
  }

  const wallElapsed = nowWallMs - lastActivityWallMs;
  const monoElapsed = nowMonoMs - lastActivityMonoMs;

  if (wallElapsed < 0 || monoElapsed < 0) {
    return { expired: true, remainingMs: 0, reason: 'clock_reversed' };
  }

  const elapsed = Math.max(wallElapsed, monoElapsed);
  if (elapsed >= limitMs) {
    return { expired: true, remainingMs: 0, reason: 'timeout' };
  }

  return {
    expired: false,
    remainingMs: limitMs - elapsed,
    reason: null
  };
}

export class BackoffError extends Error {
  constructor(remainingMs, channel) {
    super(`連続して失敗したため、あと${formatWaitDuration(remainingMs)}お待ちください。`);
    this.name = 'BackoffError';
    this.code = 'BACKOFF_ACTIVE';
    this.remainingMs = remainingMs;
    this.channel = channel;
  }
}

/**
 * Manages persisted failure counters and in-process monotonic deadlines for 'a' and 'restoreA'.
 */
export class AttemptsController {
  constructor({ store, wallNow = () => Date.now(), monoNow = () => performance.now() }) {
    this._store = store;
    this._wallNow = wallNow;
    this._monoNow = monoNow;
    this._monoDeadlines = { a: 0, restoreA: 0 };
    this._wipeEpoch = 0;
    this.lastPostSuccessAttemptsError = null;
  }

  bumpWipeEpoch() {
    this._wipeEpoch += 1;
    this.lastPostSuccessAttemptsError = null;
  }

  clearInMemoryDeadlines() {
    this._monoDeadlines.a = 0;
    this._monoDeadlines.restoreA = 0;
    this.lastPostSuccessAttemptsError = null;
  }

  /**
   * Startup check: if an auth attempt was interrupted mid-flight (inProgress=true),
   * count it once as 1 failure and clear the flag (Design 7.2).
   */
  async reconcileInterruptedAttempts({ checkCancelled = null } = {}) {
    const myWipeEpoch = this._wipeEpoch;
    const storeWipeEpoch =
      typeof this._store.getWipeEpoch === 'function' ? this._store.getWipeEpoch() : null;
    const attempts = await this._store.readAttempts();
    if (typeof checkCancelled === 'function') {
      checkCancelled();
    }
    if (
      myWipeEpoch !== this._wipeEpoch ||
      (storeWipeEpoch !== null && this._store.getWipeEpoch() !== storeWipeEpoch)
    ) {
      return { interrupted: false, channels: [], attempts };
    }
    let changed = false;
    const interruptedChannels = [];

    const nowWall = this._wallNow();
    const nowMono = this._monoNow();

    for (const ch of ['a', 'restoreA']) {
      if (attempts[ch].inProgress) {
        const nextFailures = attempts[ch].failures + 1;
        const waitMs = getBackoffMs(nextFailures);
        attempts[ch] = {
          failures: nextFailures,
          retryAfterMs: waitMs > 0 ? nowWall + waitMs : 0,
          inProgress: false
        };
        if (waitMs > 0) {
          this._monoDeadlines[ch] = Math.max(this._monoDeadlines[ch], nowMono + waitMs);
        }
        changed = true;
        interruptedChannels.push(ch);
      }
    }

    if (changed) {
      if (typeof checkCancelled === 'function') {
        checkCancelled();
      }
      await this._store.writeAttempts(attempts, { expectedWipeEpoch: storeWipeEpoch });
    }

    return {
      interrupted: interruptedChannels.length > 0,
      channels: interruptedChannels,
      attempts
    };
  }

  async getChannelState(channel) {
    const attempts = await this._store.readAttempts();
    const rec = attempts[channel];
    const nowWall = this._wallNow();
    const nowMono = this._monoNow();
    const wallRem = rec.retryAfterMs > nowWall ? rec.retryAfterMs - nowWall : 0;
    const monoRem = this._monoDeadlines[channel] > nowMono ? this._monoDeadlines[channel] - nowMono : 0;
    const remainingMs = Math.max(wallRem, monoRem);
    return {
      failures: rec.failures,
      remainingMs,
      inProgress: rec.inProgress
    };
  }

  /**
   * Wraps an Envelope A or Restore A authentication operation with persisted backoff tracking.
   * Only AUTH_OR_KEY_ERROR increments the failure counter; cancellation/structure/storage errors do not.
   * Separates committed main-operation success from auxiliary attempts-reset write failures (N06).
   */
  async runProtectedAuth(channel, fn, options = {}) {
    this.lastPostSuccessAttemptsError = null;
    const myWipeEpoch = this._wipeEpoch;
    const storeWipeEpoch =
      typeof this._store.getWipeEpoch === 'function' ? this._store.getWipeEpoch() : null;
    const isWipedSinceStart = () =>
      myWipeEpoch !== this._wipeEpoch ||
      (storeWipeEpoch !== null && this._store.getWipeEpoch() !== storeWipeEpoch);

    const attempts = await this._store.readAttempts();
    if (isWipedSinceStart()) {
      throw new CryptoError('CANCELLED', '処理を中止しました。');
    }
    if (typeof options.checkCancelled === 'function') {
      options.checkCancelled();
    }
    const rec = attempts[channel];
    const nowWall = this._wallNow();
    const nowMono = this._monoNow();

    const wallRem = rec.retryAfterMs > nowWall ? rec.retryAfterMs - nowWall : 0;
    const monoRem = this._monoDeadlines[channel] > nowMono ? this._monoDeadlines[channel] - nowMono : 0;
    const remainingMs = Math.max(wallRem, monoRem);

    if (remainingMs > 0) {
      throw new BackoffError(remainingMs, channel);
    }

    // Persist inProgress=true before running KDF/decrypt
    attempts[channel] = { ...rec, inProgress: true };
    try {
      await this._store.writeAttempts(attempts, { expectedWipeEpoch: storeWipeEpoch });
    } catch (startWriteErr) {
      if (startWriteErr && startWriteErr.code === 'WIPED') {
        throw new CryptoError('CANCELLED', '処理を中止しました。');
      }
      throw startWriteErr;
    }

    let result;
    try {
      if (isWipedSinceStart()) {
        throw new CryptoError('CANCELLED', '処理を中止しました。');
      }
      if (typeof options.checkCancelled === 'function') {
        options.checkCancelled();
      }
      result = await fn();
    } catch (err) {
      // Q07 (Principle 11): Never write back attempts control record after a wipe occurred
      if (isWipedSinceStart()) {
        throw err;
      }
      let attemptsUpdateError = null;
      try {
        const latest = await this._store.readAttempts();
        if (isWipedSinceStart()) {
          throw err;
        }
        const isAuthFailure = err && err.code === 'AUTH_OR_KEY_ERROR';
        if (isAuthFailure) {
          const nextFailures = latest[channel].failures + 1;
          const waitMs = getBackoffMs(nextFailures);
          const failWall = this._wallNow();
          const failMono = this._monoNow();
          latest[channel] = {
            failures: nextFailures,
            retryAfterMs: waitMs > 0 ? failWall + waitMs : 0,
            inProgress: false
          };
          if (waitMs > 0) {
            this._monoDeadlines[channel] = failMono + waitMs;
          }
        } else {
          // Cancellation, corruption, checksum mismatch, or storage error -> do NOT increment failures
          latest[channel] = {
            ...latest[channel],
            inProgress: false
          };
        }
        await this._store.writeAttempts(latest, { expectedWipeEpoch: storeWipeEpoch });
      } catch (writeErr) {
        if (writeErr === err || (writeErr && writeErr.code === 'WIPED')) {
          throw err;
        }
        attemptsUpdateError = writeErr;
      }

      if (attemptsUpdateError) {
        const baseMsg = err && err.message ? err.message : '認証処理に失敗しました。';
        const writeMsg =
          attemptsUpdateError && attemptsUpdateError.message
            ? attemptsUpdateError.message
            : '待機記録の保存エラー';
        const combined = new Error(
          `${baseMsg}（注意：連続失敗の待機記録を保存できませんでした：${writeMsg}）`
        );
        combined.code = err && err.code ? err.code : 'ATTEMPTS_WRITE_FAILED';
        combined.attemptsWriteError = attemptsUpdateError;
        combined.cause = err;
        throw combined;
      }
      throw err;
    }

    // Main operation succeeded: reset attempts record separately so an auxiliary write failure
    // never hides or rolls back the committed result (N06).
    // Q07 (Principle 11): If a wipe occurred in the meantime, do NOT resurrect control.attempts.
    if (isWipedSinceStart()) {
      return result;
    }
    this._monoDeadlines[channel] = 0;
    try {
      const latest = await this._store.readAttempts();
      if (isWipedSinceStart()) {
        return result;
      }
      latest[channel] = { failures: 0, retryAfterMs: 0, inProgress: false };
      await this._store.writeAttempts(latest, { expectedWipeEpoch: storeWipeEpoch });
    } catch (resetErr) {
      if (resetErr && resetErr.code === 'WIPED') {
        return result;
      }
      this.lastPostSuccessAttemptsError = resetErr;
      if (typeof options.onPostSuccessAttemptsError === 'function') {
        options.onPostSuccessAttemptsError(resetErr, result);
      }
    }
    return result;
  }
}

const pendingLockReleases = new Map(); // lockName -> Set<Promise<void>>

/**
 * Exclusive session lock helper for restricting active unlocked/auth sessions to one tab/window.
 * Uses Web Locks when available; falls back to storage-layer atomic lease + heartbeat when Web Locks
 * is unavailable, and returns false (never fakes success) if neither mechanism is available (B07).
 */
export class ExclusiveSessionLock {
  constructor(options = {}) {
    if (typeof options === 'string') {
      options = { lockName: options };
    }
    this._lockName = options.lockName || WEB_LOCK_NAME;
    this._store = options.store || null;
    this._wallNow = options.wallNow || (() => Date.now());
    this._leaseTtlMs = options.leaseTtlMs || 30_000;
    this._leaseRenewMs = options.leaseRenewMs || 10_000;
    this._onLeaseLost = typeof options.onLeaseLost === 'function' ? options.onLeaseLost : null;
    this._ownerId = bytesToHex(randomBytes(16));
    this._releaseFn = null;
    this._renewTimer = null;
    this._held = false;
    this._mode = 'none';
    this._leaseExpiresAtMs = 0;
    this._leaseGen = 0;
    this._acquireGen = 0;
    this._renewInFlight = false;
  }

  get mode() {
    return this._mode;
  }

  getOwnerId() {
    return this._ownerId;
  }

  getAcquireGen() {
    return this._acquireGen;
  }

  releaseIfGen(expectedGen) {
    if (expectedGen == null || this._acquireGen !== expectedGen) {
      return Promise.resolve();
    }
    return this.release();
  }

  isHeld() {
    if (!this._held) return false;
    if (this._mode === 'storage-lease') {
      const now = this._wallNow();
      if (!Number.isFinite(now) || now >= this._leaseExpiresAtMs) {
        this._handleLeaseLost('lease_expired');
        return false;
      }
    }
    return true;
  }

  _stopRenewTimer() {
    if (this._renewTimer !== null) {
      clearInterval(this._renewTimer);
      this._renewTimer = null;
    }
  }

  _handleLeaseLost(reason) {
    if (!this._held || this._mode !== 'storage-lease') return;
    this._leaseGen += 1;
    this._stopRenewTimer();
    this._held = false;
    this._mode = 'none';
    this._releaseFn = null;
    this._leaseExpiresAtMs = 0;
    if (this._onLeaseLost) {
      try {
        this._onLeaseLost(reason);
      } catch {
        // ignore callback errors
      }
    }
  }

  async renewOnce() {
    if (!this._held || this._mode !== 'storage-lease') return false;
    if (this._renewInFlight) return this._held;
    const myGen = this._leaseGen;
    const now = this._wallNow();
    if (!Number.isFinite(now) || now >= this._leaseExpiresAtMs) {
      this._handleLeaseLost('lease_expired');
      return false;
    }
    this._renewInFlight = true;
    try {
      const ok = await this._store.renewLease(this._ownerId, this._leaseTtlMs, now);
      if (myGen !== this._leaseGen || !this._held || this._mode !== 'storage-lease') {
        return false;
      }
      if (ok !== true) {
        this._handleLeaseLost('lease_renew_rejected');
        return false;
      }
      this._leaseExpiresAtMs = now + this._leaseTtlMs;
      return true;
    } catch {
      if (myGen === this._leaseGen && this._held && this._mode === 'storage-lease') {
        this._handleLeaseLost('lease_renew_error');
      }
      return false;
    } finally {
      this._renewInFlight = false;
    }
  }

  invalidateStorageLease() {
    if (this._mode !== 'storage-lease') return;
    this._leaseGen += 1;
    this._stopRenewTimer();
    this._held = false;
    this._mode = 'none';
    this._releaseFn = null;
    this._leaseExpiresAtMs = 0;
  }

  _trackPendingRelease(promise) {
    if (!promise || typeof promise.finally !== 'function') return;
    let set = pendingLockReleases.get(this._lockName);
    if (!set) {
      set = new Set();
      pendingLockReleases.set(this._lockName, set);
    }
    set.add(promise);
    promise.finally(() => {
      set.delete(promise);
      if (set.size === 0 && pendingLockReleases.get(this._lockName) === set) {
        pendingLockReleases.delete(this._lockName);
      }
    });
  }

  async _waitPendingReleases() {
    while (true) {
      const set = pendingLockReleases.get(this._lockName);
      if (!set || set.size === 0) break;
      await Promise.allSettled(Array.from(set));
    }
  }

  pauseLeaseRenewal() {
    this._stopRenewTimer();
  }

  async acquire() {
    if (this.isHeld()) return true;
    // Wait for any in-flight asynchronous release (Web Locks settlement or IndexedDB lease delete)
    // on the same lock name so immediate re-acquisition after release() succeeds reliably.
    await this._waitPendingReleases();
    if (this.isHeld()) return true;

    const locks = globalThis.navigator && globalThis.navigator.locks;
    if (locks && typeof locks.request === 'function') {
      const myStartGen = this._leaseGen;
      return new Promise((resolve) => {
        let settled = false;
        const finish = (val) => {
          if (!settled) {
            settled = true;
            resolve(val);
          }
        };
        let releaseDoneResolve = null;
        const releaseDonePromise = new Promise((res) => {
          releaseDoneResolve = res;
        });
        let requestPromise;
        try {
          requestPromise = locks.request(
            this._lockName,
            { mode: 'exclusive', ifAvailable: true },
            (lock) => {
              if (!lock) {
                finish(false);
                return;
              }
              // Q01: If release() intervened while acquire was pending, immediately drop the lock
              if (myStartGen !== this._leaseGen) {
                finish(false);
                return;
              }
              this._acquireGen += 1;
              this._held = true;
              this._mode = 'web-locks';
              return new Promise((releaseLock) => {
                this._releaseFn = () => {
                  this._held = false;
                  this._mode = 'none';
                  this._releaseFn = null;
                  this._trackPendingRelease(releaseDonePromise);
                  releaseLock();
                  return releaseDonePromise;
                };
                finish(true);
              });
            }
          );
        } catch {
          if (releaseDoneResolve) releaseDoneResolve();
          finish(false);
          return;
        }
        Promise.resolve(requestPromise).then(
          () => {
            if (releaseDoneResolve) releaseDoneResolve();
            finish(false);
          },
          () => {
            if (releaseDoneResolve) releaseDoneResolve();
            finish(false);
          }
        );
      });
    }

    // Fallback: atomic storage-layer lease + heartbeat (never unconditionally return true)
    if (this._store && typeof this._store.acquireLease === 'function') {
      const myStartGen = this._leaseGen;
      const acquiredAt = this._wallNow();
      let ok = false;
      try {
        ok = await this._store.acquireLease(this._ownerId, this._leaseTtlMs, acquiredAt);
      } catch {
        ok = false;
      }
      if (!ok) return false;
      // Q01: If release()/invalidate() intervened while acquireLease was pending, drop the acquired lease
      if (myStartGen !== this._leaseGen) {
        if (!this._held && typeof this._store.releaseLease === 'function') {
          try {
            const p = Promise.resolve(this._store.releaseLease(this._ownerId)).catch(() => {});
            this._trackPendingRelease(p);
            await p;
          } catch {
            // ignore
          }
        }
        return false;
      }
      this._leaseGen += 1;
      this._acquireGen += 1;
      this._held = true;
      this._mode = 'storage-lease';
      this._leaseExpiresAtMs = acquiredAt + this._leaseTtlMs;
      this._stopRenewTimer();
      const timer = setInterval(() => {
        this.renewOnce();
      }, this._leaseRenewMs);
      if (typeof timer.unref === 'function') timer.unref();
      this._renewTimer = timer;
      this._releaseFn = () => {
        this._leaseGen += 1;
        this._stopRenewTimer();
        this._held = false;
        this._mode = 'none';
        this._leaseExpiresAtMs = 0;
        this._releaseFn = null;
        if (this._store && typeof this._store.releaseLease === 'function') {
          let p;
          try {
            p = Promise.resolve(this._store.releaseLease(this._ownerId)).catch(() => {});
          } catch {
            p = Promise.resolve();
          }
          this._trackPendingRelease(p);
          return p;
        }
        return Promise.resolve();
      };
      return true;
    }

    this._mode = 'unsupported';
    return false;
  }

  release() {
    this._leaseGen += 1;
    this._stopRenewTimer();
    this._leaseExpiresAtMs = 0;
    if (this._releaseFn) {
      return this._releaseFn();
    }
    this._held = false;
    this._mode = 'none';
    return Promise.resolve();
  }
}

/**
 * Coordinates app state, unlocked session data, auto-lock timer, background resume verification,
 * and strict zeroization/destruction order on lock.
 */
export class SessionManager {
  constructor({
    vaultService,
    store,
    argon2Client,
    wallNow = () => Date.now(),
    monoNow = () => performance.now(),
    isHidden = () => (typeof document !== 'undefined' ? Boolean(document.hidden) : false),
    leaseTtlMs = 30_000,
    leaseRenewMs = 10_000,
    onStateChange = () => {},
    onPrivacyCover = () => {}
  }) {
    this._vault = vaultService;
    this._store = store;
    this._argon2 = argon2Client;
    this._wallNow = wallNow;
    this._monoNow = monoNow;
    this._isHidden = typeof isHidden === 'function' ? isHidden : () => false;
    this._onStateChange = onStateChange;
    this._onPrivacyCover = onPrivacyCover;

    this.attempts = new AttemptsController({ store, wallNow, monoNow });
    this._webLock = new ExclusiveSessionLock({
      lockName: WEB_LOCK_NAME,
      store,
      wallNow,
      leaseTtlMs,
      leaseRenewMs,
      onLeaseLost: () => {
        if (this.state === 'unlocked' || this._isTimedActive()) {
          this.lock({
            reason: 'lease_lost',
            notice: '排他ロックの維持に失敗したためロックしました。',
            noticeType: 'warn'
          });
        } else {
          this.cancelPendingOps();
        }
      }
    });

    this.state = 'booting';
    this.epoch = 0;
    this.opEpoch = 0;
    this.data = null; // Unlocked vault session data (hkdfBaseKey, notes, activeBytes, etc.)
    this.searchQuery = '';
    this.generatorResult = null;
    this.restoreStaging = null;
    this.backupExportStaging = null;
    this.timedWorkflow = null; // 'create' | 'restore' | null (B05)
    this.pendingNotice = null;
    this.pendingNoticeType = null;
    this.promptNewBackupBanner = false;

    this._lastActivityWallMs = null;
    this._lastActivityMonoMs = null;
    this._autoLockTimer = null;
    this._objectUrls = new Set();
    this._channel = null;
    this._visibilitySeq = 0;
    this._activeUnlockOps = new Set(); // G01 & G04: generation-bound active unlock tokens
    this._restorePreCommitState = null;

    // Compromise A (Wipe-All Simplification): Per-instance identity, shared scope lock & presence tracking
    this._disposed = false;
    this._instanceId = bytesToHex(randomBytes(16));
    this._scopeKey = resolveStoreScopeKey(store);
    this._presenceLockPrefix = `${INSTANCE_LOCK_PREFIX}${this._scopeKey}:`;
    this._presenceLockName = `${this._presenceLockPrefix}${this._instanceId}`;
    this._scopeLockName = `${SCOPE_LOCK_PREFIX}${this._scopeKey}`;
    this._releasePresenceLock = null;
    this._releaseScopeSharedLock = null;
    this._scopeSharedReleaseDone = Promise.resolve();
    this._wantScopeExclusive = false;
    this._releaseWipeScopeExclusiveLock = null;
    this._wipeScopeExclusiveHeld = false;
    this._wipePresenceWatchDepth = 0;
    this._otherInstanceObservedDuringWipe = false;
    this._pendingPresenceProbes = new Map(); // probeId -> () => void

    let scopeSet = activeInstancesByScope.get(this._scopeKey);
    if (!scopeSet) {
      scopeSet = new Set();
      activeInstancesByScope.set(this._scopeKey, scopeSet);
    }
    scopeSet.add(this._instanceId);
    this._startPresenceLock();

    if (typeof BroadcastChannel === 'function') {
      try {
        this._channel = new BroadcastChannel(BROADCAST_CHANNEL_NAME);
        this._channel.onmessage = (event) => {
          if (this._disposed) return;
          const msg = event.data;
          if (!msg || typeof msg !== 'object') return;
          if (msg.type === 'wipe_presence_announce') {
            if (msg.scopeKey === this._scopeKey && msg.senderId !== this._instanceId) {
              if (this._wipePresenceWatchDepth > 0) {
                this._otherInstanceObservedDuringWipe = true;
              }
              for (const resolver of Array.from(this._pendingPresenceProbes.values())) {
                resolver();
              }
            }
            return;
          }
          if (msg.type === 'wipe_presence_ping') {
            if (
              msg.scopeKey === this._scopeKey &&
              msg.senderId !== this._instanceId &&
              msg.probeId &&
              this._channel
            ) {
              if (this._wipePresenceWatchDepth > 0) {
                this._otherInstanceObservedDuringWipe = true;
              }
              for (const resolver of Array.from(this._pendingPresenceProbes.values())) {
                resolver();
              }
              try {
                this._channel.postMessage({
                  type: 'wipe_presence_pong',
                  probeId: msg.probeId,
                  senderId: this._instanceId,
                  scopeKey: this._scopeKey
                });
              } catch {
                // ignore
              }
            }
            return;
          }
          if (msg.type === 'wipe_presence_pong') {
            if (msg.scopeKey === this._scopeKey && msg.senderId !== this._instanceId && msg.probeId) {
              if (this._wipePresenceWatchDepth > 0) {
                this._otherInstanceObservedDuringWipe = true;
              }
              const resolver = this._pendingPresenceProbes.get(msg.probeId);
              if (resolver) resolver();
            }
            return;
          }
          if (msg.type === 'wiped') {
            if (msg.scopeKey && msg.scopeKey !== this._scopeKey) return;
            // Q07 defense-in-depth: Advance local store & attempts wipeEpoch on cross-tab wipe notice
            if (this._store && typeof this._store.noteExternalWipe === 'function') {
              this._store.noteExternalWipe();
            }
            this.attempts.bumpWipeEpoch();
            this.attempts.clearInMemoryDeadlines();
            // G05: Clear old vault's passphrase-change backup banner across wipe
            this.promptNewBackupBanner = false;
            this.lock({ reason: 'wiped_elsewhere', targetState: 'unset' });
            // Q07 remainder: Clean up any control record written back before delayed 'wiped' arrived
            if (
              this._store &&
              typeof this._store.cleanupResurrectedControlAfterWipe === 'function'
            ) {
              Promise.resolve(this._store.cleanupResurrectedControlAfterWipe()).catch(() => {});
            }
          } else if (msg.type === 'lock_all' && this.state === 'unlocked') {
            if (msg.scopeKey && msg.scopeKey !== this._scopeKey) return;
            this.lock({ reason: 'other_tab', targetState: 'locked' });
          }
        };
        // G01: Immediately announce startup so any in-flight wipe presence probe/watch detects this screen
        try {
          this._channel.postMessage({
            type: 'wipe_presence_announce',
            senderId: this._instanceId,
            scopeKey: this._scopeKey
          });
        } catch {
          // ignore startup announce failure; wipe checks explicitly fail safe on postMessage error (G02)
        }
      } catch {
        this._channel = null;
      }
    }
  }

  _startPresenceLock() {
    const locks = globalThis.navigator && globalThis.navigator.locks;
    if (!locks || typeof locks.request !== 'function') return;
    try {
      const req = locks.request(
        this._presenceLockName,
        { mode: 'exclusive' },
        () => {
          if (this._disposed) return;
          return new Promise((resolve) => {
            this._releasePresenceLock = () => {
              this._releasePresenceLock = null;
              resolve();
            };
          });
        }
      );
      Promise.resolve(req).catch(() => {});
    } catch {
      // ignore presence lock startup failure; checked explicitly at wipe time
    }
    this._acquireScopeSharedLock();
  }

  _acquireScopeSharedLock() {
    if (
      this._disposed ||
      this._releaseScopeSharedLock ||
      this._wantScopeExclusive ||
      this._wipeScopeExclusiveHeld
    ) {
      return;
    }
    const locks = globalThis.navigator && globalThis.navigator.locks;
    if (!locks || typeof locks.request !== 'function') return;
    let releaseDoneResolve = null;
    const releaseDone = new Promise((res) => {
      releaseDoneResolve = res;
    });
    this._scopeSharedReleaseDone = releaseDone;
    try {
      const req = locks.request(
        this._scopeLockName,
        { mode: 'shared' },
        () => {
          if (this._disposed || this._wantScopeExclusive || this._wipeScopeExclusiveHeld) {
            return;
          }
          return new Promise((resolve) => {
            this._releaseScopeSharedLock = () => {
              this._releaseScopeSharedLock = null;
              resolve();
              return releaseDone;
            };
          });
        }
      );
      Promise.resolve(req).then(
        () => {
          this._releaseScopeSharedLock = null;
          if (releaseDoneResolve) releaseDoneResolve();
        },
        () => {
          this._releaseScopeSharedLock = null;
          if (releaseDoneResolve) releaseDoneResolve();
        }
      );
    } catch {
      this._releaseScopeSharedLock = null;
      if (releaseDoneResolve) releaseDoneResolve();
    }
  }

  beginWipePresenceWatch() {
    if (this._wipePresenceWatchDepth === 0) {
      this._otherInstanceObservedDuringWipe = false;
    }
    this._wipePresenceWatchDepth += 1;
  }

  endWipePresenceWatch() {
    this._wipePresenceWatchDepth = Math.max(0, this._wipePresenceWatchDepth - 1);
    if (this._wipePresenceWatchDepth === 0) {
      this._otherInstanceObservedDuringWipe = false;
    }
  }

  wasOtherInstanceObservedDuringWipe() {
    return Boolean(this._otherInstanceObservedDuringWipe);
  }

  async _checkWebLocksForOtherInstances({ requireExclusiveScope = false } = {}) {
    const otherMsg =
      '他の画面で My Memo が開かれているため全消しを実行できません。他の画面を閉じてから実行してください。';
    const unavailableMsg =
      'この環境では他の画面が開いていないか確認できないため、全消しを実行できません。他の画面を閉じた上で、ブラウザの設定からサイトデータを削除してください。';
    const locks = globalThis.navigator && globalThis.navigator.locks;
    if (!locks || typeof locks.request !== 'function' || typeof locks.query !== 'function') {
      return { ok: false, reason: 'detection_unavailable', detector: 'web-locks-unavailable', message: unavailableMsg };
    }
    if (requireExclusiveScope && !this._wipeScopeExclusiveHeld) {
      return {
        ok: false,
        reason: 'detection_unavailable',
        detector: 'web-locks-scope-not-held',
        message: unavailableMsg
      };
    }
    try {
      const snapshot = await locks.query();
      const held = snapshot.held || [];
      const pending = snapshot.pending || [];
      const entries = [...held, ...pending];
      const foundOtherInstance = entries.some(
        (entry) =>
          entry &&
          typeof entry.name === 'string' &&
          entry.name.startsWith(this._presenceLockPrefix) &&
          entry.name !== this._presenceLockName
      );
      if (foundOtherInstance) {
        return { ok: false, reason: 'other_instance', detector: 'web-locks', message: otherMsg };
      }
      if (requireExclusiveScope) {
        const foundPendingScope = pending.some(
          (entry) => entry && entry.name === this._scopeLockName
        );
        const foundSharedScope = held.some(
          (entry) => entry && entry.name === this._scopeLockName && entry.mode === 'shared'
        );
        if (foundPendingScope || foundSharedScope) {
          return {
            ok: false,
            reason: 'other_instance',
            detector: 'web-locks-scope',
            message: otherMsg
          };
        }
      }
      return { ok: true, reason: null, detector: 'web-locks', message: null };
    } catch {
      // G02: Treat Web Locks query failure as detection unavailable (fail safe)
      return {
        ok: false,
        reason: 'detection_unavailable',
        detector: 'web-locks-error',
        message: unavailableMsg
      };
    }
  }

  /**
   * G01: Acquires an exclusive Web Lock on the DB scope (`my-memo-scope:<scopeKey>`) so solo
   * verification and destructive wipe cannot race against another screen starting up mid-check.
   * When Web Locks is not present in the environment, returns ok:true (handled by broadcast/lease).
   */
  async acquireWipeScopeExclusiveLock() {
    const otherMsg =
      '他の画面で My Memo が開かれているため全消しを実行できません。他の画面を閉じてから実行してください。';
    const unavailableMsg =
      'この環境では他の画面が開いていないか確認できないため、全消しを実行できません。他の画面を閉じた上で、ブラウザの設定からサイトデータを削除してください。';
    const locks = globalThis.navigator && globalThis.navigator.locks;
    const canUseWebLocksQuery = Boolean(
      locks && typeof locks.request === 'function' && typeof locks.query === 'function'
    );
    if (!canUseWebLocksQuery) {
      return { ok: true, acquired: false, reason: null, detector: 'none', message: null };
    }
    if (this._wipeScopeExclusiveHeld) {
      return { ok: true, acquired: true, reason: null, detector: 'web-locks-scope', message: null };
    }

    this._wantScopeExclusive = true;
    try {
      if (typeof this._releaseScopeSharedLock === 'function') {
        await this._releaseScopeSharedLock();
      } else {
        await this._scopeSharedReleaseDone;
      }

      const gotExclusive = await new Promise((resolve) => {
        let settled = false;
        const finish = (val) => {
          if (!settled) {
            settled = true;
            resolve(val);
          }
        };
        let releaseDoneResolve = null;
        const releaseDone = new Promise((res) => {
          releaseDoneResolve = res;
        });
        let req;
        try {
          req = locks.request(
            this._scopeLockName,
            { mode: 'exclusive', ifAvailable: true },
            (lock) => {
              if (!lock) {
                finish('unavailable');
                return;
              }
              if (this._disposed || !this._wantScopeExclusive) {
                finish('cancelled');
                return;
              }
              this._wipeScopeExclusiveHeld = true;
              return new Promise((release) => {
                this._releaseWipeScopeExclusiveLock = () => {
                  this._wipeScopeExclusiveHeld = false;
                  this._releaseWipeScopeExclusiveLock = null;
                  release();
                  return releaseDone;
                };
                finish('acquired');
              });
            }
          );
        } catch {
          if (releaseDoneResolve) releaseDoneResolve();
          finish('error');
          return;
        }
        Promise.resolve(req).then(
          () => {
            this._wipeScopeExclusiveHeld = false;
            this._releaseWipeScopeExclusiveLock = null;
            if (releaseDoneResolve) releaseDoneResolve();
            finish('unavailable');
          },
          () => {
            this._wipeScopeExclusiveHeld = false;
            this._releaseWipeScopeExclusiveLock = null;
            if (releaseDoneResolve) releaseDoneResolve();
            finish('error');
          }
        );
      });

      if (gotExclusive === 'error') {
        this._wantScopeExclusive = false;
        this._acquireScopeSharedLock();
        return {
          ok: false,
          acquired: false,
          reason: 'detection_unavailable',
          detector: 'web-locks-error',
          message: unavailableMsg
        };
      }
      if (gotExclusive !== 'acquired') {
        this._wantScopeExclusive = false;
        this._acquireScopeSharedLock();
        return {
          ok: false,
          acquired: false,
          reason: 'other_instance',
          detector: 'web-locks-scope',
          message: otherMsg
        };
      }

      // Immediately verify no other instance lock (held/pending) or pending scope lock exists
      const queryRes = await this._checkWebLocksForOtherInstances({ requireExclusiveScope: true });
      if (!queryRes.ok) {
        await this.releaseWipeScopeExclusiveLock();
        return { ...queryRes, acquired: false };
      }
      return { ok: true, acquired: true, reason: null, detector: 'web-locks-scope', message: null };
    } catch {
      await this.releaseWipeScopeExclusiveLock();
      return {
        ok: false,
        acquired: false,
        reason: 'detection_unavailable',
        detector: 'web-locks-error',
        message: unavailableMsg
      };
    }
  }

  async releaseWipeScopeExclusiveLock() {
    this._wantScopeExclusive = false;
    if (typeof this._releaseWipeScopeExclusiveLock === 'function') {
      await this._releaseWipeScopeExclusiveLock();
    } else {
      this._wipeScopeExclusiveHeld = false;
    }
    if (!this._disposed) {
      this._acquireScopeSharedLock();
    }
  }

  _probeOtherInstancesViaBroadcast(timeoutMs = 80) {
    if (!this._channel || typeof this._channel.postMessage !== 'function') {
      return Promise.resolve({
        ok: false,
        found: false,
        error: new Error('BroadcastChannel unavailable')
      });
    }
    const probeId = bytesToHex(randomBytes(8));
    return new Promise((resolve) => {
      let settled = false;
      const done = (result) => {
        if (settled) return;
        settled = true;
        this._pendingPresenceProbes.delete(probeId);
        clearTimeout(timer);
        resolve(result);
      };
      this._pendingPresenceProbes.set(probeId, () =>
        done({ ok: true, found: true, error: null })
      );
      const timer = setTimeout(() => done({ ok: true, found: false, error: null }), timeoutMs);
      if (typeof timer.unref === 'function') timer.unref();
      try {
        this._channel.postMessage({
          type: 'wipe_presence_ping',
          probeId,
          senderId: this._instanceId,
          scopeKey: this._scopeKey
        });
      } catch (err) {
        // G02: Distinguish send failure (detection unavailable) from silent timeout (no other screen)
        done({ ok: false, found: false, error: err || new Error('postMessage failed') });
      }
    });
  }

  /**
   * Compromise A (Wipe-All Simplification):
   * Verifies that NO other screen/instance has the same DB open before executing Wipe-All.
   * Uses in-process registry + Web Locks query + BroadcastChannel ping/pong + storage lease.
   * Fails safe (refuses wipe with explanation) when cross-context detection is unavailable
   * or when a detector throws (G02).
   */
  async checkOtherInstancesForWipe({ probeTimeoutMs = 80 } = {}) {
    const otherMsg =
      '他の画面で My Memo が開かれているため全消しを実行できません。他の画面を閉じてから実行してください。';
    const unavailableMsg =
      'この環境では他の画面が開いていないか確認できないため、全消しを実行できません。他の画面を閉じた上で、ブラウザの設定からサイトデータを削除してください。';

    this.beginWipePresenceWatch();
    try {
      if (this._otherInstanceObservedDuringWipe) {
        return { ok: false, reason: 'other_instance', detector: 'broadcast-announce', message: otherMsg };
      }

      // 1. In-process registry (same runtime, same DB name or shared MemoryVaultStore)
      const localSet = activeInstancesByScope.get(this._scopeKey);
      if (localSet) {
        for (const id of localSet) {
          if (id !== this._instanceId) {
            return { ok: false, reason: 'other_instance', detector: 'process-registry', message: otherMsg };
          }
        }
      }

      const locks = globalThis.navigator && globalThis.navigator.locks;
      const canUseWebLocksQuery = Boolean(
        locks && typeof locks.request === 'function' && typeof locks.query === 'function'
      );
      const canUseBroadcast = Boolean(this._channel && typeof this._channel.postMessage === 'function');

      // Fail safe when NO cross-context detection mechanism is supported in this environment
      if (!canUseWebLocksQuery && !canUseBroadcast) {
        return {
          ok: false,
          reason: 'detection_unavailable',
          detector: 'none',
          message: unavailableMsg
        };
      }

      let webLocksSucceeded = false;
      let broadcastSucceeded = false;

      // 2. Web Locks query (detects other live or background/frozen tabs on the same DB)
      if (canUseWebLocksQuery) {
        const wlRes = await this._checkWebLocksForOtherInstances({ requireExclusiveScope: false });
        if (!wlRes.ok) {
          return wlRes;
        }
        webLocksSucceeded = true;
      }

      // 3. BroadcastChannel ping/pong probe
      if (canUseBroadcast) {
        const probe = await this._probeOtherInstancesViaBroadcast(probeTimeoutMs);
        if (!probe.ok) {
          return {
            ok: false,
            reason: 'detection_unavailable',
            detector: 'broadcast-error',
            message: unavailableMsg
          };
        }
        if (probe.found) {
          return {
            ok: false,
            reason: 'other_instance',
            detector: 'broadcast-channel',
            message: otherMsg
          };
        }
        broadcastSucceeded = true;
      }

      if (!webLocksSucceeded && !broadcastSucceeded) {
        return {
          ok: false,
          reason: 'detection_unavailable',
          detector: 'none',
          message: unavailableMsg
        };
      }

      // 4. Storage-layer lease check (detects another active lease holder even across reloads)
      if (
        !this.hasExclusiveLock() &&
        this._store &&
        typeof this._store.hasOtherActiveLease === 'function'
      ) {
        let otherLease = false;
        try {
          otherLease = await this._store.hasOtherActiveLease(
            this._webLock._ownerId,
            this._wallNow()
          );
        } catch {
          // Exclusive lock acquisition will surface storage errors if DB is inaccessible
        }
        if (otherLease) {
          return {
            ok: false,
            reason: 'other_instance',
            detector: 'storage-lease',
            message: otherMsg
          };
        }
        // Re-check announce watch, registry, and Web Locks after async lease read (G01)
        if (this._otherInstanceObservedDuringWipe) {
          return { ok: false, reason: 'other_instance', detector: 'broadcast-announce', message: otherMsg };
        }
        const postLeaseSet = activeInstancesByScope.get(this._scopeKey);
        if (postLeaseSet) {
          for (const id of postLeaseSet) {
            if (id !== this._instanceId) {
              return { ok: false, reason: 'other_instance', detector: 'process-registry', message: otherMsg };
            }
          }
        }
        if (canUseWebLocksQuery) {
          const wlAfterLease = await this._checkWebLocksForOtherInstances({ requireExclusiveScope: false });
          if (!wlAfterLease.ok) {
            return wlAfterLease;
          }
        }
      }

      const detector =
        webLocksSucceeded && broadcastSucceeded
          ? 'web-locks+broadcast'
          : webLocksSucceeded
            ? 'web-locks'
            : 'broadcast-channel';

      return {
        ok: true,
        reason: null,
        detector,
        message: null
      };
    } finally {
      this.endWipePresenceWatch();
    }
  }

  /**
   * G01: Final solo verification executed AFTER exclusive session lock and (when Web Locks
   * exists) exclusive scope lock are already held, and again immediately before clearing stores.
   */
  async verifySoloForWipeFinal({ probeTimeoutMs = 80, skipBroadcastProbe = false } = {}) {
    const otherMsg =
      '他の画面で My Memo が開かれているため全消しを実行できません。他の画面を閉じてから実行してください。';
    const unavailableMsg =
      'この環境では他の画面が開いていないか確認できないため、全消しを実行できません。他の画面を閉じた上で、ブラウザの設定からサイトデータを削除してください。';

    if (this._otherInstanceObservedDuringWipe) {
      return { ok: false, reason: 'other_instance', detector: 'broadcast-announce', message: otherMsg };
    }

    const localSet = activeInstancesByScope.get(this._scopeKey);
    if (localSet) {
      for (const id of localSet) {
        if (id !== this._instanceId) {
          return { ok: false, reason: 'other_instance', detector: 'process-registry', message: otherMsg };
        }
      }
    }

    const locks = globalThis.navigator && globalThis.navigator.locks;
    const canUseWebLocksQuery = Boolean(
      locks && typeof locks.request === 'function' && typeof locks.query === 'function'
    );
    const canUseBroadcast = Boolean(this._channel && typeof this._channel.postMessage === 'function');

    if (!canUseWebLocksQuery && !canUseBroadcast) {
      return {
        ok: false,
        reason: 'detection_unavailable',
        detector: 'none',
        message: unavailableMsg
      };
    }

    let webLocksSucceeded = false;
    let broadcastSucceeded = false;

    if (canUseWebLocksQuery) {
      const wlRes = await this._checkWebLocksForOtherInstances({ requireExclusiveScope: true });
      if (!wlRes.ok) {
        return wlRes;
      }
      webLocksSucceeded = true;
    }

    if (canUseBroadcast) {
      if (!skipBroadcastProbe) {
        const probe = await this._probeOtherInstancesViaBroadcast(probeTimeoutMs);
        if (!probe.ok) {
          return {
            ok: false,
            reason: 'detection_unavailable',
            detector: 'broadcast-error',
            message: unavailableMsg
          };
        }
        if (probe.found) {
          return {
            ok: false,
            reason: 'other_instance',
            detector: 'broadcast-channel',
            message: otherMsg
          };
        }
      }
      broadcastSucceeded = true;
    }

    // Re-verify immediately after async BroadcastChannel probe so a screen launched during the
    // probe window is caught by announce flag, registry, or held/pending Web Locks (G01).
    if (this._otherInstanceObservedDuringWipe) {
      return { ok: false, reason: 'other_instance', detector: 'broadcast-announce', message: otherMsg };
    }
    const postProbeSet = activeInstancesByScope.get(this._scopeKey);
    if (postProbeSet) {
      for (const id of postProbeSet) {
        if (id !== this._instanceId) {
          return { ok: false, reason: 'other_instance', detector: 'process-registry', message: otherMsg };
        }
      }
    }
    if (canUseWebLocksQuery && !skipBroadcastProbe) {
      const wlPost = await this._checkWebLocksForOtherInstances({ requireExclusiveScope: true });
      if (!wlPost.ok) {
        return wlPost;
      }
    }

    if (!this.hasExclusiveLock()) {
      return { ok: false, reason: 'other_instance', detector: 'exclusive-lock-lost', message: otherMsg };
    }

    if (!webLocksSucceeded && !broadcastSucceeded) {
      return {
        ok: false,
        reason: 'detection_unavailable',
        detector: 'none',
        message: unavailableMsg
      };
    }

    const detector =
      webLocksSucceeded && broadcastSucceeded
        ? 'web-locks+broadcast'
        : webLocksSucceeded
          ? 'web-locks'
          : 'broadcast-channel';

    return { ok: true, reason: null, detector, message: null };
  }

  dispose() {
    if (this._disposed) return;
    this._disposed = true;
    this._wantScopeExclusive = false;
    this._wipePresenceWatchDepth = 0;
    this._otherInstanceObservedDuringWipe = false;
    const scopeSet = activeInstancesByScope.get(this._scopeKey);
    if (scopeSet) {
      scopeSet.delete(this._instanceId);
      if (scopeSet.size === 0) {
        activeInstancesByScope.delete(this._scopeKey);
      }
    }
    if (typeof this._releasePresenceLock === 'function') {
      this._releasePresenceLock();
    }
    if (typeof this._releaseScopeSharedLock === 'function') {
      this._releaseScopeSharedLock();
    }
    if (typeof this._releaseWipeScopeExclusiveLock === 'function') {
      this._releaseWipeScopeExclusiveLock();
    }
    this._wipeScopeExclusiveHeld = false;
    this._pendingPresenceProbes.clear();
    this._activeUnlockOps.clear();
    this._clearTimer();
    this.releaseExclusiveSession();
    if (this._channel && typeof this._channel.close === 'function') {
      try {
        this._channel.close();
      } catch {
        // ignore
      }
      this._channel = null;
    }
  }

  getAutoLockLimitMs() {
    const mins = this.data ? this.data.autoLockMinutes : DEFAULT_AUTOLOCK_MINUTES;
    return mins * 60 * 1000;
  }

  registerObjectUrl(url) {
    if (url) this._objectUrls.add(url);
  }

  revokeAllObjectUrls() {
    for (const url of this._objectUrls) {
      try {
        if (typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
          URL.revokeObjectURL(url);
        }
      } catch {
        // ignore
      }
    }
    this._objectUrls.clear();
  }

  clearGeneratorResult() {
    this.generatorResult = null;
  }

  clearRestoreStaging() {
    if (this.restoreStaging) {
      if (this.restoreStaging.fileBytes instanceof Uint8Array) {
        zeroize(this.restoreStaging.fileBytes);
      }
      // Do NOT mutate any frozen/shared verifiedBackup array in-place (A01)
      this.restoreStaging = null;
    }
  }

  clearBackupExportStaging() {
    if (this.backupExportStaging) {
      if (this.backupExportStaging.bytes instanceof Uint8Array) {
        zeroize(this.backupExportStaging.bytes);
      }
      this.backupExportStaging = null;
    }
    this.revokeAllObjectUrls();
  }

  /**
   * Creates a processing-generation guard checked across await boundaries and before DB writes (A01, B06).
   */
  beginOperation() {
    const epoch = this.epoch;
    const opEpoch = this.opEpoch;
    return {
      epoch,
      opEpoch,
      isValid: () => this.epoch === epoch && this.opEpoch === opEpoch,
      assertValid: () => {
        if (this.epoch !== epoch || this.opEpoch !== opEpoch) {
          throw new CryptoError('CANCELLED', '処理を中止しました。');
        }
      }
    };
  }

  cancelPendingOps() {
    this.opEpoch += 1;
    if (this._argon2) {
      this._argon2.abortAndTerminate();
    }
  }

  async acquireExclusiveSession() {
    return this._webLock.acquire();
  }

  getExclusiveLockGen() {
    return this._webLock.getAcquireGen();
  }

  hasExclusiveLock() {
    return this._webLock.isHeld();
  }

  releaseExclusiveSession() {
    return this._webLock.release();
  }

  releaseExclusiveSessionIfGen(expectedGen) {
    return this._webLock.releaseIfGen(expectedGen);
  }

  pauseExclusiveLeaseRenewal() {
    this._webLock.pauseLeaseRenewal();
  }

  getExclusiveLockMode() {
    return this._webLock.mode;
  }

  getExclusiveLockOwnerId() {
    return this._webLock.getOwnerId();
  }

  invalidateClearedStorageLease() {
    this._webLock.invalidateStorageLease();
  }

  get _unlockingCount() {
    let count = 0;
    for (const tok of this._activeUnlockOps) {
      if (!tok.op || tok.op.isValid()) {
        count += 1;
      }
    }
    return count;
  }

  beginUnlocking(op = null) {
    const token = { op };
    this._activeUnlockOps.add(token);
    return () => {
      this._activeUnlockOps.delete(token);
    };
  }

  endUnlocking(token = null) {
    if (token) {
      this._activeUnlockOps.delete(token);
      return;
    }
    const first = this._activeUnlockOps.values().next().value;
    if (first) this._activeUnlockOps.delete(first);
  }

  /**
   * Q04: Distinguishes in-flight restore commit from 'unset' so expiration/leave
   * checks never misclassify a committed vault as empty/unset.
   */
  enterRestoringState(preCommitState) {
    this._restorePreCommitState = preCommitState;
    this.state = 'restoring';
  }

  markRestoreCommitted() {
    this._restorePreCommitState = null;
    this.state = 'restore_committed';
  }

  activateUnlockedSession(sessionData, { notice = null, noticeType = null } = {}) {
    this.data = sessionData;
    this.state = 'unlocked';
    this._restorePreCommitState = null;
    this.timedWorkflow = null;
    this.searchQuery = '';
    this.clearGeneratorResult();
    this.clearRestoreStaging();
    this.clearBackupExportStaging();
    this.pendingNotice = notice;
    this.pendingNoticeType = notice ? noticeType || 'ok' : null;
    this.recordUserActivity();
    this._scheduleTimer();
    this._onStateChange(this.state);
  }

  updateSessionData(nextData) {
    if (this.state !== 'unlocked' || !this.data) return;
    this.data = nextData;
    this._scheduleTimer();
  }

  _isTimedActive() {
    return (
      this.state === 'unlocked' ||
      this.state === 'restoring' ||
      this.state === 'restore_committed' ||
      Boolean(this.timedWorkflow) ||
      Boolean(this.restoreStaging || this.backupExportStaging)
    );
  }

  startTimedWorkflow(name) {
    this.timedWorkflow = name;
    this._lastActivityWallMs = this._wallNow();
    this._lastActivityMonoMs = this._monoNow();
    this._scheduleTimer();
  }

  stopTimedWorkflow() {
    this.timedWorkflow = null;
    if (!this._isTimedActive()) {
      this._clearTimer();
      this._lastActivityWallMs = null;
      this._lastActivityMonoMs = null;
    }
  }

  ensureActivityTimer() {
    if (!this._isTimedActive()) return;
    if (this._lastActivityWallMs === null || this._lastActivityMonoMs === null) {
      this._lastActivityWallMs = this._wallNow();
      this._lastActivityMonoMs = this._monoNow();
    }
    this._scheduleTimer();
  }

  /**
   * Records genuine foreground user activity.
   * Checks timeout FIRST so an action after expiry locks rather than extending! (Design 7.3)
   */
  recordUserActivity() {
    if (!this._isTimedActive()) return true;
    if (this._lastActivityWallMs !== null && this._lastActivityMonoMs !== null) {
      const check = checkAutoLockExpired({
        lastActivityWallMs: this._lastActivityWallMs,
        lastActivityMonoMs: this._lastActivityMonoMs,
        nowWallMs: this._wallNow(),
        nowMonoMs: this._monoNow(),
        limitMs: this.getAutoLockLimitMs()
      });
      if (check.expired) {
        this.lock({ reason: check.reason });
        return false;
      }
    }
    this._lastActivityWallMs = this._wallNow();
    this._lastActivityMonoMs = this._monoNow();
    this._scheduleTimer();
    return true;
  }

  _hasTimedStaging() {
    return Boolean(this.restoreStaging || this.backupExportStaging);
  }

  startActivityBaseline() {
    this._lastActivityWallMs = this._wallNow();
    this._lastActivityMonoMs = this._monoNow();
    this._scheduleTimer();
  }

  checkExpirationNow() {
    if (!this._isTimedActive()) {
      return { expired: false };
    }
    const check = checkAutoLockExpired({
      lastActivityWallMs: this._lastActivityWallMs,
      lastActivityMonoMs: this._lastActivityMonoMs,
      nowWallMs: this._wallNow(),
      nowMonoMs: this._monoNow(),
      limitMs: this.getAutoLockLimitMs()
    });
    if (check.expired) {
      this.lock({ reason: check.reason });
    }
    return check;
  }

  _clearTimer() {
    if (this._autoLockTimer !== null) {
      clearTimeout(this._autoLockTimer);
      this._autoLockTimer = null;
    }
  }

  _scheduleTimer() {
    this._clearTimer();
    if (!this._isTimedActive()) return;
    if (this._lastActivityWallMs === null || this._lastActivityMonoMs === null) return;
    const check = checkAutoLockExpired({
      lastActivityWallMs: this._lastActivityWallMs,
      lastActivityMonoMs: this._lastActivityMonoMs,
      nowWallMs: this._wallNow(),
      nowMonoMs: this._monoNow(),
      limitMs: this.getAutoLockLimitMs()
    });
    if (check.expired) {
      this.lock({ reason: check.reason });
      return;
    }
    // Cap timeout interval to 60s to re-evaluate clock anomalies promptly
    const delay = Math.min(check.remainingMs, 60_000);
    this._autoLockTimer = setTimeout(() => {
      this._autoLockTimer = null;
      const res = this.checkExpirationNow();
      if (!res.expired) {
        this._scheduleTimer();
      }
    }, delay);
  }

  _uncoverIfVisible(expectedSeq = null) {
    // Q03 (Principle 7): Never lift the privacy curtain while the document is hidden
    // or if a newer visibility transition superseded this resume check.
    if (this._isHidden()) {
      return;
    }
    if (expectedSeq !== null && expectedSeq !== this._visibilitySeq) {
      return;
    }
    this._onPrivacyCover(false);
  }

  /**
   * Called immediately when page becomes hidden: covers screen and checks deadline before hiding (C05).
   */
  handleHidden() {
    this._visibilitySeq += 1;
    if (this._isTimedActive() || this._unlockingCount > 0) {
      this._onPrivacyCover(true);
      if (this._isTimedActive()) {
        this.checkExpirationNow();
      }
    }
  }

  /**
   * Q01 (Principle 5): Page-leave intervention across ALL active flows (unlock, create,
   * restore, export, save, delete, passphrase change, wipe).
   */
  handlePageHide() {
    this._visibilitySeq += 1;
    if (this.state === 'error') {
      // Preserve error state while invalidating pending ops (e.g. restore from error)
      this.epoch += 1;
      this.opEpoch += 1;
      this._clearTimer();
      if (this._argon2) {
        this._argon2.abortAndTerminate();
      }
      this.timedWorkflow = null;
      this.clearRestoreStaging();
      this._webLock.release();
      return;
    }
    if (this.state === 'wiping') {
      // Invalidate pre-clear wipe ops without tearing down an active wipe's exclusive lock mid-flight
      this.cancelPendingOps();
      return;
    }
    if (
      this.state === 'unlocked' ||
      this.state === 'locked' ||
      this.state === 'restoring' ||
      this.state === 'restore_committed' ||
      this._isTimedActive() ||
      this._unlockingCount > 0
    ) {
      this.lock({ reason: 'pagehide' });
      return;
    }
    // booting / unset idle: invalidate any pending operation generation & abort KDF
    this.cancelPendingOps();
    this._webLock.release();
  }

  /**
   * Called when page becomes visible / focused again:
   * Verifies expiration, clock monotonicity, and DB active baseline BEFORE uncovering UI.
   * Re-checks current hidden state & visibility sequence at completion before lifting curtain (Q03).
   */
  async handleResume() {
    const mySeq = ++this._visibilitySeq;
    if (this._isHidden()) {
      if (this._isTimedActive() || this._unlockingCount > 0) {
        this._onPrivacyCover(true);
      }
      return;
    }

    if (this.state !== 'unlocked') {
      // Keep privacy curtain up during active destructive wipe;
      // boot and rechecking render non-sensitive loading/recheck guidance and uncover when visible (G03 / Q12).
      if (this.state === 'wiping') {
        return;
      }
      if (this.state === 'booting' || this.state === 'rechecking') {
        this._uncoverIfVisible(mySeq);
        return;
      }
      if (this._isTimedActive()) {
        const check = this.checkExpirationNow();
        if (check.expired) {
          this._uncoverIfVisible(mySeq);
          return;
        }
      }
      this._uncoverIfVisible(mySeq);
      return;
    }

    const myEpoch = this.epoch;
    if (!this.hasExclusiveLock()) {
      if (this.state === 'unlocked') {
        this.lock({
          reason: 'lease_lost',
          notice: '排他ロックを保持していないためロックしました。',
          noticeType: 'warn'
        });
      }
      this._uncoverIfVisible(mySeq);
      return;
    }
    const check = this.checkExpirationNow();
    if (check.expired) {
      this._uncoverIfVisible(mySeq);
      return;
    }

    try {
      const currentActive = await this._store.readActiveBytes();
      if (myEpoch !== this.epoch || this.state !== 'unlocked' || !this.data || !this.hasExclusiveLock()) {
        this._uncoverIfVisible(mySeq);
        return;
      }
      if (!currentActive || !constantTimeEqual(currentActive, this.data.activeBytes)) {
        this.lock({
          reason: 'db_changed',
          notice: 'ほかの操作により保管庫の状態が変わったためロックしました。'
        });
        this._uncoverIfVisible(mySeq);
        return;
      }
      const postCheck = this.checkExpirationNow();
      if (postCheck.expired) {
        this._uncoverIfVisible(mySeq);
        return;
      }
    } catch {
      if (myEpoch === this.epoch && this.state === 'unlocked') {
        this.lock({ reason: 'resume_check_failed' });
      }
      this._uncoverIfVisible(mySeq);
      return;
    }

    if (mySeq !== this._visibilitySeq || this._isHidden()) {
      if (this._isHidden() && (this._isTimedActive() || this._unlockingCount > 0)) {
        this._onPrivacyCover(true);
      }
      return;
    }

    this._scheduleTimer();
    this._uncoverIfVisible(mySeq);
  }

  notifyBroadcast(type) {
    if (!this._channel) return;
    try {
      this._channel.postMessage({ type, scopeKey: this._scopeKey, senderId: this._instanceId });
    } catch {
      // ignore
    }
  }

  /**
   * Strict lock & destruction sequence (Design 7.3):
   * 1. Cover sensitive display
   * 2. Invalidate session epoch & opEpoch to reject in-flight async responses
   * 3. Stop timers & terminate Argon2id Worker
   * 4. Discard search, generator, restore staging, backup staging, object URLs
   * 5. Zeroize mutable key/buffer arrays and drop CryptoKey & note references
   * 6. Release exclusive lock (unless keepExclusiveLock is explicitly requested for wipe)
   * 7. Transition to locked (or unset) and notify UI to clear DOM and render lock screen
   */
  lock({
    reason = 'manual',
    targetState = null,
    notice = null,
    noticeType = null,
    keepExclusiveLock = false
  } = {}) {
    this._onPrivacyCover(true);
    this.epoch += 1;
    this.opEpoch += 1;
    this._clearTimer();

    if (this._argon2) {
      this._argon2.abortAndTerminate();
    }
    if (this._vault) {
      this._vault.clearWorkingNonces();
    }

    this.timedWorkflow = null;
    this.searchQuery = '';
    this.clearGeneratorResult();
    this.clearRestoreStaging();
    this.clearBackupExportStaging();

    if (this.data) {
      if (this.data.activeBytes instanceof Uint8Array) {
        zeroize(this.data.activeBytes);
      }
      if (Array.isArray(this.data.notes)) {
        for (const n of this.data.notes) {
          if (n.noteId instanceof Uint8Array) zeroize(n.noteId);
        }
        this.data.notes.length = 0;
      }
      if (Array.isArray(this.data.catalogEntries)) {
        for (const e of this.data.catalogEntries) {
          if (e.noteId instanceof Uint8Array) zeroize(e.noteId);
          if (e.boxSha256 instanceof Uint8Array) zeroize(e.boxSha256);
        }
        this.data.catalogEntries.length = 0;
      }
      this.data.hkdfBaseKey = null;
      this.data = null;
    }

    this._lastActivityWallMs = null;
    this._lastActivityMonoMs = null;
    if (!keepExclusiveLock) {
      this._webLock.release();
    }

    const prevState = this.state;
    const prevRestoreOrigin = this._restorePreCommitState;
    this._restorePreCommitState = null;

    // Q04 remainder: When restore commit from 'unset' is interrupted BEFORE result returns,
    // storage outcome is unknown — transition to 'rechecking' (NEVER 'unset') until re-verified.
    const nextState =
      targetState ||
      (prevState === 'unset' || prevState === 'wiped'
        ? 'unset'
        : prevState === 'restoring' && prevRestoreOrigin === 'unset'
          ? 'rechecking'
          : 'locked');
    this.state = nextState;

    const prevPendingNotice = this.pendingNotice;
    const prevPendingNoticeType = this.pendingNoticeType;
    const defaultTypeForReason =
      reason === 'post_verify_failed' || reason === 'restore_verify_failed'
        ? 'error'
        : reason === 'lease_lost'
          ? 'warn'
          : reason === 'wiped'
            ? 'ok'
            : 'info';

    // G05: Clear old vault's backup prompt banner on any wipe transition
    if (
      reason === 'wiping' ||
      reason === 'wiped' ||
      reason === 'wiped_elsewhere' ||
      nextState === 'wiping'
    ) {
      this.promptNewBackupBanner = false;
    }

    // Q09 / N06: Preserve already-queued pendingNotice when lock() is called without an explicit notice,
    // while giving explicit lock notices priority and clearing stale notices on wipe transitions.
    if (notice) {
      this.pendingNotice = notice;
      this.pendingNoticeType = noticeType || defaultTypeForReason;
    } else if (reason === 'wiping' || reason === 'wiped_elsewhere' || nextState === 'wiping') {
      this.pendingNotice = null;
      this.pendingNoticeType = null;
    } else if (reason === 'timeout') {
      const timeoutText = '一定時間操作がなかったためロックしました。';
      if (prevPendingNotice) {
        this.pendingNotice = `${timeoutText} ${prevPendingNotice}`;
        this.pendingNoticeType =
          prevPendingNoticeType === 'error' || prevPendingNoticeType === 'warn'
            ? prevPendingNoticeType
            : 'info';
      } else {
        this.pendingNotice = timeoutText;
        this.pendingNoticeType = noticeType || 'info';
      }
    } else if (prevPendingNotice) {
      this.pendingNotice = prevPendingNotice;
      this.pendingNoticeType = prevPendingNoticeType || 'info';
    } else {
      this.pendingNotice = null;
      this.pendingNoticeType = noticeType || defaultTypeForReason;
    }

    this._onStateChange(this.state, { reason });
    if (!this._isHidden() && this.state !== 'wiping') {
      this._onPrivacyCover(false);
    }
  }
}
