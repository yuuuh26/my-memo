/**
 * My Memo v1.3.0 — UI View Renderers & Foreground Modal Dialogs
 * All user strings are rendered strictly via textContent / TextNodes (never innerHTML).
 * Envelope A (passphrase) only.
 */

import {
  ALLOWED_AUTOLOCK_MINUTES,
  normalizeLineEndings,
  validateNewPassphrase
} from './core-format.js';
import {
  DEFAULT_GENERATOR_OPTIONS,
  generatePassword
} from './generator.js';
import {
  buildFullCopyText,
  findAllMatches,
  formatTimestamp,
  getNoteHeading,
  searchNotes
} from './search.js';
import { formatWaitDuration } from './session.js';

export const APP_VERSION = '1.3.0';
export const APP_CREDIT = 'Made by YUU';
// Configured at publish time; empty string displays "公開URLは未設定です" per Design 4.5
export const PUBLIC_URL = 'https://yuuuh26.github.io/my-memo/';

const SECURITY_BOUNDARY_NOTE =
  '改変された配布物の実行、解除中の端末操作、OS・キーボード（IME）の入力履歴、画面撮影、コピー先や外部ファイル保存先の管理まではPWAで保証できません。';

// --- Safe DOM helpers ---

export function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'className') {
        node.className = v;
      } else if (k === 'text') {
        node.textContent = v;
      } else if (k.startsWith('on') && typeof v === 'function') {
        node.addEventListener(k.slice(2).toLowerCase(), v);
      } else if (k === 'checked' || k === 'disabled' || k === 'readOnly' || k === 'value') {
        node[k] = v;
      } else {
        node.setAttribute(k, v === true ? '' : String(v));
      }
    }
  }
  for (const child of children) {
    if (child === undefined || child === null || child === false) continue;
    if (typeof child === 'string' || typeof child === 'number') {
      node.appendChild(document.createTextNode(String(child)));
    } else if (Array.isArray(child)) {
      for (const c of child) {
        if (c) node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
      }
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

export function clearContainer(container) {
  while (container.firstChild) {
    container.removeChild(container.firstChild);
  }
}

// Q12: Clear in-progress display during asynchronous external waits (e.g. Storage Persist, wait lookup)
export function renderLoadingView(
  root,
  { title = 'My Memo', message = '処理しています…', hint = null } = {}
) {
  clearContainer(root);
  const main = el('main', { className: 'page-main' });
  const card = el(
    'section',
    { className: 'card' },
    el('h2', { text: title }),
    renderMessageBox('info', message)
  );
  if (hint) {
    card.appendChild(el('p', { className: 'small-note', text: hint }));
  }
  main.appendChild(card);
  main.appendChild(renderFooter());
  root.appendChild(main);
}

function renderFooter() {
  return el('footer', { className: 'app-footer' }, `My Memo v${APP_VERSION} — ${APP_CREDIT}`);
}

function renderMessageBox(type, text, extraItems = null) {
  if (!text && (!extraItems || extraItems.length === 0)) return null;
  const cls =
    type === 'error'
      ? 'msg-box msg-error'
      : type === 'warn'
        ? 'msg-box msg-warn'
        : type === 'ok'
          ? 'msg-box msg-ok'
          : 'msg-box msg-info';
  const box = el('div', { className: cls, role: type === 'error' ? 'alert' : 'status' });
  if (text) box.appendChild(el('div', { text }));
  if (extraItems && extraItems.length > 0) {
    const ul = el('ul', { className: 'msg-list' });
    for (const item of extraItems) {
      ul.appendChild(el('li', { text: item }));
    }
    box.appendChild(ul);
  }
  return box;
}

function createPasswordField({
  id,
  label,
  autocomplete = 'off',
  placeholder = '',
  onInput = null,
  onEnter = null
}) {
  const input = el('input', {
    id,
    type: 'password',
    autocomplete,
    autocorrect: 'off',
    autocapitalize: 'off',
    spellcheck: 'false',
    placeholder
  });
  const toggleBtn = el('button', {
    type: 'button',
    className: 'btn-secondary btn-toggle',
    text: '表示',
    'aria-label': `${label}を表示切替`,
    onClick: () => {
      const showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      toggleBtn.textContent = showing ? '表示' : '隠す';
    }
  });
  if (onInput) {
    input.addEventListener('input', () => onInput(input.value));
  }
  if (onEnter) {
    input.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && !ev.isComposing) {
        ev.preventDefault();
        onEnter();
      }
    });
  }
  const wrap = el(
    'div',
    { className: 'field' },
    el('label', { className: 'field-label', for: id, text: label }),
    el('div', { className: 'input-row' }, input, toggleBtn)
  );
  return { wrap, input, toggleBtn };
}

function renderTopbar({ title, leftBtn = null, rightItems = [] }) {
  const left = el('div', { className: 'topbar-left' });
  if (leftBtn) left.appendChild(leftBtn);
  const titleEl = el('h1', { className: 'topbar-title', text: title });
  left.appendChild(titleEl);

  const right = el('div', { className: 'topbar-right' });
  for (const item of rightItems) {
    if (item) right.appendChild(item);
  }
  const header = el('header', { className: 'topbar' }, left, right);
  header._titleEl = titleEl;
  return header;
}

// --- Modal Controller (single foreground modal with focus trap & background inert) ---

export class ModalManager {
  constructor(modalRoot, { backgroundRoot = null } = {}) {
    this._root = modalRoot;
    this._backgroundRoot = backgroundRoot;
    this._current = null;
    this._ensureRootClass();
    this._keyHandler = (ev) => {
      if (!this._current) return;
      if (ev.key === 'Escape' && this._current.allowCancel) {
        ev.preventDefault();
        this.close(null);
      } else if (ev.key === 'Tab') {
        const focusables = this._getFocusables();
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (ev.shiftKey && document.activeElement === first) {
          ev.preventDefault();
          last.focus();
        } else if (!ev.shiftKey && document.activeElement === last) {
          ev.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener('keydown', this._keyHandler);
  }

  _ensureRootClass() {
    if (!this._root) return;
    if (this._root.classList && typeof this._root.classList.add === 'function') {
      this._root.classList.add('modal-root');
    } else if (typeof this._root.className === 'string') {
      const classes = this._root.className.split(/\s+/).filter(Boolean);
      if (!classes.includes('modal-root')) {
        classes.push('modal-root');
        this._root.className = classes.join(' ');
      }
    }
  }

  _getBackgroundRoot() {
    if (this._backgroundRoot) return this._backgroundRoot;
    return typeof document !== 'undefined' && typeof document.getElementById === 'function'
      ? document.getElementById('app-root')
      : null;
  }

  _setBackgroundInert(inert) {
    const bg = this._getBackgroundRoot();
    if (!bg) return;
    bg.inert = Boolean(inert);
    if (inert) {
      if (typeof bg.setAttribute === 'function') bg.setAttribute('aria-hidden', 'true');
    } else {
      if (typeof bg.removeAttribute === 'function') bg.removeAttribute('aria-hidden');
    }
  }

  isOpen() {
    return this._current !== null;
  }

  canCancel() {
    return Boolean(this._current && this._current.allowCancel);
  }

  setAllowCancel(allow) {
    if (this._current) {
      this._current.allowCancel = Boolean(allow);
    }
  }

  destroy() {
    this.close(null, { silent: true });
    document.removeEventListener('keydown', this._keyHandler);
  }

  _getFocusables() {
    if (!this._root || typeof this._root.querySelectorAll !== 'function') return [];
    return Array.from(
      this._root.querySelectorAll(
        'button:not(:disabled), input:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])'
      )
    );
  }

  open({ title, badgeText = null, bodyNodes = [], actions = [], allowCancel = true, onClose = null }) {
    this.close(null, { silent: true });
    this._ensureRootClass();
    const prevFocus = document.activeElement;

    const dialog = el('div', {
      className: 'modal-dialog',
      role: 'dialog',
      'aria-modal': 'true',
      'aria-label': title
    });

    if (badgeText) {
      dialog.appendChild(el('span', { className: 'step-indicator', text: badgeText }));
    }
    dialog.appendChild(el('h2', { text: title }));

    const bodyWrap = el('div', { className: 'modal-body' });
    for (const node of bodyNodes) {
      if (node) bodyWrap.appendChild(typeof node === 'string' ? el('p', { text: node }) : node);
    }
    dialog.appendChild(bodyWrap);

    const actionsWrap = el('div', { className: 'modal-actions' });
    let defaultBtn = null;
    let cancelBtn = null;
    for (const act of actions) {
      const btn = el('button', {
        type: 'button',
        className: act.className || 'btn-secondary',
        text: act.label,
        disabled: Boolean(act.disabled),
        onClick: () => {
          if (act.onClick) act.onClick(btn);
        }
      });
      if (act.ref) act.ref(btn);
      if (act.isDefault) defaultBtn = btn;
      if (act.label === '取消') cancelBtn = btn;
      actionsWrap.appendChild(btn);
    }
    dialog.appendChild(actionsWrap);

    clearContainer(this._root);
    this._root.appendChild(dialog);
    this._root.hidden = false;
    this._setBackgroundInert(true);

    this._current = { allowCancel, onClose, prevFocus };

    const target = defaultBtn || cancelBtn || this._getFocusables()[0];
    if (target && typeof target.focus === 'function') target.focus();
  }

  close(result = null, { silent = false } = {}) {
    if (!this._current) return;
    const prev = this._current;
    this._current = null;
    clearContainer(this._root);
    this._root.hidden = true;
    this._setBackgroundInert(false);
    if (!silent && typeof prev.onClose === 'function') {
      prev.onClose(result);
    }
    if (
      prev.prevFocus &&
      typeof prev.prevFocus.focus === 'function' &&
      typeof document.contains === 'function' &&
      document.contains(prev.prevFocus)
    ) {
      prev.prevFocus.focus();
    }
  }
}

/**
 * 3-step progressive confirmation modal for Wipe All (Override Decision #3 & Design 4.6).
 * Default action at every step is Cancel.
 */
export function openWipeAllThreeStepModal(modal, onConfirmExecute) {
  const showStep1 = () => {
    modal.open({
      title: 'この端末のデータを全消し',
      badgeText: '確認 1 / 3',
      bodyNodes: [
        el('p', {
          text: 'メモ、鍵の封筒、設定を全て消します。この端末の保管庫は二度と開けません。別に保存したバックアップだけが復元手段です。'
        }),
        el('div', {
          className: 'msg-box msg-warn',
          text: '外部に保存したバックアップファイル、クリップボードやキーボード履歴、端末の永続化許可、記憶媒体上の物理的な痕跡は消去の対象外です。他の画面が開いている場合や処理が進行中の場合は実行できません。'
        })
      ],
      actions: [
        {
          label: '取消',
          className: 'btn-secondary',
          isDefault: true,
          onClick: () => modal.close('cancel')
        },
        {
          label: '次へ進む',
          className: 'btn-danger',
          onClick: () => showStep2()
        }
      ]
    });
  };

  const showStep2 = () => {
    modal.open({
      title: '元に戻せない操作です',
      badgeText: '確認 2 / 3',
      bodyNodes: [
        el('p', {
          text: 'バックアップが端末の外になければ、保存していたメモには二度と戻れません。パスフレーズや運営側での復旧もできません。'
        }),
        el('p', {
          text: '本当にこの端末の全データを消去する最終確認へ進みますか？'
        })
      ],
      actions: [
        {
          label: '取消',
          className: 'btn-secondary',
          isDefault: true,
          onClick: () => modal.close('cancel')
        },
        {
          label: '最終確認へ',
          className: 'btn-danger',
          onClick: () => showStep3()
        }
      ]
    });
  };

  const showStep3 = () => {
    let execBtn = null;
    const checkbox = el('input', {
      type: 'checkbox',
      id: 'wipe-confirm-check',
      onChange: () => {
        if (execBtn) execBtn.disabled = !checkbox.checked;
      }
    });
    const checkRow = el(
      'label',
      { className: 'check-row', for: 'wipe-confirm-check' },
      checkbox,
      el('span', { text: '元に戻せないことを確認しました' })
    );

    modal.open({
      title: '最終確認：全て消す',
      badgeText: '確認 3 / 3',
      bodyNodes: [
        el('p', {
          text: '下の確認欄にチェックを入れると「全て消す」が押せるようになります。実行すると即座にこの端末内の全データを消去します。'
        }),
        checkRow
      ],
      actions: [
        {
          label: '取消',
          className: 'btn-secondary',
          isDefault: true,
          onClick: () => modal.close('cancel')
        },
        {
          label: '全て消す',
          className: 'btn-danger',
          disabled: true,
          ref: (btn) => {
            execBtn = btn;
          },
          onClick: () => {
            if (!checkbox.checked) return;
            modal.close('confirm');
            onConfirmExecute();
          }
        }
      ]
    });
  };

  showStep1();
}

// --- Screen 1: Unset ---

export function renderUnsetView(root, { notice, secondaryNotice = null, onCreateNew, onRestore }) {
  clearContainer(root);
  const main = el('main', { className: 'page-main' });

  main.appendChild(
    el(
      'section',
      { className: 'brand-hero' },
      el('img', {
        className: 'brand-icon',
        src: './icons/icon-192.png',
        alt: 'My Memo アイコン',
        width: '56',
        height: '56'
      }),
      el(
        'div',
        null,
        el('h1', { text: 'My Memo' }),
        el('p', { className: 'brand-meta', text: `v${APP_VERSION} / ${APP_CREDIT}` })
      )
    )
  );

  if (notice) {
    main.appendChild(renderMessageBox(notice.type || 'info', notice.text));
  }
  if (secondaryNotice && secondaryNotice.text) {
    main.appendChild(renderMessageBox(secondaryNotice.type || 'warn', secondaryNotice.text));
  }

  main.appendChild(
    el(
      'section',
      { className: 'card' },
      el('h2', { text: 'はじめに' }),
      el('p', {
        className: 'muted',
        text: 'メモはすべてこの端末内だけで暗号化して保管します。外部通信やクラウド同期は行いません。'
      }),
      el('p', {
        className: 'small-note',
        text: SECURITY_BOUNDARY_NOTE
      }),
      el(
        'div',
        { className: 'btn-stack' },
        el('button', {
          type: 'button',
          className: 'btn-primary btn-full',
          text: '新しく作る',
          onClick: onCreateNew
        }),
        el('button', {
          type: 'button',
          className: 'btn-secondary btn-full',
          text: '暗号化バックアップから復元',
          onClick: onRestore
        })
      )
    )
  );

  main.appendChild(renderFooter());
  root.appendChild(main);
}

// --- Screen 2: Create New Vault ---

export function renderCreateVaultView(root, { onSubmit, onBack }) {
  clearContainer(root);

  let active = true;
  let busy = false;
  const backBtn = el('button', {
    type: 'button',
    className: 'btn-ghost',
    text: '戻る',
    onClick: () => {
      if (active && !busy) onBack();
    }
  });

  root.appendChild(
    renderTopbar({
      title: '新しい保管庫を作成',
      leftBtn: backBtn
    })
  );

  const main = el('main', { className: 'page-main' });
  const card = el('section', { className: 'card' });
  const statusArea = el('div');
  const feedbackArea = el('div');

  const submitBtn = el('button', {
    type: 'button',
    className: 'btn-primary btn-full',
    text: '保管庫を作成する',
    disabled: true
  });

  const confirmCheck = el('input', {
    type: 'checkbox',
    id: 'create-ack-check'
  });

  const p1 = createPasswordField({
    id: 'create-pass-1',
    label: 'パスフレーズ（8文字以上）',
    autocomplete: 'off',
    placeholder: '8文字以上（20文字以上を推奨）',
    onInput: () => refreshValidation()
  });

  const p2 = createPasswordField({
    id: 'create-pass-2',
    label: 'パスフレーズ（確認のため再入力）',
    autocomplete: 'off',
    placeholder: '同じパスフレーズを再入力',
    onInput: () => refreshValidation(),
    onEnter: () => handleCreate()
  });

  confirmCheck.addEventListener('change', () => refreshValidation());

  const lenHint = el('p', { className: 'small-note', text: '現在の文字数：0文字（8文字以上で作成可能）' });

  function setControlsDisabled(disabled) {
    backBtn.disabled = disabled;
    p1.input.disabled = disabled;
    p2.input.disabled = disabled;
    confirmCheck.disabled = disabled;
  }

  function refreshValidation() {
    clearContainer(feedbackArea);
    const val1 = p1.input.value;
    const val2 = p2.input.value;
    const res = validateNewPassphrase(val1, val2.length > 0 ? val2 : undefined);
    lenHint.textContent = `現在の文字数：${res.length}文字（8文字以上で作成可能）`;

    if (val1.length > 0 || val2.length > 0) {
      if (res.errors.length > 0) {
        feedbackArea.appendChild(renderMessageBox('error', null, res.errors));
      }
      if (res.warnings.length > 0) {
        feedbackArea.appendChild(renderMessageBox('warn', null, res.warnings));
      }
    }

    const fullCheck = validateNewPassphrase(val1, val2);
    submitBtn.disabled = busy || !fullCheck.ok || !confirmCheck.checked;
  }

  async function handleCreate() {
    if (!active || busy) return;
    clearContainer(statusArea);
    const val1 = p1.input.value;
    const val2 = p2.input.value;
    const check = validateNewPassphrase(val1, val2);
    if (!check.ok) {
      statusArea.appendChild(renderMessageBox('error', check.errors[0]));
      return;
    }
    if (!confirmCheck.checked) {
      statusArea.appendChild(
        renderMessageBox('error', 'パスフレーズを忘れた場合に復元できないことを確認してください。')
      );
      return;
    }

    busy = true;
    setControlsDisabled(true);
    submitBtn.disabled = true;
    submitBtn.textContent = '鍵を生成して作成中…';
    statusArea.appendChild(renderMessageBox('info', '暗号鍵を作成しています。このままお待ちください…'));

    try {
      const res = await onSubmit(val1, val2);
      p1.input.value = '';
      p2.input.value = '';
      if (!active || (res && res.handled)) return;
    } catch (err) {
      busy = false;
      if (!active) return;
      setControlsDisabled(false);
      submitBtn.textContent = '保管庫を作成する';
      clearContainer(statusArea);
      statusArea.appendChild(
        renderMessageBox('error', err && err.message ? err.message : '保管庫の作成に失敗しました。')
      );
      refreshValidation();
    }
  }

  submitBtn.addEventListener('click', handleCreate);

  card.appendChild(el('h2', { text: 'パスフレーズを設定' }));
  card.appendChild(
    renderMessageBox(
      'info',
      '空白・大文字小文字・全角半角も同じように入力してください。文字種の制限はありませんが、20文字以上をおすすめします。'
    )
  );
  card.appendChild(el('p', { className: 'small-note', text: SECURITY_BOUNDARY_NOTE }));
  card.appendChild(p1.wrap);
  card.appendChild(lenHint);
  card.appendChild(p2.wrap);
  card.appendChild(feedbackArea);

  card.appendChild(
    el(
      'label',
      { className: 'check-row', for: 'create-ack-check' },
      confirmCheck,
      el('span', {
        text: 'パスフレーズを忘れると復元できません。メモも開けません。運営側での再発行はできません。'
      })
    )
  );

  card.appendChild(statusArea);
  card.appendChild(el('div', { className: 'btn-row' }, submitBtn));
  main.appendChild(card);
  main.appendChild(renderFooter());
  root.appendChild(main);
  if (typeof p1.input.focus === 'function') p1.input.focus();

  return {
    cleanup: () => {
      active = false;
    }
  };
}

// --- Screen 3: Setup Done ---

export function renderSetupDoneView(root, { persistState, onContinue, onLock }) {
  clearContainer(root);
  root.appendChild(
    renderTopbar({
      title: '保管庫の作成完了',
      rightItems: onLock
        ? [
            el('button', {
              type: 'button',
              className: 'btn-secondary',
              text: 'ロック',
              onClick: onLock
            })
          ]
        : []
    })
  );

  const main = el('main', { className: 'page-main' });
  main.appendChild(
    el(
      'section',
      { className: 'card' },
      el('h2', { text: '保管庫を作成しました' }),
      renderMessageBox('ok', '初期設定（自動ロック30分・0件）を保存し、読み戻しを確認しました。'),
      el('h3', { text: '保存領域の永続化状態' }),
      renderMessageBox(
        persistState.recordWriteFailed
          ? 'warn'
          : persistState.status === 'granted'
            ? 'ok'
            : 'warn',
        persistState.message
      ),
      el('p', { className: 'small-note', text: persistState.advice }),
      el('hr', { className: 'divider' }),
      el('h3', { text: '暗号化バックアップについて' }),
      el('p', {
        className: 'muted',
        text: '重要な変更の後に書き出し、端末の外にも最新・前回・前々回の3つを残してください。新しいファイルを確認してから古いものを整理してください。'
      }),
      el(
        'div',
        { className: 'btn-row' },
        el('button', {
          type: 'button',
          className: 'btn-primary btn-full',
          text: 'メモ一覧へ進む',
          onClick: onContinue
        })
      )
    )
  );

  main.appendChild(renderFooter());
  root.appendChild(main);
}

// --- Screen 4: Locked ---

export function renderLockedView(
  root,
  {
    notice,
    secondaryNotice = null,
    initialWaitMs = 0,
    initialWaitError = null,
    onBeginUnlockAttempt = null,
    onUnlock,
    onCancelUnlock,
    onRestoreReplace,
    onWipeAll,
    getWaitMs,
    getWaitState = null
  }
) {
  clearContainer(root);
  const main = el('main', { className: 'page-main' });

  main.appendChild(
    el(
      'section',
      { className: 'brand-hero' },
      el('img', {
        className: 'brand-icon',
        src: './icons/icon-192.png',
        alt: 'My Memo アイコン',
        width: '56',
        height: '56'
      }),
      el(
        'div',
        null,
        el('h1', { text: 'My Memo' }),
        el('p', { className: 'brand-meta', text: 'ロック中' })
      )
    )
  );

  const statusArea = el('div');
  if (notice) {
    statusArea.appendChild(renderMessageBox(notice.type || 'info', notice.text));
  }
  if (secondaryNotice && secondaryNotice.text) {
    statusArea.appendChild(renderMessageBox(secondaryNotice.type || 'warn', secondaryNotice.text));
  }

  let active = true;
  let unlocking = false;
  let checkingWait = false;
  let navigatingRestore = false;
  let waitTimer = null;

  const unlockBtn = el('button', {
    type: 'button',
    className: 'btn-primary btn-full',
    text: 'パスフレーズで開く'
  });

  const cancelBtn = el('button', {
    type: 'button',
    className: 'btn-secondary btn-full',
    text: '解除を中止',
    hidden: true,
    onClick: () => {
      if (!active) return;
      if (unlocking) {
        cancelBtn.disabled = true;
        cancelBtn.textContent = '中止しています…';
        onCancelUnlock();
      }
    }
  });

  const waitArea = el('div');

  const passField = createPasswordField({
    id: 'unlock-pass',
    label: 'パスフレーズ',
    autocomplete: 'off',
    placeholder: 'パスフレーズを入力',
    onEnter: () => triggerUnlock()
  });

  function stopWaitTimer() {
    if (waitTimer !== null) {
      clearInterval(waitTimer);
      waitTimer = null;
    }
  }

  async function readWait() {
    if (typeof getWaitState === 'function') {
      return getWaitState();
    }
    const rem = await getWaitMs();
    return { remainingMs: rem, error: null };
  }

  async function refreshWaitState(knownWaitMs = null, knownError = null) {
    if (!active) return;
    const st =
      knownWaitMs !== null || knownError !== null
        ? { remainingMs: knownWaitMs || 0, error: knownError }
        : await readWait();
    if (!active) return;
    const rem = st.remainingMs;
    clearContainer(waitArea);
    if (st.error) {
      waitArea.appendChild(
        renderMessageBox('error', `待機記録を読み込めませんでした：${st.error}`)
      );
    }
    if (rem > 0) {
      unlockBtn.disabled = true;
      unlockBtn.textContent = `待機中（あと${formatWaitDuration(rem)}）`;
      waitArea.appendChild(
        renderMessageBox(
          'warn',
          `連続して失敗したため待機中です。あと${formatWaitDuration(rem)}で再入力できます。`
        )
      );
      if (waitTimer === null) {
        waitTimer = setInterval(() => {
          refreshWaitState(null, null);
        }, 1000);
      }
    } else {
      stopWaitTimer();
      if (!unlocking) {
        unlockBtn.disabled = false;
        unlockBtn.textContent = 'パスフレーズで開く';
      }
    }
  }

  async function triggerUnlock() {
    if (!active || unlocking || checkingWait) return;
    // G01 Reproduction 2: Track normal unlock as active from the VERY start (including initial readWait)
    const attemptHandle =
      typeof onBeginUnlockAttempt === 'function' ? onBeginUnlockAttempt() : null;
    checkingWait = true;
    unlockBtn.disabled = true;
    try {
      let st;
      try {
        st = await readWait();
      } finally {
        checkingWait = false;
      }
      if (!active || (attemptHandle && attemptHandle.op && !attemptHandle.op.isValid())) return;
      if (st.error) {
        await refreshWaitState(st.remainingMs, st.error);
        return;
      }
      if (st.remainingMs > 0) {
        await refreshWaitState(st.remainingMs, null);
        return;
      }
      const pass = passField.input.value;
      if (!pass) {
        unlockBtn.disabled = false;
        clearContainer(statusArea);
        statusArea.appendChild(renderMessageBox('error', 'パスフレーズを入力してください。'));
        return;
      }

      unlocking = true;
      unlockBtn.disabled = true;
      unlockBtn.textContent = '鍵を確認しています…';
      cancelBtn.disabled = false;
      cancelBtn.textContent = '解除を中止';
      cancelBtn.hidden = false;
      clearContainer(statusArea);
      statusArea.appendChild(renderMessageBox('info', 'パスフレーズを確認して全メモを検証しています…'));

      try {
        await onUnlock(
          pass,
          (done, total) => {
            if (active && total > 0) {
              unlockBtn.textContent = `復号中 (${done} / ${total})…`;
            }
          },
          attemptHandle ? attemptHandle.op : null
        );
        passField.input.value = '';
        stopWaitTimer();
      } catch (err) {
        unlocking = false;
        if (!active) return;
        cancelBtn.hidden = true;
        cancelBtn.disabled = false;
        cancelBtn.textContent = '解除を中止';
        clearContainer(statusArea);
        if (err && err.code === 'CANCELLED') {
          statusArea.appendChild(renderMessageBox('info', 'ロック解除を取り消しました。'));
        } else {
          statusArea.appendChild(
            renderMessageBox('error', err && err.message ? err.message : 'ロック解除に失敗しました。')
          );
        }
        await refreshWaitState(null, null);
      }
    } finally {
      if (attemptHandle && typeof attemptHandle.end === 'function') {
        attemptHandle.end();
      }
    }
  }

  unlockBtn.addEventListener('click', triggerUnlock);

  const card = el(
    'section',
    { className: 'card' },
    el('h2', { text: 'パスフレーズでロック解除' }),
    statusArea,
    waitArea,
    passField.wrap,
    el('p', {
      className: 'small-note',
      text: '空白・大文字小文字・全角半角も同じように入力してください。'
    }),
    el('div', { className: 'btn-stack' }, unlockBtn, cancelBtn)
  );

  const auxCard = el(
    'section',
    { className: 'card' },
    el('h2', { text: '開けないときの操作' }),
    el('p', {
      className: 'muted',
      text: '別の暗号化バックアップで置き換えるか、この端末のデータを全消しできます。'
    }),
    el(
      'div',
      { className: 'btn-stack' },
      el('button', {
        type: 'button',
        className: 'btn-secondary btn-full',
        text: 'バックアップから置き換える',
        onClick: async () => {
          if (!active || navigatingRestore) return;
          navigatingRestore = true;
          stopWaitTimer();
          try {
            await onRestoreReplace();
          } finally {
            navigatingRestore = false;
          }
        }
      }),
      el('button', {
        type: 'button',
        className: 'btn-danger btn-full',
        text: 'この端末のデータを全消し',
        onClick: () => {
          onWipeAll();
        }
      })
    )
  );

  main.appendChild(card);
  main.appendChild(auxCard);
  main.appendChild(renderFooter());
  root.appendChild(main);

  refreshWaitState(initialWaitMs, initialWaitError);
  if (typeof passField.input.focus === 'function') passField.input.focus();

  return {
    cleanup: () => {
      active = false;
      stopWaitTimer();
    }
  };
}

// --- Screen 5: Error / Corrupted Vault ---

export function renderErrorView(
  root,
  { message, canReplaceFromBackup, canWipe, onRetry, onRestoreReplace, onWipeAll }
) {
  clearContainer(root);
  let active = true;
  let navigatingRestore = false;
  root.appendChild(renderTopbar({ title: '保管庫の状態確認' }));

  const main = el('main', { className: 'page-main' });
  const btnStack = el(
    'div',
    { className: 'btn-stack' },
    el('button', {
      type: 'button',
      className: 'btn-primary btn-full',
      text: '再読み込みして確認',
      onClick: () => {
        if (active) onRetry();
      }
    })
  );

  if (canReplaceFromBackup) {
    btnStack.appendChild(
      el('button', {
        type: 'button',
        className: 'btn-secondary btn-full',
        text: 'バックアップから置き換える',
        onClick: async () => {
          if (!active || navigatingRestore) return;
          navigatingRestore = true;
          try {
            await onRestoreReplace();
          } finally {
            navigatingRestore = false;
          }
        }
      })
    );
  }

  if (canWipe) {
    btnStack.appendChild(
      el('button', {
        type: 'button',
        className: 'btn-danger btn-full',
        text: 'この端末のデータを全消し',
        onClick: () => {
          if (active) onWipeAll();
        }
      })
    );
  }

  main.appendChild(
    el(
      'section',
      { className: 'card card-danger' },
      el('h2', { text: '保管庫を開けません' }),
      renderMessageBox('error', message),
      el('p', {
        className: 'small-note',
        text: '自動でデータを初期化していません。必要に応じて再確認やバックアップからの復元を行ってください。'
      }),
      btnStack
    )
  );

  main.appendChild(renderFooter());
  root.appendChild(main);

  return {
    cleanup: () => {
      active = false;
    }
  };
}

// --- Screen 6: Note List & Search ---

function listIcon(kind) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(svg.namespaceURI, 'path');
  path.setAttribute('d', {
    pinned: 'M8 3h8l-1 8 3 3v1H6v-1l3-3zM12 15v6',
    favorite: 'M12 3l2.8 5.8 6.4.9-4.6 4.5 1.1 6.4-5.7-3-5.7 3 1.1-6.4-4.6-4.5 6.4-.9z',
    archived: 'M3 4h18v4H3zM5 8v12h14V8M12 10v7m-3-3 3 3 3-3',
    restore: 'M3 4h18v4H3zM5 8v12h14V8M12 18v-7m-3 3 3-3 3 3',
    up: 'M12 20V4M5 11l7-7 7 7',
    down: 'M12 4v16M5 13l7 7 7-7'
  }[kind]);
  svg.appendChild(path);
  return svg;
}

export function renderListView(
  root,
  {
    notes,
    archiveOpen = false,
    onArchiveViewChange,
    favoritesOnly,
    onFilterChange,
    onOrganize,
    searchQuery,
    notice,
    secondaryNotice = null,
    showBackupPrompt,
    onSearchChange,
    onNewNote,
    onOpenNote,
    onOpenGenerator,
    onOpenSettings,
    onOpenBackup,
    onLock
  }
) {
  clearContainer(root);

  root.appendChild(
    renderTopbar({
      title: 'My Memo',
      rightItems: [
        el('button', {
          type: 'button',
          className: 'btn-ghost',
          text: '生成',
          onClick: onOpenGenerator
        }),
        el('button', {
          type: 'button',
          className: 'btn-ghost',
          text: '設定',
          onClick: onOpenSettings
        }),
        el('button', {
          type: 'button',
          className: 'btn-secondary',
          text: 'ロック',
          onClick: onLock
        })
      ]
    })
  );

  const main = el('main', { className: 'page-main' });
  let active = true;

  const noticeArea = el('div');
  function paintNotice(nextNotice, nextSecondary = null) {
    clearContainer(noticeArea);
    if (nextNotice && nextNotice.text) {
      noticeArea.appendChild(renderMessageBox(nextNotice.type || 'ok', nextNotice.text));
    }
    if (nextSecondary && nextSecondary.text) {
      noticeArea.appendChild(renderMessageBox(nextSecondary.type || 'warn', nextSecondary.text));
    }
  }
  if (notice || secondaryNotice) {
    paintNotice(notice, secondaryNotice);
  }
  main.appendChild(noticeArea);

  const loadingNoticeArea = el('div');
  function paintLoadingNotice(nextLoading) {
    clearContainer(loadingNoticeArea);
    if (nextLoading && nextLoading.text) {
      loadingNoticeArea.appendChild(
        renderMessageBox(nextLoading.type || 'info', nextLoading.text)
      );
    }
  }
  main.appendChild(loadingNoticeArea);

  const backupPromptArea = el('div');
  function paintBackupPrompt() {
    clearContainer(backupPromptArea);
    const promptBox = el(
      'div',
      { className: 'msg-box msg-warn' },
      el('div', {
        text: 'パスフレーズを変更しました。新しいパスフレーズで開けるバックアップを作成してください。'
      }),
      el(
        'div',
        { className: 'btn-row' },
        el('button', {
          type: 'button',
          className: 'btn-secondary',
          text: 'バックアップを書き出す',
          onClick: onOpenBackup
        })
      )
    );
    backupPromptArea.appendChild(promptBox);
  }
  if (showBackupPrompt) {
    paintBackupPrompt();
  }
  main.appendChild(backupPromptArea);

  // Search input with IME composition handling
  let composing = false;
  const searchInput = el('input', {
    type: 'search',
    value: searchQuery,
    placeholder: 'タイトル・本文を検索…',
    'aria-label': 'メモを検索',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'off',
    spellcheck: 'false'
  });

  const clearBtn = el('button', {
    type: 'button',
    className: 'btn-secondary',
    text: '消去',
    hidden: searchQuery.length === 0,
    onClick: () => {
      searchInput.value = '';
      clearBtn.hidden = true;
      onSearchChange('');
      renderResults('');
      searchInput.focus();
    }
  });

  const countLabel = el('span', { className: 'muted' });
  const resultsContainer = el('div');
  let renderGen = 0;
  let chunkTimer = null;

  function cancelPendingChunk() {
    if (chunkTimer !== null) {
      clearTimeout(chunkTimer);
      chunkTimer = null;
    }
  }

  let moving = false;
  let writing = false;
  const newBtn = el('button', {
    type: 'button', className: 'btn-primary', text: '＋ 新規メモ', onClick: onNewNote
  });
  function switchList(archive) {
    if (archiveOpen === archive || writing) return;
    archiveOpen = archive;
    onArchiveViewChange(archive);
    favoritesOnly = false;
    onFilterChange(false);
    moving = false;
    clearFeedback();
    renderResults(searchInput.value);
  }
  const activeCount = el('span');
  const archiveCount = el('span');
  const activeBtn = el('button', {
    type: 'button', onClick: () => switchList(false)
  }, 'メモ', activeCount);
  const archiveBtn = el('button', {
    type: 'button', onClick: () => switchList(true)
  }, listIcon('archived'), 'アーカイブ', archiveCount);
  const filterBtn = el('button', {
    type: 'button', className: 'btn-ghost favorite-filter', text: '★ お気に入り',
    onClick: () => {
      favoritesOnly = !favoritesOnly;
      onFilterChange(favoritesOnly);
      renderResults(searchInput.value);
    }
  });
  const moveBtn = el('button', {
    type: 'button', className: 'btn-ghost move-mode', text: '並べ替え',
    onClick: () => {
      clearFeedback();
      moving = !moving;
      renderResults(searchInput.value);
    }
  });
  const moveHint = el('div', { className: 'small-note move-hint' });
  const actionStatus = el('div', { role: 'status', className: 'action-status' });

  let feedbackTimer = null;
  function clearFeedback() {
    clearTimeout(feedbackTimer);
    clearContainer(actionStatus);
  }

  function showArchiveFeedback(note) {
    actionStatus.appendChild(el('span', {
      text: note.archived ? 'メモ一覧に戻しました' : 'アーカイブしました'
    }));
    actionStatus.appendChild(el('button', {
      type: 'button', className: 'btn-ghost', text: '元に戻す',
      onClick: () => changeList(note, 'archived', true)
    }));
    feedbackTimer = setTimeout(clearFeedback, 6000);
  }

  async function changeList(note, action, undo = false) {
    if (writing || !active) return;
    writing = true;
    clearFeedback();
    main.inert = true;
    try {
      const next = await onOrganize(note.idHex, action);
      if (!active || !next) return;
      notes = next;
      renderResults(searchInput.value, note.idHex, action);
      if (action === 'archived' && !undo) showArchiveFeedback(note);
    } catch {
      if (active) {
        actionStatus.textContent = '表示設定を保存できませんでした。もう一度お試しください。';
        feedbackTimer = setTimeout(clearFeedback, 8000);
      }
    } finally {
      if (active) main.inert = false;
      writing = false;
    }
  }

  function buildNoteListItem(item, previous, next) {
    const headingInfo = getNoteHeading(item.note);
    const headingDiv = el('div', { className: 'note-card-heading' });
    if (headingInfo.usesTitle && item.titleMatch) {
      const t = item.note.title;
      const idx = item.titleMatch.index;
      const len = item.titleMatch.length;
      headingDiv.appendChild(document.createTextNode(t.slice(0, idx)));
      headingDiv.appendChild(el('mark', { text: t.slice(idx, idx + len) }));
      headingDiv.appendChild(document.createTextNode(t.slice(idx + len)));
    } else {
      headingDiv.textContent = headingInfo.text;
    }

    const btn = el('button', {
      type: 'button',
      className: 'note-card-btn',
      onClick: () => { if (!writing) onOpenNote(item.note.idHex); }
    });
    btn.appendChild(headingDiv);

    if (item.excerpt && (item.excerptSource === 'body' || !headingInfo.usesTitle)) {
      const exc = el('div', { className: 'note-card-excerpt' });
      exc.appendChild(document.createTextNode(item.excerpt.before));
      exc.appendChild(el('mark', { text: item.excerpt.match }));
      exc.appendChild(document.createTextNode(item.excerpt.after));
      btn.appendChild(exc);
    }

    btn.appendChild(
      el(
        'div',
        { className: 'note-card-dates' },
        el('span', { text: `更新：${formatTimestamp(item.note.updatedAt)}` }),
        el('span', { text: `作成：${formatTimestamp(item.note.createdAt)}` })
      )
    );

    const n = item.note;
    const actions = el('div', { className: 'note-tools' });
    function tool(kind, label, disabled = false) {
      const toggle = kind === 'pinned' || kind === 'favorite';
      const control = el('button', {
        type: 'button', className: 'note-tool ' + kind, disabled, title: label,
        'aria-label': label, 'aria-pressed': toggle ? String(Boolean(n[kind])) : null,
        onClick: () => changeList(n, kind)
      }, listIcon(kind === 'archived' && n.archived ? 'restore' : kind));
      actions.appendChild(control);
    }
    if (moving) {
      tool('up', '上へ移動', !previous || Boolean(previous.note.pinned) !== Boolean(n.pinned));
      tool('down', '下へ移動', !next || Boolean(next.note.pinned) !== Boolean(n.pinned));
    } else {
      tool('pinned', n.pinned ? 'ピン留めを解除' : 'ピン留め');
      tool('favorite', n.favorite ? 'お気に入りから外す' : 'お気に入りに追加');
      tool('archived', n.archived ? 'メモ一覧に戻す' : 'アーカイブする');
    }
    return el('li', { className: n.pinned ? 'note-row is-pinned' : 'note-row' }, btn, actions);
  }

  function renderResults(q, focusId = null, action = null) {
    cancelPendingChunk();
    const myGen = ++renderGen;
    clearContainer(resultsContainer);
    const group = notes.filter(n => Boolean(n.archived) === archiveOpen);
    const archivedTotal = archiveOpen ? group.length : notes.length - group.length;
    activeCount.textContent = String(notes.length - archivedTotal);
    archiveCount.textContent = String(archivedTotal);
    activeBtn.setAttribute('aria-pressed', String(!archiveOpen));
    archiveBtn.setAttribute('aria-pressed', String(archiveOpen));
    searchInput.placeholder = archiveOpen ? 'アーカイブ内を検索…' : 'タイトル・本文を検索…';
    let matches;
    try {
      if (q || favoritesOnly || group.length < 2) moving = false;
      newBtn.hidden = archiveOpen || moving;
      filterBtn.hidden = moving || !group.length;
      filterBtn.setAttribute('aria-pressed', String(favoritesOnly));
      moveBtn.hidden = group.length < 2 || Boolean(q) || favoritesOnly;
      moveBtn.textContent = moving ? '完了' : '並べ替え';
      moveBtn.setAttribute('aria-pressed', String(moving));
      moveHint.hidden = !moving;
      moveHint.textContent = '↑ ↓ で移動すると自動保存します。ピン留めしたメモは上段で並べ替えられます。';
      matches = searchNotes(favoritesOnly ? group.filter(n => n.favorite) : group, q);
    } catch {
      countLabel.textContent = '';
      resultsContainer.appendChild(
        renderMessageBox('error', '検索を完了できません。もう一度お試しください。')
      );
      return;
    }

    countLabel.hidden = !group.length || (!favoritesOnly && !q);
    countLabel.textContent = `一致：${matches.length}件 / 全${group.length}件`;

    if (!group.length) {
      resultsContainer.appendChild(
        el(
          'div',
          { className: 'empty-state' },
          el('p', { text: archiveOpen ? 'アーカイブは空です' :
            notes.length ? 'すべてのメモがアーカイブにあります' : 'メモはまだありません' }),
          archiveOpen ? 'メモの右端にある箱のボタンを押すと、ここに移動します。' :
            notes.length ? '「アーカイブ」からいつでも一覧に戻せます。' : '「＋ 新規メモ」から作成できます。'
        )
      );
      return;
    }

    if (matches.length === 0) {
      resultsContainer.appendChild(
        el('div', { className: 'empty-state' }, el('p', { text: favoritesOnly && !q ? '☆ を押すと、ここにメモが表示されます。' : '一致するメモがありません' }))
      );
      return;
    }

    const ul = el('ul', { className: 'note-list' });
    const CHUNK_SIZE = 50;
    let offset = 0;

    function appendChunk() {
      if (myGen !== renderGen) return;
      const end = Math.min(offset + CHUNK_SIZE, matches.length);
      for (let i = offset; i < end; i++) {
        const row = buildNoteListItem(matches[i], matches[i - 1], matches[i + 1]);
        ul.appendChild(row);
        if (matches[i].note.idHex === focusId) {
          requestAnimationFrame(() => {
            if (!active || myGen !== renderGen) return;
            const target = row.querySelector('.' + action);
            if (!target) return;
            (target.disabled ? row.querySelector('.note-tool:enabled') || row.firstChild : target)
              .focus({ preventScroll: true });
            row.scrollIntoView({ block: 'nearest' });
          });
        }
      }
      offset = end;
      if (offset < matches.length) {
        chunkTimer = setTimeout(() => {
          chunkTimer = null;
          appendChunk();
        }, 0);
      }
    }

    appendChunk();
    resultsContainer.appendChild(ul);
  }

  searchInput.addEventListener('compositionstart', () => {
    composing = true;
  });
  searchInput.addEventListener('compositionend', () => {
    composing = false;
    const q = searchInput.value;
    clearBtn.hidden = q.length === 0;
    onSearchChange(q);
    renderResults(q);
  });
  searchInput.addEventListener('input', () => {
    const q = searchInput.value;
    clearBtn.hidden = q.length === 0;
    if (!composing) {
      onSearchChange(q);
      renderResults(q);
    }
  });

  main.appendChild(el('div', { className: 'list-header', role: 'group', 'aria-label': '表示するメモ' },
    activeBtn, archiveBtn));
  main.appendChild(el('div', { className: 'search-bar' }, searchInput, clearBtn));
  main.appendChild(el('div', { className: 'list-options' }, filterBtn, moveBtn, moveHint, newBtn));
  main.appendChild(countLabel);
  main.appendChild(actionStatus);
  main.appendChild(resultsContainer);
  main.appendChild(renderFooter());
  root.appendChild(main);

  renderResults(searchQuery);
  return {
    cleanup: () => {
      active = false;
      clearFeedback();
      cancelPendingChunk();
    },
    showNotice: (nextNotice, nextSecondary = null) => {
      if (!active) return;
      paintNotice(nextNotice, nextSecondary);
    },
    showLoadingNotice: (nextLoading) => {
      if (!active) return;
      paintLoadingNotice(nextLoading);
    },
    showBackupPrompt: () => {
      if (!active) return;
      paintBackupPrompt();
    }
  };
}

// --- Screen 7: Note Editor ---

/**
 * Best-effort scroll of a textarea so that `charIndex` is brought into view.
 * Defensive against minimal DOM environments (tests) where layout metrics are absent.
 */
function scrollTextareaToIndex(textarea, charIndex) {
  try {
    if (
      !textarea ||
      typeof textarea.value !== 'string' ||
      typeof textarea.scrollHeight !== 'number' ||
      typeof textarea.clientHeight !== 'number' ||
      !Number.isFinite(textarea.scrollHeight) ||
      !Number.isFinite(textarea.clientHeight) ||
      textarea.scrollHeight <= textarea.clientHeight
    ) {
      return;
    }

    const text = textarea.value;
    const clampedIdx = Math.max(0, Math.min(charIndex, text.length));

    let fontSize = 16;
    let paddingTop = 10;
    let paddingBottom = 10;
    let paddingLeft = 10;
    let paddingRight = 10;
    if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
      const cs = window.getComputedStyle(textarea);
      if (cs) {
        const parsedFs = parseFloat(cs.fontSize);
        if (Number.isFinite(parsedFs) && parsedFs > 0) fontSize = parsedFs;
        const pt = parseFloat(cs.paddingTop);
        if (Number.isFinite(pt) && pt >= 0) paddingTop = pt;
        const pb = parseFloat(cs.paddingBottom);
        if (Number.isFinite(pb) && pb >= 0) paddingBottom = pb;
        const pl = parseFloat(cs.paddingLeft);
        if (Number.isFinite(pl) && pl >= 0) paddingLeft = pl;
        const pr = parseFloat(cs.paddingRight);
        if (Number.isFinite(pr) && pr >= 0) paddingRight = pr;
      }
    }

    const clientWidth =
      typeof textarea.clientWidth === 'number' && textarea.clientWidth > 0
        ? textarea.clientWidth
        : 0;
    const contentWidth = Math.max(fontSize, clientWidth - paddingLeft - paddingRight);
    const emPerLine = clientWidth > 0 ? Math.max(1, contentWidth / fontSize) : Infinity;

    let totalVisualRows = 0;
    let rowsBefore = 0;
    let lineStart = 0;
    const len = text.length;
    while (lineStart <= len) {
      let nl = text.indexOf('\n', lineStart);
      if (nl === -1) nl = len;
      let lineEm = 0;
      let beforeEm = 0;
      const matchInLine = clampedIdx >= lineStart && clampedIdx <= nl;
      for (let i = lineStart; i < nl; i++) {
        const w = text.charCodeAt(i) > 0x7f ? 1 : 0.58;
        if (matchInLine && i < clampedIdx) {
          beforeEm += w;
        }
        lineEm += w;
      }
      const lineRows =
        emPerLine === Infinity ? 1 : Math.max(1, Math.ceil(lineEm / emPerLine));
      if (matchInLine) {
        const intraRow = emPerLine === Infinity ? 0 : Math.floor(beforeEm / emPerLine);
        rowsBefore = totalVisualRows + Math.min(intraRow, lineRows - 1);
      }
      totalVisualRows += lineRows;
      if (nl === len) break;
      lineStart = nl + 1;
    }

    const innerHeight = Math.max(1, textarea.scrollHeight - paddingTop - paddingBottom);
    const rowHeight = innerHeight / Math.max(1, totalVisualRows);
    const estimatedY = paddingTop + rowsBefore * rowHeight;
    const maxScroll = Math.max(0, textarea.scrollHeight - textarea.clientHeight);
    textarea.scrollTop = Math.max(
      0,
      Math.min(maxScroll, Math.round(estimatedY - textarea.clientHeight * 0.35))
    );
  } catch {
    // Ignore scroll errors in minimal DOM or restricted environments
  }
}

export function renderEditorView(
  root,
  {
    note,
    draft,
    initialNotice = null,
    searchQuery = '',
    onSave,
    onDelete,
    onCopyFull,
    onCopyPart,
    onReadClipboard,
    onCopySheet = null,
    onOpenGeneratorInsert,
    onBack,
    onLock,
    onDraftChange
  }
) {
  clearContainer(root);

  let active = true;
  let currentNote = note || null;
  let isExisting = Boolean(currentNote);
  const initialTitle = draft ? draft.title : currentNote ? currentNote.title : '';
  const initialBody = draft ? draft.body : currentNote ? currentNote.body : '';
  let savedTitle = currentNote ? currentNote.title : '';
  let savedBody = currentNote ? currentNote.body : '';
  let isDirty = draft ? Boolean(draft.dirty) : false;
  let isSaving = false;

  const statusBadge = el('span', { className: 'badge' });
  const unsavedHint = el('div', {
    className: 'msg-box msg-warn',
    text: '未保存の変更はロック時に破棄されます。'
  });
  const feedbackArea = el('div');
  if (initialNotice) {
    feedbackArea.appendChild(renderMessageBox('ok', initialNotice));
  }

  const datesRow = el('div', { className: 'note-card-dates', hidden: !isExisting });
  function paintDates() {
    clearContainer(datesRow);
    if (currentNote) {
      datesRow.hidden = false;
      datesRow.appendChild(el('span', { text: `作成：${formatTimestamp(currentNote.createdAt)}` }));
      datesRow.appendChild(el('span', { text: `更新：${formatTimestamp(currentNote.updatedAt)}` }));
    } else {
      datesRow.hidden = true;
    }
  }
  paintDates();

  const titleInput = el('input', {
    type: 'text',
    id: 'note-title-input',
    value: initialTitle,
    placeholder: 'タイトル（任意）',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'off',
    spellcheck: 'false'
  });

  const bodyInput = el('textarea', {
    id: 'note-body-input',
    className: 'note-body',
    placeholder: '本文を入力してください（自由文）',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'off',
    spellcheck: 'false'
  });
  bodyInput.value = initialBody;
  document.documentElement.classList.add('memo-editing');
  const count = el('span', { className: 'body-count', 'aria-live': 'off' });
  const pasteStatus = el('div', { className: 'paste-status', role: 'status' });
  let revision = 0;
  let reading = false;
  const pasteBtn = el('button', {
    type: 'button', className: 'btn-ghost paste-text', text: '貼り付け',
    title: 'クリップボードの文字を本文のカーソル位置に挿入'
  });

  function lengthLabel(str) {
    // Count Unicode code points without allocating a large array of characters.
    let size = 0;
    for (const ch of str) size++;
    return size.toLocaleString('ja-JP') + '文字';
  }

  function pasteAtSelection(text) {
    const start = bodyInput.selectionStart;
    const end = bodyInput.selectionEnd;
    const before = bodyInput.value.slice(0, start);
    const after = bodyInput.value.slice(end);
    const value = normalizeLineEndings(text);
    return { before, after, value, expected: before + value + after };
  }

  function checkInsertion(paste) {
    const { before, after, value, expected } = paste;
    const actual = bodyInput.value;
    // Leave normal browser paste & undo alone. Repair only a truncated insertion
    // with identical surrounding text and a known, complete clipboard payload.
    if (actual !== expected && actual.startsWith(before) && actual.endsWith(after) &&
        actual.length >= before.length + after.length &&
        value.startsWith(actual.slice(before.length, actual.length - after.length))) {
      bodyInput.setRangeText(value, before.length, actual.length - after.length, 'end');
    }
    handleFieldInput();
    pasteStatus.textContent = bodyInput.value === expected
      ? lengthLabel(value) + 'を貼り付けました'
      : '貼り付けた内容が一致しません。保存前に末尾を確認してください。';
  }

  let nativePaste = null;
  bodyInput.addEventListener('paste', (event) => {
    if (!active || isSaving || event.defaultPrevented) return;
    const text = event.clipboardData?.getData('text/plain');
    if (!text) return;
    const pending = pasteAtSelection(text);
    nativePaste = pending;
    setTimeout(() => {
      if (nativePaste === pending) nativePaste = null;
    }, 0);
  });
  pasteBtn.addEventListener('click', async () => {
    if (!active || isSaving || reading) return;
    const requested = revision;
    const start = bodyInput.selectionStart;
    const end = bodyInput.selectionEnd;
    reading = pasteBtn.disabled = true;
    try {
      const text = await onReadClipboard();
      if (!active || isSaving || text === null) return;
      if (revision !== requested || bodyInput.selectionStart !== start || bodyInput.selectionEnd !== end) {
        pasteStatus.textContent = '編集位置が変わりました。もう一度貼り付けてください。';
        return;
      }
      if (!text) {
        pasteStatus.textContent = 'クリップボードに文字がありません。';
        return;
      }
      const paste = pasteAtSelection(text);
      bodyInput.focus();
      bodyInput.setRangeText(paste.value, start, end, 'end');
      checkInsertion(paste);
    } catch {
      if (active) pasteStatus.textContent = '読み取れません。本文を長押しして貼り付けてください。';
    } finally {
      reading = false;
      if (active) pasteBtn.disabled = isSaving;
    }
  });

  const saveBtn = el('button', {
    type: 'button',
    className: 'btn-primary',
    text: '保存'
  });

  const copyBtn = el('button', {
    type: 'button',
    className: 'btn-secondary',
    text: '全文コピー'
  });

  // Keep each piece small for destinations with per-paste limits. Never
  // split a surrogate pair. Only this editor owns the current selection.
  const partSize = 1000;
  const parts = el('div', { className: 'copy-parts', hidden: true });
  const splitBtn = el('button', {
    type: 'button', className: 'btn-secondary', text: '分割コピー',
    'aria-expanded': 'false'
  });
  function closeParts() {
    parts.hidden = true;
    clearContainer(parts);
    splitBtn.setAttribute('aria-expanded', 'false');
  }
  splitBtn.addEventListener('click', () => {
    if (!active || isSaving) return;
    if (!parts.hidden) return closeParts();
    const text = buildFullCopyText(titleInput.value, bodyInput.value);
    if (!text) return;
    const chunks = [];
    let start = 0;
    let size = 0;
    let pos = 0;
    for (const ch of text) {
      pos += ch.length;
      if (++size === partSize) {
        chunks.push(text.slice(start, pos));
        start = pos;
        size = 0;
      }
    }
    if (start < text.length) chunks.push(text.slice(start));
    const select = el('select', { 'aria-label': 'コピーする範囲' });
    chunks.forEach((chunk, i) => select.appendChild(el('option', {
      text: (i + 1) + ' / ' + chunks.length + '（' + lengthLabel(chunk) + '）'
    })));
    const result = el('div', { role: 'status', className: 'small-note' });
    const copy = el('button', { type: 'button', className: 'btn-primary', text: 'この部分をコピー' });
    copy.addEventListener('click', async () => {
      if (!active || isSaving || copy.disabled) return;
      const index = select.selectedIndex;
      copy.disabled = select.disabled = true;
      const res = await onCopyPart(chunks[index]);
      if (!active || !parts.contains(copy)) return;
      copy.disabled = select.disabled = false;
      result.textContent = res.ok ? (index + 1) + ' / ' + chunks.length +
        ' をコピーしました。' + (index + 1 < chunks.length ? '貼り付けてから次をコピーしてください。' : '最後の部分です。') : res.message;
      if (res.ok && index + 1 < chunks.length) select.selectedIndex = index + 1;
    });
    parts.append(el('div', { className: 'small-note',
      text: '全文を1,000文字ずつ順にコピーできます。クリップボードからは自動で消えません。' }),
      el('div', { className: 'part-row' }, select, copy), result);
    parts.hidden = false;
    splitBtn.setAttribute('aria-expanded', 'true');
    parts.scrollIntoView({ block: 'nearest' });
  });

  const copySheetBtn = el('button', {
    type: 'button',
    className: 'btn-secondary',
    text: '表計算用コピー'
  });

  const genBtn = el('button', {
    type: 'button',
    className: 'btn-secondary',
    text: 'パスワード生成'
  });

  // Search match navigation state & bar (only active when opened with searchQuery and without draft)
  const activeSearchQuery = !draft && typeof searchQuery === 'string' ? searchQuery : '';
  let bodyMatches = activeSearchQuery ? findAllMatches(bodyInput.value, activeSearchQuery) : [];
  let currentMatchIdx = bodyMatches.length > 0 ? 0 : -1;

  const matchCountLabel = el('span', { className: 'match-nav-count' });
  const matchPrevBtn = el('button', {
    type: 'button',
    className: 'btn-secondary btn-match-nav',
    text: '前へ',
    'aria-label': '前の一致へ移動'
  });
  const matchNextBtn = el('button', {
    type: 'button',
    className: 'btn-secondary btn-match-nav',
    text: '次へ',
    'aria-label': '次の一致へ移動'
  });
  const matchNavBar = el(
    'div',
    {
      className: 'match-nav-bar',
      hidden: true,
      role: 'region',
      'aria-label': '検索一致ナビゲーション'
    },
    el(
      'div',
      { className: 'match-nav-info' },
      el('span', { text: '検索一致' }),
      matchCountLabel
    ),
    el('div', { className: 'match-nav-actions' }, matchPrevBtn, matchNextBtn)
  );

  function updateMatchNavUI() {
    if (bodyMatches.length > 0) {
      if (currentMatchIdx < 0) currentMatchIdx = 0;
      if (currentMatchIdx >= bodyMatches.length) currentMatchIdx = bodyMatches.length - 1;
      matchNavBar.hidden = false;
      matchCountLabel.textContent = `${currentMatchIdx + 1} / ${bodyMatches.length}`;
    } else {
      currentMatchIdx = -1;
      matchNavBar.hidden = true;
      matchCountLabel.textContent = '';
    }
  }

  function jumpToBodyMatch(targetIdx) {
    if (bodyMatches.length === 0) return;
    currentMatchIdx =
      ((targetIdx % bodyMatches.length) + bodyMatches.length) % bodyMatches.length;
    updateMatchNavUI();
    const match = bodyMatches[currentMatchIdx];
    if (typeof bodyInput.focus === 'function') bodyInput.focus();
    if (typeof bodyInput.setSelectionRange === 'function') {
      bodyInput.setSelectionRange(match.index, match.index + match.length);
    }
    scrollTextareaToIndex(bodyInput, match.index);
  }

  matchPrevBtn.addEventListener('click', () => {
    if (!active || isSaving || bodyMatches.length === 0) return;
    jumpToBodyMatch(currentMatchIdx - 1);
  });

  matchNextBtn.addEventListener('click', () => {
    if (!active || isSaving || bodyMatches.length === 0) return;
    jumpToBodyMatch(currentMatchIdx + 1);
  });

  const deleteBtn = el('button', {
    type: 'button',
    className: 'btn-danger',
    text: '削除',
    hidden: !isExisting
  });

  const backBtn = el('button', {
    type: 'button',
    className: 'btn-ghost',
    text: '戻る',
    onClick: () => {
      if (isSaving) return;
      onBack({
        isDirty,
        saveNow: doSave
      });
    }
  });

  const topbar = renderTopbar({
    title: currentNote?.archived ? 'アーカイブ' : isExisting ? 'メモを編集' : '新規メモ',
    leftBtn: backBtn,
    rightItems: [
      statusBadge,
      el('button', {
        type: 'button',
        className: 'btn-secondary',
        text: 'ロック',
        onClick: onLock
      })
    ]
  });

  function setEditingDisabled(disabled) {
    titleInput.disabled = disabled;
    titleInput.readOnly = disabled;
    bodyInput.disabled = disabled;
    bodyInput.readOnly = disabled;
    pasteBtn.disabled = disabled || reading;
    splitBtn.disabled = disabled;
    if (disabled) closeParts();
    backBtn.disabled = disabled;
    genBtn.disabled = disabled;
    deleteBtn.disabled = disabled;
    matchPrevBtn.disabled = disabled;
    matchNextBtn.disabled = disabled;
  }

  function updateDirtyUI() {
    if (isSaving) {
      statusBadge.className = 'badge badge-saving';
      statusBadge.textContent = '保存中';
      unsavedHint.hidden = true;
    } else if (isDirty) {
      statusBadge.className = 'badge badge-unsaved';
      statusBadge.textContent = '未保存';
      unsavedHint.hidden = false;
    } else if (!isExisting) {
      statusBadge.className = 'badge';
      statusBadge.textContent = '新規';
      unsavedHint.hidden = true;
    } else {
      statusBadge.className = 'badge badge-saved';
      statusBadge.textContent = '保存済み';
      unsavedHint.hidden = true;
    }
    const hasContent = titleInput.value.length > 0 || bodyInput.value.length > 0;
    copyBtn.disabled = isSaving || !hasContent;
    copySheetBtn.disabled = isSaving || !hasContent;
    splitBtn.hidden = titleInput.value.length + bodyInput.value.length < partSize;
    count.textContent = lengthLabel(bodyInput.value);
    saveBtn.disabled = isSaving;
  }

  function handleFieldInput() {
    if (!active || isSaving) return;
    revision++;
    pasteStatus.textContent = '';
    if (!parts.hidden) closeParts();
    // N08: Clear stale feedback (e.g. previous "保存済み" banner) once user edits again
    clearContainer(feedbackArea);
    if (activeSearchQuery) {
      // Recalculate body match count without moving selection or scroll during typing
      bodyMatches = findAllMatches(bodyInput.value, activeSearchQuery);
      updateMatchNavUI();
    }
    isDirty = isExisting
      ? titleInput.value !== savedTitle || normalizeLineEndings(bodyInput.value) !== savedBody
      : titleInput.value.length > 0 || bodyInput.value.length > 0;
    onDraftChange({
      title: titleInput.value,
      body: bodyInput.value,
      dirty: isDirty,
      selectionStart: bodyInput.selectionStart,
      selectionEnd: bodyInput.selectionEnd
    });
    updateDirtyUI();
  }

  titleInput.addEventListener('input', handleFieldInput);
  bodyInput.addEventListener('input', event => {
    const pending = nativePaste;
    nativePaste = null;
    if (!active || isSaving) return;
    if (pending && event.inputType === 'insertFromPaste') checkInsertion(pending);
    else handleFieldInput();
  });

  async function doSave() {
    if (!active || isSaving) return false;
    clearContainer(feedbackArea);
    if (titleInput.value.length === 0 && bodyInput.value.length === 0) {
      feedbackArea.appendChild(renderMessageBox('error', 'タイトルか本文を入力してください。'));
      return false;
    }
    isSaving = true;
    setEditingDisabled(true);
    updateDirtyUI();
    try {
      const saved = await onSave({
        noteId: currentNote ? currentNote.noteId : null,
        title: titleInput.value,
        body: bodyInput.value
      });
      // If session locked or transitioned away (e.g. B02 verify failure), do NOT touch detached DOM
      if (!active || !saved) {
        return false;
      }
      currentNote = saved;
      isExisting = true;
      savedTitle = saved.title;
      savedBody = saved.body;
      if (topbar._titleEl) topbar._titleEl.textContent = saved.archived ? 'アーカイブ' : 'メモを編集';
      deleteBtn.hidden = false;
      paintDates();

      // B01: Show "保存済み" ONLY if displayed fields strictly match what was persisted
      const displayedMatchesSaved =
        titleInput.value === saved.title &&
        normalizeLineEndings(bodyInput.value) === saved.body;

      isSaving = false;
      setEditingDisabled(false);
      isDirty = !displayedMatchesSaved;
      updateDirtyUI();
      if (displayedMatchesSaved) {
        feedbackArea.appendChild(renderMessageBox('ok', '保存済み'));
      } else {
        onDraftChange({
          title: titleInput.value,
          body: bodyInput.value,
          dirty: true,
          selectionStart: bodyInput.selectionStart,
          selectionEnd: bodyInput.selectionEnd
        });
      }
      return displayedMatchesSaved;
    } catch (err) {
      isSaving = false;
      if (!active) return false;
      setEditingDisabled(false);
      updateDirtyUI();
      feedbackArea.appendChild(
        renderMessageBox('error', err && err.message ? err.message : '保存できませんでした。')
      );
      return false;
    }
  }

  saveBtn.addEventListener('click', () => {
    doSave();
  });

  copyBtn.addEventListener('click', async () => {
    if (!active || isSaving) return;
    clearContainer(feedbackArea);
    const fullText = buildFullCopyText(titleInput.value, bodyInput.value);
    if (fullText === null) {
      feedbackArea.appendChild(renderMessageBox('error', 'コピーする内容がありません。'));
      return;
    }
    const requested = revision;
    const res = await onCopyFull(fullText);
    if (!active || requested !== revision) return;
    const notice = renderMessageBox(res.ok ? 'ok' : 'error',
      res.ok ? lengthLabel(fullText) + '。' + res.message : res.message);
    feedbackArea.appendChild(notice);
    if (!res.ok) return;
    const verify = el('button', {
      type: 'button', className: 'btn-ghost check-copy', text: 'コピー内容を照合',
      title: 'クリップボードの文字と全文を比較'
    });
    notice.appendChild(verify);
    verify.addEventListener('click', async () => {
      if (!active || isSaving || requested !== revision) return;
      verify.disabled = true;
      let message, kind = 'warn';
      try {
        const actual = await onReadClipboard();
        if (actual === null) return;
        if (normalizeLineEndings(actual) === normalizeLineEndings(fullText)) {
          kind = 'ok';
          message = 'クリップボードと全文が一致しました（' + lengthLabel(fullText) + '）。';
        } else {
          message = 'クリップボードの内容が全文と一致しません。' +
            (splitBtn.hidden ? 'もう一度コピーしてください。' : '「分割コピー」をお試しください。');
        }
      } catch {
        message = 'クリップボードを読み取れず照合できませんでした。貼り付け先で末尾を確認してください。';
      }
      if (active && requested === revision && feedbackArea.contains(notice)) {
        notice.replaceWith(renderMessageBox(kind, message));
      }
    });
  });

  copySheetBtn.addEventListener('click', async () => {
    if (!active || isSaving || typeof onCopySheet !== 'function') return;
    clearContainer(feedbackArea);
    const fullText = buildFullCopyText(titleInput.value, bodyInput.value);
    if (fullText === null) {
      feedbackArea.appendChild(renderMessageBox('error', 'コピーする内容がありません。'));
      return;
    }
    const res = await onCopySheet(fullText);
    if (!active) return;
    feedbackArea.appendChild(renderMessageBox(res.ok ? 'ok' : 'error', res.message));
  });

  genBtn.addEventListener('click', () => {
    if (!active || isSaving) return;
    const selStart = Number.isInteger(bodyInput.selectionStart)
      ? bodyInput.selectionStart
      : bodyInput.value.length;
    const selEnd = Number.isInteger(bodyInput.selectionEnd)
      ? bodyInput.selectionEnd
      : bodyInput.value.length;
    onOpenGeneratorInsert({
      title: titleInput.value,
      body: bodyInput.value,
      dirty: isDirty,
      selectionStart: selStart,
      selectionEnd: selEnd
    });
  });

  deleteBtn.addEventListener('click', () => {
    if (!active || isSaving || !currentNote) return;
    const heading = getNoteHeading(currentNote).text;
    onDelete({ note: currentNote, heading, hasUnsavedChanges: isDirty });
  });

  root.appendChild(topbar);

  const main = el('main', { className: 'page-main page-main-editor' });
  const card = el('section', { className: 'card editor-card' });

  card.appendChild(datesRow);
  card.appendChild(unsavedHint);
  card.appendChild(feedbackArea);
  card.appendChild(
    el(
      'div',
      { className: 'field editor-title-field' },
      el('label', { className: 'field-label', for: 'note-title-input', text: 'タイトル（任意）' }),
      titleInput
    )
  );
  card.appendChild(matchNavBar);
  card.appendChild(
    el(
      'div',
      { className: 'field editor-body-field' },
      el('div', { className: 'body-tools' },
        el('label', { className: 'field-label', for: 'note-body-input', text: '本文' }),
        count, pasteBtn),
      pasteStatus,
      bodyInput
    )
  );

  const btnRow = el(
    'div',
    { className: 'btn-row editor-actions' },
    saveBtn,
    copyBtn,
    splitBtn,
    copySheetBtn,
    genBtn,
    deleteBtn
  );
  card.appendChild(btnRow);
  card.appendChild(parts);

  main.appendChild(card);
  root.appendChild(main);

  updateDirtyUI();

  if (draft && Number.isInteger(draft.cursorAfterInsert)) {
    if (typeof bodyInput.focus === 'function') bodyInput.focus();
    if (typeof bodyInput.setSelectionRange === 'function') {
      bodyInput.setSelectionRange(draft.cursorAfterInsert, draft.cursorAfterInsert);
    }
  } else if (activeSearchQuery) {
    if (bodyMatches.length > 0) {
      jumpToBodyMatch(0);
    } else {
      const titleMatches = findAllMatches(titleInput.value, activeSearchQuery);
      if (titleMatches.length > 0) {
        const firstTitleMatch = titleMatches[0];
        if (typeof titleInput.focus === 'function') titleInput.focus();
        if (typeof titleInput.setSelectionRange === 'function') {
          titleInput.setSelectionRange(
            firstTitleMatch.index,
            firstTitleMatch.index + firstTitleMatch.length
          );
        }
      }
    }
  } else if (!isExisting && typeof bodyInput.focus === 'function') {
    bodyInput.focus();
  }

  return {
    isDirty: () => isDirty,
    isSaving: () => isSaving,
    saveNow: doSave,
    cleanup: () => {
      active = false;
      nativePaste = null;
      document.documentElement.classList.remove('memo-editing');
      closeParts();
    }
  };
}

// --- Screen 8: Password Generator ---

export function renderGeneratorView(
  root,
  {
    canInsert,
    onCopyPassword,
    onInsertPassword,
    onResultChange,
    onBack,
    onLock
  }
) {
  clearContainer(root);

  root.appendChild(
    renderTopbar({
      title: 'パスワード生成',
      leftBtn: el('button', {
        type: 'button',
        className: 'btn-ghost',
        text: '戻る',
        onClick: onBack
      }),
      rightItems: [
        el('button', {
          type: 'button',
          className: 'btn-secondary',
          text: 'ロック',
          onClick: onLock
        })
      ]
    })
  );

  const main = el('main', { className: 'page-main' });
  const card = el('section', { className: 'card' });

  let active = true;
  let currentPassword = '';
  const feedbackArea = el('div');
  const outputBox = el('div', { className: 'gen-output', text: '「生成」を押してください' });

  const lenInput = el('input', {
    type: 'number',
    id: 'gen-length',
    min: '1',
    max: '256',
    step: '1',
    value: String(DEFAULT_GENERATOR_OPTIONS.length),
    inputmode: 'numeric'
  });

  const makeCheck = (id, label, checked) => {
    const cb = el('input', { type: 'checkbox', id, checked });
    const row = el('label', { className: 'check-row', for: id }, cb, el('span', { text: label }));
    return { cb, row };
  };

  const ckUpper = makeCheck('gen-upper', '英大文字 (A-Z)', DEFAULT_GENERATOR_OPTIONS.upper);
  const ckLower = makeCheck('gen-lower', '英小文字 (a-z)', DEFAULT_GENERATOR_OPTIONS.lower);
  const ckDigits = makeCheck('gen-digits', '数字 (0-9)', DEFAULT_GENERATOR_OPTIONS.digits);
  const ckSymbols = makeCheck('gen-symbols', '記号 (!@#... 32種)', DEFAULT_GENERATOR_OPTIONS.symbols);
  const ckExclude = makeCheck(
    'gen-exclude',
    '紛らわしい文字を除く (0 O 1 l I)',
    DEFAULT_GENERATOR_OPTIONS.excludeConfusing
  );
  const ckLeadingDigits = makeCheck(
    'gen-leading-digits',
    '先頭4文字を数字のみにする',
    DEFAULT_GENERATOR_OPTIONS.leadingDigits
  );

  const copyBtn = el('button', {
    type: 'button',
    className: 'btn-secondary',
    text: 'コピー',
    disabled: true
  });

  const insertBtn = canInsert
    ? el('button', {
        type: 'button',
        className: 'btn-primary',
        text: '本文に挿入',
        disabled: true
      })
    : null;

  function clearResult() {
    currentPassword = '';
    onResultChange(null);
    outputBox.textContent = '「生成」を押してください';
    copyBtn.disabled = true;
    if (insertBtn) insertBtn.disabled = true;
  }

  for (const ctrl of [
    lenInput,
    ckUpper.cb,
    ckLower.cb,
    ckDigits.cb,
    ckSymbols.cb,
    ckExclude.cb,
    ckLeadingDigits.cb
  ]) {
    ctrl.addEventListener('change', () => {
      clearResult();
      clearContainer(feedbackArea);
    });
  }

  const genBtn = el('button', {
    type: 'button',
    className: 'btn-primary btn-full',
    text: '生成',
    onClick: () => {
      clearResult();
      clearContainer(feedbackArea);
      const raw = lenInput.value.trim();
      const parsedLen = /^\d+$/.test(raw) ? Number(raw) : NaN;
      try {
        const res = generatePassword({
          length: parsedLen,
          upper: ckUpper.cb.checked,
          lower: ckLower.cb.checked,
          digits: ckDigits.cb.checked,
          symbols: ckSymbols.cb.checked,
          excludeConfusing: ckExclude.cb.checked,
          leadingDigits: ckLeadingDigits.cb.checked
        });
        currentPassword = res.password;
        onResultChange(currentPassword);
        outputBox.textContent = currentPassword;
        copyBtn.disabled = false;
        if (insertBtn) insertBtn.disabled = false;
        if (res.warning) {
          feedbackArea.appendChild(renderMessageBox('warn', res.warning));
        }
      } catch (err) {
        feedbackArea.appendChild(
          renderMessageBox('error', err && err.message ? err.message : '生成に失敗しました。')
        );
      }
    }
  });

  copyBtn.addEventListener('click', async () => {
    if (!active || !currentPassword) return;
    clearContainer(feedbackArea);
    const res = await onCopyPassword(currentPassword);
    if (!active) return;
    feedbackArea.appendChild(renderMessageBox(res.ok ? 'ok' : 'error', res.message));
  });

  if (insertBtn) {
    insertBtn.addEventListener('click', () => {
      if (!active || !currentPassword) return;
      const val = currentPassword;
      clearResult();
      onInsertPassword(val);
    });
  }

  card.appendChild(el('h2', { text: '安全なランダムパスワードを生成' }));
  card.appendChild(
    el('p', {
      className: 'small-note',
      text: '生成結果はメモリ上のみに一時保持され、履歴には保存しません。画面を閉じるかロックすると消えます。'
    })
  );
  card.appendChild(
    el(
      'div',
      { className: 'field' },
      el('label', { className: 'field-label', for: 'gen-length', text: '桁数（1〜256の整数）' }),
      lenInput
    )
  );
  card.appendChild(el('div', { className: 'field-label', text: '使用を許す文字' }));
  card.appendChild(
    el('div', { className: 'option-grid' }, ckUpper.row, ckLower.row, ckDigits.row, ckSymbols.row)
  );
  card.appendChild(ckExclude.row);
  card.appendChild(ckLeadingDigits.row);
  card.appendChild(el('div', { className: 'btn-row' }, genBtn));
  card.appendChild(outputBox);
  card.appendChild(feedbackArea);

  const actionRow = el('div', { className: 'btn-row' }, copyBtn);
  if (insertBtn) actionRow.appendChild(insertBtn);
  card.appendChild(actionRow);

  main.appendChild(card);
  root.appendChild(main);

  return {
    cleanup: () => {
      active = false;
      clearResult();
    }
  };
}

// --- Screen 9: Backup Export ---

export function renderBackupExportView(
  root,
  { noteCount, getWaitMs, getWaitState = null, onGenerateBackup, onDownloadBackup, onBack, onLock }
) {
  clearContainer(root);

  let active = true;
  let invalidated = false;
  let busy = false;
  let generated = null;
  let downloaded = false;
  let downloadBtnRef = null;

  const main = el('main', { className: 'page-main' });
  const card = el('section', { className: 'card' });
  const statusArea = el('div');
  const readyArea = el('div');

  const passField = createPasswordField({
    id: 'export-pass',
    label: '現在のパスフレーズ（再入力）',
    autocomplete: 'off',
    placeholder: '現在のパスフレーズを入力',
    onEnter: () => handleCreateBackup()
  });

  const createBtn = el('button', {
    type: 'button',
    className: 'btn-primary btn-full',
    text: '暗号化バックアップを作成'
  });

  const backBtn = el('button', {
    type: 'button',
    className: 'btn-ghost',
    text: '戻る',
    onClick: () => {
      if (!active || invalidated || busy) return;
      const wasDownloaded = downloaded;
      invalidateView();
      onBack({ downloaded: wasDownloaded });
    }
  });

  // Q02 (Principle 6): Synchronously invalidate export buttons & staging references on screen exit
  function invalidateView() {
    active = false;
    invalidated = true;
    generated = null;
    if (downloadBtnRef) {
      downloadBtnRef.disabled = true;
      downloadBtnRef = null;
    }
    clearContainer(readyArea);
    backBtn.disabled = true;
    createBtn.disabled = true;
    passField.input.disabled = true;
  }

  root.appendChild(
    renderTopbar({
      title: 'バックアップを書き出す',
      leftBtn: backBtn,
      rightItems: [
        el('button', {
          type: 'button',
          className: 'btn-secondary',
          text: 'ロック',
          onClick: onLock
        })
      ]
    })
  );

  function restoreIdleControls() {
    busy = false;
    if (!active || invalidated) return;
    backBtn.disabled = false;
    passField.input.disabled = false;
    createBtn.disabled = false;
    createBtn.textContent = '暗号化バックアップを作成';
  }

  async function handleCreateBackup() {
    // Q09 sibling: Set busy synchronously BEFORE any await (getWaitState) to prevent double-submit
    if (!active || invalidated || busy) return;
    clearContainer(statusArea);
    clearContainer(readyArea);
    generated = null;
    downloadBtnRef = null;
    downloaded = false;

    busy = true;
    backBtn.disabled = true;
    passField.input.disabled = true;
    createBtn.disabled = true;

    try {
      const waitSt =
        typeof getWaitState === 'function'
          ? await getWaitState()
          : { remainingMs: await getWaitMs(), error: null };
      if (!active || invalidated) return;
      if (waitSt.error) {
        statusArea.appendChild(
          renderMessageBox('error', `待機記録を読み込めませんでした：${waitSt.error}`)
        );
        return;
      }
      if (waitSt.remainingMs > 0) {
        statusArea.appendChild(
          renderMessageBox('warn', `待機中です。あと${formatWaitDuration(waitSt.remainingMs)}お待ちください。`)
        );
        return;
      }

      const pass = passField.input.value;
      if (!pass) {
        statusArea.appendChild(renderMessageBox('error', '現在のパスフレーズを入力してください。'));
        return;
      }

      createBtn.textContent = '全件検証して暗号化中…';
      statusArea.appendChild(
        renderMessageBox('info', '全メモの検証・再暗号化・読み戻し照合を行っています…')
      );

      const res = await onGenerateBackup(pass);
      if (!active || invalidated || !res) return;
      passField.input.value = '';
      generated = res;
      clearContainer(statusArea);
      statusArea.appendChild(
        renderMessageBox('ok', '暗号化バックアップを作成し、復号・全件照合を確認しました。')
      );
      if (res.attemptsWarning) {
        statusArea.appendChild(renderMessageBox('warn', res.attemptsWarning));
      }

      const saveFileBtn = el('button', {
        type: 'button',
        className: 'btn-primary btn-full',
        text: 'ファイルを保存',
        onClick: async () => {
          // Q02 (Principle 6): Re-verify view & staging validity at execution time
          if (!active || invalidated || busy || !generated) return;
          const targetExport = generated;
          const saveRes = await onDownloadBackup(targetExport);
          if (!active || invalidated) return;
          if (saveRes && saveRes.ok) downloaded = true;
          clearContainer(statusArea);
          statusArea.appendChild(
            renderMessageBox(saveRes && saveRes.ok ? 'ok' : 'warn', saveRes ? saveRes.message : '保存を中止しました。')
          );
        }
      });
      downloadBtnRef = saveFileBtn;

      readyArea.appendChild(
        el(
          'div',
          { className: 'card' },
          el('h3', { text: '書き出し準備完了' }),
          el(
            'div',
            { className: 'kv-grid' },
            el('div', { className: 'kv-k', text: 'ファイル名' }),
            el('div', { className: 'kv-v mono', text: res.filename }),
            el('div', { className: 'kv-k', text: '対象件数' }),
            el('div', { className: 'kv-v', text: `${res.noteCount}件` }),
            el('div', { className: 'kv-k', text: 'サイズ' }),
            el('div', { className: 'kv-v', text: `${res.bytes.length.toLocaleString('ja-JP')} バイト` })
          ),
          el('div', { className: 'btn-row' }, saveFileBtn)
        )
      );
    } catch (err) {
      if (!active || invalidated) return;
      clearContainer(statusArea);
      if (err && err.code === 'CANCELLED') {
        statusArea.appendChild(renderMessageBox('info', '書き出しを取り消しました。'));
      } else {
        statusArea.appendChild(
          renderMessageBox('error', err && err.message ? err.message : 'バックアップ作成に失敗しました。')
        );
      }
    } finally {
      restoreIdleControls();
    }
  }

  createBtn.addEventListener('click', handleCreateBackup);

  card.appendChild(el('h2', { text: '復元専用・暗号化済みファイル' }));
  card.appendChild(
    renderMessageBox(
      'info',
      `対象：アーカイブを含む全${noteCount}件。復元にはこの書き出し時に入力したパスフレーズが必要です。平文の書き出しは行いません。アーカイブを含むファイルの復元には v1.3.0 以降が必要です。並び順・ピン留め・お気に入りの復元には v1.2.0 以降が必要です。`
    )
  );
  card.appendChild(
    el('p', {
      className: 'small-note',
      text: '重要な変更の後に書き出し、端末の外にも最新・前回・前々回の3つを残してください。新しいファイルを確認してから古いものを整理してください。'
    })
  );
  card.appendChild(passField.wrap);
  card.appendChild(statusArea);
  card.appendChild(el('div', { className: 'btn-row' }, createBtn));

  main.appendChild(card);
  main.appendChild(readyArea);
  root.appendChild(main);
  if (typeof passField.input.focus === 'function') passField.input.focus();

  return {
    wasDownloaded: () => downloaded,
    invalidate: invalidateView,
    cleanup: invalidateView
  };
}

// --- Screen 10: Backup Restore ---

export function renderBackupRestoreView(
  root,
  {
    hasExistingVault,
    currentCountKnown,
    currentCount,
    showLockBtn,
    modal,
    getRestoreWaitMs,
    getRestoreWaitState = null,
    onCaptureBaseline = null,
    onInspectFile,
    onVerifyBackup,
    onCommitRestore,
    onCancel,
    onLock
  }
) {
  clearContainer(root);

  let active = true;
  let selectedFileName = '';
  let selectedFileBytes = null;
  let filePrecheckOk = false;
  let verifiedState = null; // { verifiedBackup, approvedSnapshot, baselineMeta, passphrase }
  let busy = false;
  let fileReadGen = 0;

  const backBtn = el('button', {
    type: 'button',
    className: 'btn-ghost',
    text: '戻る',
    onClick: () => {
      if (busy) return;
      fileReadGen += 1;
      verifiedState = null;
      onCancel();
    }
  });

  root.appendChild(
    renderTopbar({
      title: 'バックアップから復元',
      leftBtn: backBtn,
      rightItems: showLockBtn
        ? [
            el('button', {
              type: 'button',
              className: 'btn-secondary',
              text: 'ロック',
              onClick: onLock
            })
          ]
        : []
    })
  );

  const main = el('main', { className: 'page-main' });
  const card = el('section', { className: 'card' });
  const statusArea = el('div');

  const fileInput = el('input', {
    type: 'file',
    id: 'restore-file-input',
    accept: '.mymemo,application/octet-stream'
  });

  const passField = createPasswordField({
    id: 'restore-pass',
    label: 'バックアップ作成時のパスフレーズ',
    autocomplete: 'off',
    placeholder: 'パスフレーズを入力',
    onEnter: () => handleVerify()
  });

  const verifyBtn = el('button', {
    type: 'button',
    className: 'btn-primary btn-full',
    text: 'バックアップを検証する',
    disabled: true
  });

  function setBusyState(nextBusy) {
    busy = nextBusy;
    backBtn.disabled = nextBusy;
    fileInput.disabled = nextBusy;
    passField.input.disabled = nextBusy;
    verifyBtn.disabled = nextBusy || !filePrecheckOk;
  }

  function clearVerified() {
    verifiedState = null;
  }

  fileInput.addEventListener('change', async () => {
    if (!active || busy) return;
    const myReadGen = ++fileReadGen;
    clearContainer(statusArea);
    clearVerified();
    selectedFileBytes = null;
    filePrecheckOk = false;
    verifyBtn.disabled = true;

    const file = fileInput.files && fileInput.files[0];
    if (!file) return;
    selectedFileName = file.name;

    try {
      // B04 (DESIGN 2.2 step 1): Capture baseline snapshot at file selection (change event),
      // BEFORE reading file.arrayBuffer(), so mutations during file read are caught as conflicts.
      const selectionBaseline =
        typeof onCaptureBaseline === 'function' ? await onCaptureBaseline() : null;
      if (!active || myReadGen !== fileReadGen) return;

      const buf = await file.arrayBuffer();
      if (!active || myReadGen !== fileReadGen) return;
      const bytes = new Uint8Array(buf);
      const info = await onInspectFile(bytes, selectionBaseline);
      if (!active || myReadGen !== fileReadGen || !info) return;
      selectedFileBytes = bytes;
      filePrecheckOk = true;
      verifyBtn.disabled = false;
      statusArea.appendChild(
        renderMessageBox(
          'ok',
          `形式と末尾検査値を確認しました（ファイル：${selectedFileName}）。パスフレーズを入力して検証してください。`
        )
      );
    } catch (err) {
      if (!active || myReadGen !== fileReadGen) return;
      if (err && err.code === 'CANCELLED') {
        statusArea.appendChild(renderMessageBox('info', '読み込みを取り消しました。'));
      } else {
        statusArea.appendChild(
          renderMessageBox(
            'error',
            err && err.message ? err.message : 'ファイルを読めません。別のファイルを選んでください。'
          )
        );
      }
    }
  });

  async function handleVerify() {
    // Q09 sibling: Set busy synchronously BEFORE awaiting getRestoreWaitState to block double-submit
    if (!active || busy || !filePrecheckOk || !selectedFileBytes) return;
    clearContainer(statusArea);
    clearVerified();
    setBusyState(true);

    let waitSt;
    try {
      waitSt =
        typeof getRestoreWaitState === 'function'
          ? await getRestoreWaitState()
          : { remainingMs: await getRestoreWaitMs(), error: null };
    } catch (waitErr) {
      if (!active) return;
      setBusyState(false);
      statusArea.appendChild(
        renderMessageBox(
          'error',
          `待機記録を読み込めませんでした：${waitErr && waitErr.message ? waitErr.message : '読込エラー'}`
        )
      );
      return;
    }
    if (!active) return;
    if (waitSt.error) {
      setBusyState(false);
      statusArea.appendChild(
        renderMessageBox('error', `待機記録を読み込めませんでした：${waitSt.error}`)
      );
      return;
    }
    if (waitSt.remainingMs > 0) {
      setBusyState(false);
      statusArea.appendChild(
        renderMessageBox(
          'warn',
          `連続して失敗したため待機中です。あと${formatWaitDuration(waitSt.remainingMs)}お待ちください。`
        )
      );
      return;
    }

    const pass = passField.input.value;
    if (!pass) {
      setBusyState(false);
      statusArea.appendChild(renderMessageBox('error', 'パスフレーズを入力してください。'));
      return;
    }

    verifyBtn.textContent = '復号して全件検証中…';
    statusArea.appendChild(renderMessageBox('info', 'バックアップの全件を復号・検証しています…'));

    try {
      const result = await onVerifyBackup(selectedFileBytes, pass);
      if (!active || !result) return;
      const verified = result.verifiedBackup || result;
      const approvedSnapshot = result.approvedSnapshot || null;
      const baselineMeta = result.baselineMeta || {
        hasExistingVault,
        currentCountKnown,
        currentCount
      };
      const attemptsWarning = result.attemptsWarning || null;
      verifiedState = {
        verifiedBackup: verified,
        approvedSnapshot,
        baselineMeta,
        passphrase: pass,
        attemptsWarning
      };
      passField.input.value = '';
      clearContainer(statusArea);
      setBusyState(false);
      verifyBtn.textContent = 'バックアップを検証する';
      openRestoreConfirmModal(verifiedState);
    } catch (err) {
      if (!active) return;
      setBusyState(false);
      verifyBtn.textContent = 'バックアップを検証する';
      clearContainer(statusArea);
      if (err && err.code === 'CANCELLED') {
        statusArea.appendChild(renderMessageBox('info', '検証を取り消しました。'));
      } else {
        statusArea.appendChild(
          renderMessageBox('error', err && err.message ? err.message : 'バックアップの検証に失敗しました。')
        );
      }
    }
  }

  function openRestoreConfirmModal(state) {
    const {
      verifiedBackup: verified,
      approvedSnapshot,
      baselineMeta,
      passphrase,
      attemptsWarning = null
    } = state;
    const effectiveExisting = baselineMeta.hasExistingVault;

    let replaceText;
    if (!effectiveExisting) {
      replaceText = `この端末に ${verified.count}件のメモを復元します。`;
    } else if (baselineMeta.currentCountKnown) {
      replaceText = `現在の${baselineMeta.currentCount}件を削除し、バックアップの${verified.count}件に置き換えます。必要なら先に書き出してください。`;
    } else {
      replaceText = `現在の件数は不明です。読み取れないデータも全て置き換わります（復元後：${verified.count}件）。`;
    }

    const modalStatusArea = el('div');
    let commitBtnRef = null;
    let cancelBtnRef = null;
    let committed = false;

    const bodyNodes = [
      el(
        'div',
        { className: 'kv-grid' },
        el('div', { className: 'kv-k', text: 'ファイル名' }),
        el('div', { className: 'kv-v mono', text: selectedFileName }),
        el('div', { className: 'kv-k', text: '復元件数' }),
        el('div', { className: 'kv-v', text: `${verified.count}件` }),
        el('div', { className: 'kv-k', text: '自動ロック' }),
        el('div', { className: 'kv-v', text: `${verified.autoLockMinutes}分` })
      ),
      renderMessageBox(effectiveExisting ? 'warn' : 'info', replaceText)
    ];
    if (attemptsWarning) {
      bodyNodes.push(renderMessageBox('warn', attemptsWarning));
    }
    bodyNodes.push(modalStatusArea);

    modal.open({
      title: '復元の最終確認',
      bodyNodes,
      allowCancel: true,
      onClose: () => {
        if (!committed && !busy) {
          clearVerified();
          onCancel();
        }
      },
      actions: [
        {
          label: '取消',
          className: 'btn-secondary',
          isDefault: true,
          ref: (btn) => {
            cancelBtnRef = btn;
          },
          onClick: () => {
            if (busy) return;
            modal.close('cancel');
          }
        },
        {
          label: effectiveExisting ? '置き換えて復元' : '復元する',
          className: effectiveExisting ? 'btn-danger' : 'btn-primary',
          ref: (btn) => {
            commitBtnRef = btn;
          },
          onClick: async () => {
            if (!active || busy || !verifiedState) return;
            committed = true;
            setBusyState(true);
            modal.setAllowCancel(false);
            if (commitBtnRef) {
              commitBtnRef.disabled = true;
              commitBtnRef.textContent = '端末用に再暗号化して保存中…';
            }
            if (cancelBtnRef) {
              cancelBtnRef.disabled = true;
            }
            clearContainer(modalStatusArea);
            modalStatusArea.appendChild(
              renderMessageBox(
                'info',
                effectiveExisting
                  ? '新しい端末鍵で再暗号化して書き込んでいます…（完了前に再読み込みすると画面上の未保存入力は失われます。再読み込み後はロック画面から、置換前または復元したパスフレーズで開いて状態を確認してください）'
                  : '新しい端末鍵で再暗号化して書き込んでいます…（完了前に再読み込みすると画面上の未保存入力は失われます。再読み込み後は、未保存なら初回画面、保存済みならロック画面が表示されるため、ロック画面では復元したバックアップのパスフレーズで開いて件数を確認してください）'
              )
            );

            try {
              const res = await onCommitRestore({
                verifiedBackup: verified,
                approvedSnapshot,
                passphrase,
                onStageMessage: (msg) => {
                  if (!active) return;
                  clearContainer(modalStatusArea);
                  modalStatusArea.appendChild(renderMessageBox('info', msg));
                }
              });
              if (res && res.handled) return;
            } catch (err) {
              committed = false;
              if (!active) return;
              setBusyState(false);
              modal.close('error', { silent: true });
              clearContainer(statusArea);
              if (err && err.code === 'CANCELLED') {
                statusArea.appendChild(renderMessageBox('info', '復元を中止しました。'));
              } else {
                statusArea.appendChild(
                  renderMessageBox('error', err && err.message ? err.message : '復元に失敗しました。')
                );
              }
            }
          }
        }
      ]
    });
  }

  verifyBtn.addEventListener('click', handleVerify);

  card.appendChild(el('h2', { text: '復元ファイルを選択' }));
  card.appendChild(
    el('p', {
      className: 'muted',
      text: '既存データへの追記・マージは行いません。全件の検証に通った場合のみ一括で置き換えます。'
    })
  );
  card.appendChild(
    el(
      'div',
      { className: 'field' },
      el('label', { className: 'field-label', for: 'restore-file-input', text: '暗号化バックアップ (.mymemo)' }),
      fileInput
    )
  );
  card.appendChild(passField.wrap);
  card.appendChild(statusArea);
  card.appendChild(el('div', { className: 'btn-row' }, verifyBtn));

  main.appendChild(card);
  root.appendChild(main);

  return {
    cleanup: () => {
      active = false;
      fileReadGen += 1;
      verifiedState = null;
      selectedFileBytes = null;
      filePrecheckOk = false;
      verifyBtn.disabled = true;
    }
  };
}

// --- Screen 11: Settings & Info ---

export function renderSettingsView(
  root,
  {
    autoLockMinutes,
    persistState,
    notice = null,
    getWaitMs,
    getWaitState = null,
    onChangeAutoLock,
    onRefreshPersist,
    onOpenExport,
    onOpenRestore,
    onChangePassphrase,
    onCopyPublicUrl,
    onWipeAll,
    onBack,
    onLock
  }
) {
  clearContainer(root);

  let active = true;
  let lockBusy = false;
  let cpBusy = false;
  const isSettingsBusy = () => lockBusy || cpBusy;

  const backBtn = el('button', {
    type: 'button',
    className: 'btn-ghost',
    text: '戻る',
    onClick: () => {
      if (!isSettingsBusy()) onBack();
    }
  });

  root.appendChild(
    renderTopbar({
      title: '設定・情報',
      leftBtn: backBtn,
      rightItems: [
        el('button', {
          type: 'button',
          className: 'btn-secondary',
          text: 'ロック',
          onClick: onLock
        })
      ]
    })
  );

  const main = el('main', { className: 'page-main' });
  if (notice) {
    main.appendChild(renderMessageBox(notice.type || 'info', notice.text));
  }

  // 1. Auto-lock selector
  let currentMinutes = autoLockMinutes;
  const autoLockStatus = el('div');
  const segButtons = new Map();

  const exportNavBtn = el('button', {
    type: 'button',
    className: 'btn-primary btn-full',
    text: 'バックアップを書き出す',
    onClick: () => {
      if (!isSettingsBusy()) onOpenExport();
    }
  });

  const restoreNavBtn = el('button', {
    type: 'button',
    className: 'btn-secondary btn-full',
    text: 'バックアップから復元',
    onClick: () => {
      if (!isSettingsBusy()) onOpenRestore();
    }
  });

  const wipeNavBtn = el('button', {
    type: 'button',
    className: 'btn-danger btn-full',
    text: 'この端末のデータを全消し',
    onClick: () => {
      if (!isSettingsBusy()) onWipeAll();
    }
  });

  function syncSettingsBusyUI() {
    const busy = isSettingsBusy();
    backBtn.disabled = busy;
    exportNavBtn.disabled = busy;
    restoreNavBtn.disabled = busy;
    wipeNavBtn.disabled = busy;
    for (const b of segButtons.values()) {
      b.disabled = busy;
    }
  }

  const segRow = el('div', { className: 'segment-row' });
  for (const mins of ALLOWED_AUTOLOCK_MINUTES) {
    const btn = el('button', {
      type: 'button',
      className: `segment-btn${mins === currentMinutes ? ' is-active' : ''}`,
      text: `${mins}分`,
      onClick: async () => {
        if (isSettingsBusy() || mins === currentMinutes) return;
        lockBusy = true;
        syncSettingsBusyUI();
        clearContainer(autoLockStatus);
        autoLockStatus.appendChild(renderMessageBox('info', '設定を保存しています…'));
        try {
          const res = await onChangeAutoLock(mins);
          if (!active || (res && res.handled)) return;
          currentMinutes = mins;
          for (const [m, b] of segButtons.entries()) {
            b.className = `segment-btn${m === currentMinutes ? ' is-active' : ''}`;
          }
          clearContainer(autoLockStatus);
          autoLockStatus.appendChild(renderMessageBox('ok', `自動ロックを${mins}分に変更しました。`));
        } catch (err) {
          if (!active) return;
          clearContainer(autoLockStatus);
          autoLockStatus.appendChild(
            renderMessageBox('error', err && err.message ? err.message : '設定を保存できませんでした。')
          );
        } finally {
          lockBusy = false;
          if (active) syncSettingsBusyUI();
        }
      }
    });
    segButtons.set(mins, btn);
    segRow.appendChild(btn);
  }

  main.appendChild(
    el(
      'section',
      { className: 'card' },
      el('h2', { text: '自動ロック時間' }),
      el('p', { className: 'muted', text: '無操作が続くと自動でロックします（無効化はできません）。' }),
      segRow,
      autoLockStatus
    )
  );

  // 2. Storage Persist Status
  const persistBox = el('div');
  let persistReqSeq = 0;
  function paintPersist(state) {
    clearContainer(persistBox);
    const boxType = state.recordWriteFailed
      ? 'warn'
      : state.status === 'granted'
        ? 'ok'
        : state.status === 'denied'
          ? 'warn'
          : 'info';
    persistBox.appendChild(renderMessageBox(boxType, state.message));
    persistBox.appendChild(el('p', { className: 'small-note', text: state.advice }));
  }
  paintPersist(persistState);

  main.appendChild(
    el(
      'section',
      { className: 'card' },
      el('h2', { text: '保存領域の永続化状態' }),
      persistBox,
      el(
        'div',
        { className: 'btn-row' },
        el('button', {
          type: 'button',
          className: 'btn-secondary',
          text: '状態を再確認',
          onClick: async () => {
            // Q11 (Principle 7): Only apply the latest in-view persist query response
            const mySeq = ++persistReqSeq;
            const next = await onRefreshPersist();
            if (!active || mySeq !== persistReqSeq || !next) return;
            paintPersist(next);
          }
        })
      )
    )
  );

  // 3. Backup & Restore
  main.appendChild(
    el(
      'section',
      { className: 'card' },
      el('h2', { text: 'バックアップと復元' }),
      el('p', {
        className: 'muted',
        text: '重要な変更の後に書き出し、端末の外にも最新・前回・前々回の3つを残してください。'
      }),
      el('div', { className: 'btn-stack' }, exportNavBtn, restoreNavBtn)
    )
  );

  // 4. Change Passphrase A
  const cpStatus = el('div');
  const cpFeedback = el('div');

  const cpCur = createPasswordField({
    id: 'cp-cur',
    label: '現在のパスフレーズ',
    autocomplete: 'off'
  });
  const cpNew1 = createPasswordField({
    id: 'cp-new1',
    label: '新しいパスフレーズ（8文字以上）',
    autocomplete: 'off',
    onInput: () => refreshCpValidation()
  });
  const cpNew2 = createPasswordField({
    id: 'cp-new2',
    label: '新しいパスフレーズ（再入力）',
    autocomplete: 'off',
    onInput: () => refreshCpValidation()
  });

  const cpBtn = el('button', {
    type: 'button',
    className: 'btn-primary btn-full',
    text: 'パスフレーズを変更する',
    disabled: true
  });

  function refreshCpValidation() {
    clearContainer(cpFeedback);
    const v1 = cpNew1.input.value;
    const v2 = cpNew2.input.value;
    const res = validateNewPassphrase(v1, v2.length > 0 ? v2 : undefined);
    if (v1.length > 0 || v2.length > 0) {
      if (res.errors.length > 0) cpFeedback.appendChild(renderMessageBox('error', null, res.errors));
      if (res.warnings.length > 0) cpFeedback.appendChild(renderMessageBox('warn', null, res.warnings));
    }
    const full = validateNewPassphrase(v1, v2);
    cpBtn.disabled = isSettingsBusy() || !full.ok || cpCur.input.value.length === 0;
  }

  cpCur.input.addEventListener('input', refreshCpValidation);

  function restoreCpIdle() {
    cpBusy = false;
    if (!active) return;
    syncSettingsBusyUI();
    cpCur.input.disabled = false;
    cpNew1.input.disabled = false;
    cpNew2.input.disabled = false;
    cpBtn.textContent = 'パスフレーズを変更する';
    refreshCpValidation();
  }

  cpBtn.addEventListener('click', async () => {
    // Q09: Mark busy & disable controls synchronously BEFORE awaiting getWaitState to prevent double-submit
    if (!active || isSettingsBusy()) return;
    clearContainer(cpStatus);
    cpBusy = true;
    syncSettingsBusyUI();
    cpCur.input.disabled = true;
    cpNew1.input.disabled = true;
    cpNew2.input.disabled = true;
    cpBtn.disabled = true;

    let waitSt;
    try {
      waitSt =
        typeof getWaitState === 'function'
          ? await getWaitState()
          : { remainingMs: await getWaitMs(), error: null };
    } catch (waitErr) {
      if (!active) return;
      restoreCpIdle();
      cpStatus.appendChild(
        renderMessageBox(
          'error',
          `待機記録を読み込めませんでした：${waitErr && waitErr.message ? waitErr.message : '読込エラー'}`
        )
      );
      return;
    }
    if (!active) return;
    if (waitSt.error) {
      restoreCpIdle();
      cpStatus.appendChild(
        renderMessageBox('error', `待機記録を読み込めませんでした：${waitSt.error}`)
      );
      return;
    }
    if (waitSt.remainingMs > 0) {
      restoreCpIdle();
      cpStatus.appendChild(
        renderMessageBox('warn', `待機中です。あと${formatWaitDuration(waitSt.remainingMs)}お待ちください。`)
      );
      return;
    }

    cpBtn.textContent = 'パスフレーズを変更中…';
    cpStatus.appendChild(renderMessageBox('info', '現在の鍵を確認し、新しい封筒を作成しています…'));

    try {
      const res = await onChangePassphrase({
        currentPassphrase: cpCur.input.value,
        newPassphrase: cpNew1.input.value,
        confirmNewPassphrase: cpNew2.input.value
      });
      cpCur.input.value = '';
      cpNew1.input.value = '';
      cpNew2.input.value = '';
      if (!active || (res && res.handled)) return;
      restoreCpIdle();
    } catch (err) {
      if (!active) return;
      restoreCpIdle();
      clearContainer(cpStatus);
      cpStatus.appendChild(
        renderMessageBox('error', err && err.message ? err.message : 'パスフレーズの変更に失敗しました。')
      );
    }
  });

  main.appendChild(
    el(
      'section',
      { className: 'card' },
      el('h2', { text: 'パスフレーズを変更' }),
      el('p', {
        className: 'small-note',
        text: '変更が完了すると安全のため一度ロックします。過去のバックアップには作成当時のパスフレーズが必要です。'
      }),
      cpCur.wrap,
      cpNew1.wrap,
      cpNew2.wrap,
      cpFeedback,
      cpStatus,
      el('div', { className: 'btn-row' }, cpBtn)
    )
  );

  // 5. App Info & Public URL
  const urlStatus = el('div');
  const hasPublicUrl = Boolean(PUBLIC_URL && PUBLIC_URL.trim().length > 0);
  const copyUrlBtn = el('button', {
    type: 'button',
    className: 'btn-secondary',
    text: 'URLをコピー',
    disabled: !hasPublicUrl,
    onClick: async () => {
      if (!active || !hasPublicUrl) return;
      clearContainer(urlStatus);
      const res = await onCopyPublicUrl(PUBLIC_URL.trim());
      if (!active) return;
      urlStatus.appendChild(renderMessageBox(res.ok ? 'ok' : 'error', res.message));
    }
  });

  main.appendChild(
    el(
      'section',
      { className: 'card' },
      el('h2', { text: 'アプリ情報' }),
      el(
        'div',
        { className: 'kv-grid' },
        el('div', { className: 'kv-k', text: 'アプリ名' }),
        el('div', { className: 'kv-v', text: 'My Memo' }),
        el('div', { className: 'kv-k', text: 'バージョン' }),
        el('div', { className: 'kv-v', text: `v${APP_VERSION}` }),
        el('div', { className: 'kv-k', text: '制作' }),
        el('div', { className: 'kv-v', text: APP_CREDIT }),
        el('div', { className: 'kv-k', text: '公開URL' }),
        el('div', {
          className: hasPublicUrl ? 'kv-v mono' : 'kv-v muted',
          text: hasPublicUrl ? PUBLIC_URL.trim() : '公開URLは未設定です'
        })
      ),
      el('div', { className: 'btn-row' }, copyUrlBtn),
      urlStatus
    )
  );

  // 6. Wipe All (Danger Zone)
  main.appendChild(
    el(
      'section',
      { className: 'card card-danger' },
      el('h2', { text: 'この端末のデータを全消し' }),
      el('p', {
        className: 'muted',
        text: 'メモ、鍵の封筒、設定を全て消去して初期状態に戻します（3回の確認が必要です）。'
      }),
      el('div', { className: 'btn-row' }, wipeNavBtn)
    )
  );

  main.appendChild(renderFooter());
  root.appendChild(main);

  return {
    cleanup: () => {
      active = false;
    }
  };
}
