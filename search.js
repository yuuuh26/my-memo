/**
 * My Memo v1.3.0 — In-Memory Search, Normalization, Sorting & Display Helpers
 * Follows Design Sections 3.3, 4.2, 4.3:
 * - ASCII A-Z -> a-z folding ONLY (preserves Japanese, full/half-width, spaces, symbols, exact positions)
 * - No persistent search index; strictly operates on unlocked in-memory notes
 * - Sort order: pinned first, manual rank ASC, updatedAt DESC, createdAt DESC, noteId raw bytes ASC
 */

import { compareBytes } from './core-format.js';

/**
 * Folds only ASCII uppercase (A-Z) to lowercase (a-z).
 * Preserves exact 1-to-1 string length and indices so highlights map directly onto original text.
 */
export function foldAsciiUpper(str) {
  if (typeof str !== 'string' || str.length === 0) return '';
  return str.replace(/[A-Z]+/g, part => part.toLowerCase());
}

function comparePosition(a, b) {
  const rank = (a.rank ?? 0) - (b.rank ?? 0);
  if (rank) return rank;
  if (b.updatedAt !== a.updatedAt) {
    return b.updatedAt - a.updatedAt;
  }
  if (b.createdAt !== a.createdAt) {
    return b.createdAt - a.createdAt;
  }
  return compareBytes(a.noteId, b.noteId);
}

export function compareNotes(a, b) {
  return Number(Boolean(b.pinned)) - Number(Boolean(a.pinned)) || comparePosition(a, b);
}

// Rank the whole list on a move so later edits cannot undo manual ordering.
// Swapping within the group preserves the underlying positions when pins are removed.
export function organizeNotes(notes, idHex, action) {
  const note = notes.find(n => n.idHex === idHex);
  if (!note) throw new Error('対象のメモが見つかりません。');
  if (action === 'pinned' || action === 'favorite' || action === 'archived') {
    return notes.map(n => n === note ? { ...n, [action]: !n[action] } : n);
  }
  const order = notes.slice().sort(comparePosition);
  const group = order.filter(n =>
    Boolean(n.archived) === Boolean(note.archived) && Boolean(n.pinned) === Boolean(note.pinned));
  const other = group[group.indexOf(note) + (action === 'up' ? -1 : 1)];
  if (!other || (action !== 'up' && action !== 'down')) throw new Error('この位置には移動できません。');
  const i = order.indexOf(note);
  const j = order.indexOf(other);
  [order[i], order[j]] = [order[j], order[i]];
  return order.map((n, index) => ({ ...n, rank: index + 1 }));
}

export function sortNotes(notes) {
  return notes.slice().sort(compareNotes);
}

export function formatTimestamp(ms) {
  const d = new Date(ms);
  const pad2 = (n) => String(n).padStart(2, '0');
  const y = d.getFullYear();
  const m = pad2(d.getMonth() + 1);
  const day = pad2(d.getDate());
  const hh = pad2(d.getHours());
  const mm = pad2(d.getMinutes());
  return `${y}/${m}/${day} ${hh}:${mm}`;
}

/**
 * Returns heading text per Design 4.2:
 * - Title if it has any non-whitespace characters
 * - Otherwise first line of body if it has non-whitespace characters
 * - Otherwise '（先頭行なし）'
 */
export function getNoteHeading(note) {
  if (note.title && note.title.trim().length > 0) {
    return {
      text: note.title,
      usesTitle: true,
      isEmptyFirstLine: false
    };
  }
  const firstLine = (note.body || '').split('\n', 1)[0] || '';
  if (firstLine.trim().length > 0) {
    return {
      text: firstLine,
      usesTitle: false,
      isEmptyFirstLine: false
    };
  }
  return {
    text: '（先頭行なし）',
    usesTitle: false,
    isEmptyFirstLine: true
  };
}

/**
 * Extracts a safe excerpt around a match index in a text string.
 * Returns plain text segments { before, match, after } (never raw HTML).
 */
function buildExcerptSegments(text, matchIdx, matchLen) {
  // Prefer showing the line containing the match
  const lineStart = text.lastIndexOf('\n', matchIdx - 1) + 1;
  let lineEnd = text.indexOf('\n', matchIdx + matchLen);
  if (lineEnd === -1) lineEnd = text.length;

  const line = text.slice(lineStart, lineEnd);
  const relIdx = matchIdx - lineStart;

  const contextBefore = 24;
  const contextAfter = 48;
  const sliceStart = Math.max(0, relIdx - contextBefore);
  const sliceEnd = Math.min(line.length, relIdx + matchLen + contextAfter);

  const prefixEllipsis = sliceStart > 0 ? '…' : '';
  const suffixEllipsis = sliceEnd < line.length ? '…' : '';

  return {
    before: prefixEllipsis + line.slice(sliceStart, relIdx),
    match: line.slice(relIdx, relIdx + matchLen),
    after: line.slice(relIdx + matchLen, sliceEnd) + suffixEllipsis
  };
}

/**
 * Searches unlocked in-memory notes.
 * Empty query returns all notes sorted without excerpts.
 */
export function searchNotes(notes, query) {
  const sorted = sortNotes(notes);
  if (typeof query !== 'string' || query.length === 0) {
    return sorted.map((note) => ({
      note,
      titleMatch: null,
      bodyMatch: null,
      excerpt: null,
      excerptSource: null
    }));
  }

  const foldedQuery = foldAsciiUpper(query);
  const qLen = foldedQuery.length;
  const results = [];

  for (const note of sorted) {
    const foldedTitle = foldAsciiUpper(note.title || '');
    const foldedBody = foldAsciiUpper(note.body || '');

    const titleIdx = foldedTitle.indexOf(foldedQuery);
    const bodyIdx = foldedBody.indexOf(foldedQuery);

    if (titleIdx === -1 && bodyIdx === -1) continue;

    const titleMatch = titleIdx !== -1 ? { index: titleIdx, length: qLen } : null;
    const bodyMatch = bodyIdx !== -1 ? { index: bodyIdx, length: qLen } : null;

    let excerpt = null;
    let excerptSource = null;
    if (bodyMatch) {
      excerpt = buildExcerptSegments(note.body, bodyMatch.index, bodyMatch.length);
      excerptSource = 'body';
    } else if (titleMatch) {
      excerpt = buildExcerptSegments(note.title, titleMatch.index, titleMatch.length);
      excerptSource = 'title';
    }

    results.push({
      note,
      titleMatch,
      bodyMatch,
      excerpt,
      excerptSource
    });
  }

  return results;
}

/**
 * Finds all non-overlapping occurrences of `query` in `text` from start to end,
 * using the same ASCII A-Z -> a-z folding as searchNotes (1-to-1 indices with original text).
 * Returns an array of `{ index, length }`.
 */
export function findAllMatches(text, query) {
  if (typeof text !== 'string' || typeof query !== 'string') return [];
  if (text.length === 0 || query.length === 0) return [];
  const foldedText = foldAsciiUpper(text);
  const foldedQuery = foldAsciiUpper(query);
  const qLen = foldedQuery.length;
  const matches = [];
  let pos = 0;
  while (pos <= foldedText.length - qLen) {
    const idx = foldedText.indexOf(foldedQuery, pos);
    if (idx === -1) break;
    matches.push({ index: idx, length: qLen });
    pos = idx + qLen;
  }
  return matches;
}

/**
 * Builds the exact full-note copy string per Design 4.3:
 * - Both non-empty -> title + LF + body
 * - Only one non-empty -> that field verbatim (preserving leading/trailing spaces & newlines)
 * - Both empty -> null
 */
export function buildFullCopyText(title, body) {
  const t = typeof title === 'string' ? title : '';
  const b = typeof body === 'string' ? body : '';
  if (t.length === 0 && b.length === 0) return null;
  if (t.length > 0 && b.length > 0) return `${t}\n${b}`;
  return t.length > 0 ? t : b;
}

function escapeHtmlCell(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Converts plain full-note copy text into an HTML table where each LF-delimited line
 * becomes one table row (`<tr><td>...</td></tr>`), preserving empty lines and escaping & < > ".
 * Returns null if input is empty or not a string.
 */
export function buildSheetCopyHtml(fullText) {
  if (typeof fullText !== 'string' || fullText.length === 0) return null;
  const normalized = fullText.replace(/\r\n?/g, '\n');
  const lines = normalized.split('\n');
  const rows = lines.map((line) => `<tr><td>${escapeHtmlCell(line)}</td></tr>`).join('');
  return `<table><tbody>${rows}</tbody></table>`;
}
