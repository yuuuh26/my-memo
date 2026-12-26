/**
 * My Memo v1.1.0 — In-Memory Search, Normalization, Sorting & Display Helpers
 * Follows Design Sections 3.3, 4.2, 4.3:
 * - ASCII A-Z -> a-z folding ONLY (preserves Japanese, full/half-width, spaces, symbols, exact positions)
 * - No persistent search index; strictly operates on unlocked in-memory notes
 * - Sort order: updatedAt DESC, createdAt DESC, noteId raw bytes ASC
 */

import { compareBytes } from './core-format.js';

/**
 * Folds only ASCII uppercase (A-Z) to lowercase (a-z).
 * Preserves exact 1-to-1 string length and indices so highlights map directly onto original text.
 */
export function foldAsciiUpper(str) {
  if (typeof str !== 'string' || str.length === 0) return '';
  let out = '';
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c >= 0x41 && c <= 0x5a) {
      out += String.fromCharCode(c + 0x20);
    } else {
      out += str[i];
    }
  }
  return out;
}

export function compareNotes(a, b) {
  if (b.updatedAt !== a.updatedAt) {
    return b.updatedAt - a.updatedAt;
  }
  if (b.createdAt !== a.createdAt) {
    return b.createdAt - a.createdAt;
  }
  return compareBytes(a.noteId, b.noteId);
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
  const firstLine = (note.body || '').split('\n')[0] || '';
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
