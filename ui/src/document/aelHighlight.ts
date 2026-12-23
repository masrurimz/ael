// AEL-semantic KCL tokenizer compatible with `@pierre/highlights/core` (`ThemedToken[][]`).
// Mirrors the canonical scopes in `editors/textmate/ael.tmLanguage.json` using the Workbench's
// `--ael-*` theme tokens so Light and Dark themes adapt automatically without re-tokenizing:
//
// - Entity declarations take their 4-facet layer color (Intent, Architecture, Behavior, Reasoning)
// - `ael.Forbid` and `forbids` take the coral forbid token
// - Scaffolding punctuation and `ref.<kind>(` wrappers dim to `tertiary` so nouns and prose lead
// - Prose strings and entity IDs stay crisp `ink`
import type { ThemedToken } from '@pierre/highlights/core';

/** FontStyle bitmask matching `@pierre/highlights/core` (`1` = italic, `2` = bold). */
const ITALIC = 1;
const BOLD = 2;

const C = {
  ink: 'var(--ael-ink)',
  secondary: 'var(--ael-secondary)',
  tertiary: 'var(--ael-tertiary)',
  intent: 'var(--ael-layer-intent)',
  architecture: 'var(--ael-layer-architecture)',
  behavior: 'var(--ael-layer-behavior)',
  reasoning: 'var(--ael-layer-reasoning)',
  forbid: 'var(--ael-forbid)',
  field: 'var(--ael-field)',
  binding: 'var(--ael-binding)',
} as const;

const KIND_COLOR: Record<string, string> = {
  System: C.ink,
  Term: C.ink,
  Requirement: C.intent,
  Constraint: C.intent,
  Invariant: C.intent,
  Measure: C.intent,
  Bound: C.intent,
  Component: C.architecture,
  Interface: C.architecture,
  State: C.architecture,
  Use: C.architecture,
  Operation: C.behavior,
  Flow: C.behavior,
  Config: C.behavior,
  Transition: C.behavior,
  Step: C.behavior,
  Gate: C.behavior,
  Effect: C.behavior,
  Decision: C.reasoning,
  Tradeoff: C.reasoning,
  Assumption: C.reasoning,
};

const REF_KIND_COLOR: Record<string, string> = {
  requirement: C.intent,
  constraint: C.intent,
  invariant: C.intent,
  measure: C.intent,
  component: C.architecture,
  interface: C.architecture,
  state: C.architecture,
  operation: C.behavior,
  flow: C.behavior,
  config: C.behavior,
  decision: C.reasoning,
  tradeoff: C.reasoning,
  assumption: C.reasoning,
};

/** Clickable target inside an AEL `.k` line, keyed by token character offset on that line. */
export type AelLink = { kind: 'entity'; key: string } | { kind: 'file'; path: string };

/** Per-line structural hints for Level 1 AEL typesetting (100% verbatim source). */
export interface AelLineMeta {
  /** Top-level `ael.*(`, `ext.*(`, or `impl.Bind(` declaration (gets a subtle chapter hairline). */
  blockStart: boolean;
  /** Line declares `ael.Forbid(...)` or `forbids =` (gets a 2 px coral left gutter bar). */
  forbid: boolean;
  /** Clickable string tokens on this line, keyed by their 0-based `ThemedToken.offset`. */
  links: ReadonlyMap<number, AelLink>;
}

const TOP_DECL = /^(?:ael|ext)\.[A-Z][A-Za-z0-9_]*(?:\(|\s*\{)|^impl\.Bind\(/;
const FORBID_LINE = /^\s*(?:ael\.Forbid\(|forbids\s*=)/;
const REF_CHAIN = /ref(?:\.([a-z_]+)\("([^"]+)"\))+/g;
const REF_PART = /\.([a-z_]+)\("([^"]+)"\)/g;
const IMPL_PATH = /\bimpl\.(?:file|glob)\(\s*"([^"]+)"/g;

/** Extracts clickable `ref.*("id")` and `impl.file`/`impl.glob` targets plus line metadata. */
export function analyzeAelLines(lines: readonly string[]): AelLineMeta[] {
  let inDocstring = false;
  let seenBlock = false;
  return lines.map((line) => {
    const links = new Map<number, AelLink>();
    if (inDocstring) {
      if (line.includes('"""')) inDocstring = false;
      return { blockStart: false, forbid: false, links };
    }
    const trimmed = line.trimStart();
    if (trimmed.startsWith('"""')) {
      const rest = trimmed.slice(3);
      if (!rest.includes('"""')) inDocstring = true;
      return { blockStart: false, forbid: false, links };
    }
    const commentAt = findCommentStart(line);
    const code = commentAt === -1 ? line : line.slice(0, commentAt);

    for (const m of code.matchAll(REF_CHAIN)) {
      const full = m[0];
      const baseOffset = m.index ?? 0;
      const parts = [...full.matchAll(REF_PART)];
      const ids: string[] = [];
      for (const part of parts) {
        const kind = part[1];
        const id = part[2];
        if (kind === undefined || id === undefined) continue;
        ids.push(id);
        const key = `${kind}.${ids.join('::')}`;
        const idText = `"${id}"`;
        const partOffset = part.index ?? 0;
        const idOffset = baseOffset + partOffset + part[0].indexOf(idText);
        links.set(idOffset, { kind: 'entity', key });
      }
    }

    for (const m of code.matchAll(IMPL_PATH)) {
      const path = m[1];
      if (path === undefined || path.includes('*') || path.includes('?')) continue;
      const quoted = `"${path}"`;
      const qOffset = (m.index ?? 0) + m[0].indexOf(quoted);
      links.set(qOffset, { kind: 'file', path });
    }

    const isDecl = TOP_DECL.test(line);
    const blockStart = isDecl && seenBlock;
    if (isDecl) seenBlock = true;
    const forbid = FORBID_LINE.test(code);
    return { blockStart, forbid, links };
  });
}

function findCommentStart(line: string): number {
  let inStr = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inStr) {
      if (ch === '\\') i++;
      else if (ch === '"') inStr = false;
    } else if (ch === '"') {
      inStr = true;
    } else if (ch === '#') {
      return i;
    }
  }
  return -1;
}

/**
 * Tokenizes AEL/KCL source into `@pierre/highlights`-compatible `ThemedToken[][]`.
 * Every character of `code` is preserved verbatim in order with accurate `offset`s.
 */
export function tokenizeAel(code: string): ThemedToken[][] {
  const lines = code.split('\n');
  let inDocstring = false;
  return lines.map((line) => {
    const tokens: ThemedToken[] = [];
    const push = (content: string, offset: number, color: string, fontStyle?: number) => {
      if (content.length === 0) return;
      tokens.push(
        fontStyle === undefined
          ? { content, offset, color }
          : { content, offset, color, fontStyle },
      );
    };

    if (inDocstring) {
      const end = line.indexOf('"""');
      if (end === -1) {
        push(line, 0, C.secondary, ITALIC);
        return tokens;
      }
      push(line.slice(0, end + 3), 0, C.secondary, ITALIC);
      inDocstring = false;
      if (end + 3 < line.length) {
        tokenizeCodeSlice(line, end + 3, push);
      }
      return tokens;
    }

    let i = 0;
    while (i < line.length) {
      // Triple-quoted docstring
      if (line.startsWith('"""', i)) {
        const close = line.indexOf('"""', i + 3);
        if (close === -1) {
          push(line.slice(i), i, C.secondary, ITALIC);
          inDocstring = true;
          break;
        }
        push(line.slice(i, close + 3), i, C.secondary, ITALIC);
        i = close + 3;
        continue;
      }
      const nextDoc = line.indexOf('"""', i);
      const end = nextDoc === -1 ? line.length : nextDoc;
      tokenizeCodeSlice(line.slice(i, end), i, push);
      i = end;
    }
    return tokens;
  });
}

function tokenizeCodeSlice(
  slice: string,
  baseOffset: number,
  push: (content: string, offset: number, color: string, fontStyle?: number) => void,
) {
  let i = 0;
  // When we just tokenized `ref.<kind>` or a chained `.<kind>` before `("id")`,
  // color that quoted reference id in the target kind's 4-facet layer color.
  let pendingRefColor: string | undefined;
  let pendingRefParens = false;
  while (i < slice.length) {
    const ch = slice[i] as string;

    // Whitespace
    if (ch === ' ' || ch === '\t') {
      let j = i + 1;
      while (j < slice.length && (slice[j] === ' ' || slice[j] === '\t')) j++;
      push(slice.slice(i, j), baseOffset + i, C.ink);
      i = j;
      continue;
    }

    // Comment
    if (ch === '#') {
      push(slice.slice(i), baseOffset + i, C.tertiary, ITALIC);
      break;
    }

    // Double-quoted string: layer-colored for `ref.<kind>("id")`, crisp `ink` for prose/ids.
    if (ch === '"') {
      let j = i + 1;
      while (j < slice.length) {
        if (slice[j] === '\\') {
          j += 2;
        } else if (slice[j] === '"') {
          j++;
          break;
        } else {
          j++;
        }
      }
      if (pendingRefColor !== undefined && pendingRefParens) {
        push(slice.slice(i, j), baseOffset + i, pendingRefColor, BOLD);
        pendingRefColor = undefined;
        pendingRefParens = false;
      } else {
        push(slice.slice(i, j), baseOffset + i, C.ink);
      }
      i = j;
      continue;
    }

    // Scaffolding punctuation — dimmed to `tertiary`
    if ('{}[]()=,:'.includes(ch)) {
      if (ch === '(' && pendingRefColor !== undefined) {
        pendingRefParens = true;
      } else if (ch !== '(') {
        pendingRefColor = undefined;
        pendingRefParens = false;
      }
      push(ch, baseOffset + i, C.tertiary);
      i++;
      continue;
    }

    // Numbers
    if (ch >= '0' && ch <= '9') {
      pendingRefColor = undefined;
      pendingRefParens = false;
      let j = i + 1;
      while (
        j < slice.length &&
        (((slice[j] as string) >= '0' && (slice[j] as string) <= '9') || slice[j] === '.')
      ) {
        j++;
      }
      push(slice.slice(i, j), baseOffset + i, C.architecture);
      i = j;
      continue;
    }

    // Qualified names & identifiers (`ael.Component`, `ael.Forbid`, `ref.component`, `impl.Bind`, fields)
    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch === '_') {
      pendingRefColor = undefined;
      pendingRefParens = false;
      const rest = slice.slice(i);

      // `ael.<Kind>` / `ael.Forbid` / `ael.Use`
      const aelMatch = /^(ael)(\.)([A-Za-z_][A-Za-z0-9_]*)/.exec(rest);
      if (aelMatch !== null) {
        const ns = aelMatch[1] as string;
        const name = aelMatch[3] as string;
        push(ns, baseOffset + i, C.tertiary);
        push('.', baseOffset + i + ns.length, C.tertiary);
        const nameOff = baseOffset + i + ns.length + 1;
        if (name === 'Forbid') {
          push(name, nameOff, C.forbid, BOLD);
        } else if (KIND_COLOR[name] !== undefined) {
          push(name, nameOff, KIND_COLOR[name] as string, BOLD);
        } else {
          push(name, nameOff, C.secondary);
        }
        i += aelMatch[0].length;
        continue;
      }

      // `impl.<Helper>` (`impl.Bind`, `impl.glob`, `impl.symbol`, `impl.file`, `impl.label`)
      const implMatch = /^(impl)(\.)([A-Za-z_][A-Za-z0-9_]*)/.exec(rest);
      if (implMatch !== null) {
        const ns = implMatch[1] as string;
        const name = implMatch[3] as string;
        push(ns, baseOffset + i, C.binding);
        push('.', baseOffset + i + ns.length, C.tertiary);
        push(name, baseOffset + i + ns.length + 1, C.binding, name === 'Bind' ? BOLD : undefined);
        i += implMatch[0].length;
        continue;
      }

      // `ext.<Subtype>`
      const extMatch = /^(ext)(\.)([A-Za-z_][A-Za-z0-9_]*)/.exec(rest);
      if (extMatch !== null) {
        const ns = extMatch[1] as string;
        const name = extMatch[3] as string;
        push(ns, baseOffset + i, C.tertiary);
        push('.', baseOffset + i + ns.length, C.tertiary);
        push(name, baseOffset + i + ns.length + 1, C.architecture, BOLD);
        i += extMatch[0].length;
        continue;
      }

      // `ref.<kind>`: dim `ref.`, highlight the `<kind>` class name in its facet colour,
      // and colour the following quoted id in the same facet colour (bold).
      const refMatch = /^(ref)(\.)([a-z_]+)/.exec(rest);
      if (refMatch !== null) {
        const refKind = refMatch[3] as string;
        const color = REF_KIND_COLOR[refKind];
        pendingRefColor = color;
        push('ref', baseOffset + i, C.tertiary);
        push('.', baseOffset + i + 3, C.tertiary);
        push(refKind, baseOffset + i + 4, color ?? C.secondary);
        i += refMatch[0].length;
        continue;
      }

      const wordMatch = /^[A-Za-z_][A-Za-z0-9_]*/.exec(rest);
      const word = wordMatch?.[0] ?? ch;
      const after = slice.slice(i + word.length);
      if (
        word === 'import' ||
        word === 'as' ||
        word === 'schema' ||
        word === 'rule' ||
        word === 'check'
      ) {
        push(word, baseOffset + i, C.secondary, BOLD);
      } else if (word === 'True' || word === 'False' || word === 'None') {
        push(word, baseOffset + i, C.architecture);
      } else if (word === 'forbids' && /^\s*=(?!=)/.test(after)) {
        push(word, baseOffset + i, C.forbid, BOLD);
      } else if (/^\s*=(?!=)/.test(after)) {
        // Dedicated schema field key color (`title`, `parent`, `statement`, `uses`, `purpose`, ...)
        push(word, baseOffset + i, C.field);
      } else {
        push(word, baseOffset + i, C.secondary);
      }
      i += word.length;
      continue;
    }

    // Chained dot before `.operation(` / `.state(` / `.config(` on a ref chain
    if (ch === '.') {
      const chainMatch = /^\.([a-z_]+)(?=\()/.exec(slice.slice(i));
      if (chainMatch !== null) {
        const refKind = chainMatch[1] as string;
        const color = REF_KIND_COLOR[refKind];
        pendingRefColor = color;
        push('.', baseOffset + i, C.tertiary);
        push(refKind, baseOffset + i + 1, color ?? C.secondary);
        i += chainMatch[0].length;
        continue;
      }
      pendingRefColor = undefined;
      pendingRefParens = false;
      push('.', baseOffset + i, C.tertiary);
      i++;
      continue;
    }

    pendingRefColor = undefined;
    pendingRefParens = false;
    push(ch, baseOffset + i, C.tertiary);
    i++;
  }
}

/**
 * Computes structural soft-break points for long single-line KCL constructs (inline `{ field = … }`
 * structs such as `ael.Transition { … }`, `ael.Use(…) { … }`, `ael.Forbid(…) { … }`, and long
 * `[ref…(…), ref…(…)]` arrays) when soft-wrap is enabled. Preserves 100% verbatim source tokens
 * and exact 1-based file line numbers while breaking at semantic boundaries instead of mid-word.
 *
 * Returns a map of `tokenIndex -> visualIndentCh` for tokens that should begin on a fresh visual
 * sub-line (dropping any leading whitespace token right before them).
 */
const STRUCTURAL_WRAP_MIN = 88;
const CLAUSE_FIELDS = new Set([
  'via',
  'condition',
  'purpose',
  'reason',
  'on_error',
  'when',
  'target',
  'description',
  'statement',
]);

export function structuralBreaks(
  tokens: readonly ThemedToken[] | undefined,
  line: string,
): ReadonlyMap<number, number> | undefined {
  if (tokens === undefined || line.length < STRUCTURAL_WRAP_MIN) return undefined;
  let baseIndent = 0;
  while (baseIndent < line.length && line[baseIndent] === ' ') baseIndent++;
  const nextNonSpace = (from: number): number => {
    let k = from;
    while (k < tokens.length && /^\s+$/.test(tokens[k]?.content ?? '')) k++;
    return k;
  };
  const breaks = new Map<number, number>();

  // Case 1: Inline `{ ... }` struct on one line (`ael.Transition { ... }`, `ael.Use(...) { ... }`).
  const openBrace = tokens.findIndex((t) => t.content === '{');
  const closeBrace = tokens.findLastIndex((t) => t.content === '}');
  if (openBrace !== -1 && closeBrace > openBrace + 1) {
    const firstInner = nextNonSpace(openBrace + 1);
    if (firstInner < closeBrace) {
      const innerIndent = Math.min(24, baseIndent + 4);
      breaks.set(firstInner, innerIndent);
      let depth = 0;
      for (let i = firstInner; i < closeBrace; i++) {
        const c = tokens[i]?.content;
        if (c === '[' || c === '(' || c === '{') depth++;
        else if (c === ']' || c === ')' || c === '}') depth--;
        else if (c === ',' && depth === 0) {
          const after = nextNonSpace(i + 1);
          const word = tokens[after]?.content;
          if (word !== undefined && CLAUSE_FIELDS.has(word)) {
            breaks.set(after, innerIndent);
          }
        }
      }
      breaks.set(closeBrace, Math.min(20, baseIndent));
      return breaks;
    }
  }

  // Case 2: Long inline list of 2+ `ref.*` items (`satisfies = [ref..., ref..., ref...]`).
  const openBracket = tokens.findIndex((t) => t.content === '[');
  const closeBracket = tokens.findLastIndex((t) => t.content === ']');
  if (openBracket !== -1 && closeBracket > openBracket + 1) {
    let depth = 0;
    const itemStarts: number[] = [];
    const first = nextNonSpace(openBracket + 1);
    if (first < closeBracket && tokens[first]?.content === 'ref') itemStarts.push(first);
    for (let i = first; i < closeBracket; i++) {
      const c = tokens[i]?.content;
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') depth--;
      else if (c === ',' && depth === 0) {
        const after = nextNonSpace(i + 1);
        if (after < closeBracket && tokens[after]?.content === 'ref') itemStarts.push(after);
      }
    }
    if (itemStarts.length >= 2) {
      const innerIndent = Math.min(24, baseIndent + 4);
      for (const idx of itemStarts) breaks.set(idx, innerIndent);
      breaks.set(closeBracket, Math.min(20, baseIndent));
      return breaks;
    }
  }

  return undefined;
}
