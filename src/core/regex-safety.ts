/**
 * Modularized static ReDoS analyzer and safe RegExp compiler (zero external dependencies).
 */

export interface RegexSafetyResult {
  safe: boolean;
  reason?: string;
}

export interface RegexSafetyOptions {
  maxLength?: number;
  maxGroupDepth?: number;
  maxRepeatBound?: number;
  maxBacktrackFanout?: number;
  maxUnboundedChain?: number;
}

const DEFAULT_MAX_LENGTH = 512;
const DEFAULT_MAX_GROUP_DEPTH = 10;
const DEFAULT_MAX_REPEAT_BOUND = 1000;
const DEFAULT_MAX_BACKTRACK_FANOUT = 64;
const DEFAULT_MAX_UNBOUNDED_CHAIN = 2;
const DEFAULT_MAX_CUMULATIVE_FANOUT_MULTIPLIER = 16;
const ALLOWED_FLAGS = new Set(["i", "m", "s", "u", "g"]);


interface ParsedQuantifier {
  min: number;
  max: number;
  endIndex: number;
  isUnbounded: boolean;
}

interface ChainState {
  mask: CharSet;
  fanout: number;
  terms: number;
  unboundedTerms: number;
  baseUnbounded: number;
  baseFanout: number;
  localFanout: number;
  localUnbounded: number;
  segmentHasAlt: boolean;
  cumulativeFanout: number;
  cumulativeUnbounded: number;
}

interface BranchSummary {
  itemCount: number;
  allCharSet: CharSet;
  prevBeforeLastCharSet: CharSet;
  firstIsSingleMandatory: boolean;
  firstCharSet: CharSet;
  restAfterFirstCharSet: CharSet;
  lastIsSingleMandatory: boolean;
  lastCharSet: CharSet;
  canBeEmpty: boolean;
  firstChars: CharSet;
  mandatoryAtomCharSets: CharSet[];
  minLen: number;
  maxLen: number;
  fixedPos0: CharSet | null;
  fixedPos1: CharSet | null;
  fullLenPos0: CharSet | null;
  cumulativeSegmentAmb: number;
  flushedSegmentAmb: number;
  maxSegmentUnbounded: number;
  openSegTerms: number;
  openSegFactorProd: number;
  openSegMaxTermFactor: number;
  openSegMask: CharSet;
  openSegUnbounded: number;
  openSegHasNonDisjointAlt: boolean;
  openSegItemCount: number;
  openSegSoloIsAlt: boolean;
  openSegSoloStrictFactor: number;
  openSegSoloSegFactor: number;
  openSegSoloAltChildAmb: number;
}

interface BranchTracker {
  itemCount: number;
  allCharSet: CharSet;
  prevBeforeLastCharSet: CharSet;
  firstIsSingleMandatory: boolean;
  firstCharSet: CharSet;
  restAfterFirstCharSet: CharSet;
  lastIsSingleMandatory: boolean;
  lastCharSet: CharSet;
  canBeEmpty: boolean;
  firstChars: CharSet;
  prefixStillNullable: boolean;
  mandatoryAtomCharSets: CharSet[];
  minLen: number;
  maxLen: number;
  fixedPos0: CharSet | null;
  fixedPos1: CharSet | null;
  item0MaxLen: number;
  item0MinLen: number;
  item0CharSet: CharSet | null;
  item1MaxLen: number;
  item1MinLen: number;
  item1CharSet: CharSet | null;
  cumulativeSegmentAmb: number;
  maxSegmentUnbounded: number;
  segTerms: number;
  segFactorProd: number;
  segMaxTermFactor: number;
  segMask: CharSet;
  segUnbounded: number;
  segHasNonDisjointAlt: boolean;
  segItemCount: number;
  segSoloIsAlt: boolean;
  segSoloStrictFactor: number;
  segSoloSegFactor: number;
  segSoloAltChildAmb: number;
}

interface GroupFrame {
  hasAlternation: boolean;
  hasInnerQuantifier: boolean;
  hasInnerLookaroundQuantifier: boolean;
  depth: number;
  isLookaround: boolean;
  ignoreCase: boolean;
  dotAll: boolean;
  multiline: boolean;
  entryTrailing: CharSet;
  branchEndTrailing: CharSet[];
  groupCharSet: CharSet;
  entryChain: ChainState;
  branchEndChains: ChainState[];
  entryEofPreChain: ChainState | null;
  branchEndEofPreChains: (ChainState | null)[];
  directBranchCount: number;
  currentBranchCharSet: CharSet;
  branchCharSets: CharSet[];
  currentBranchCanBeEmpty: boolean;
  branchCanBeEmpty: boolean[];
  entryBaseUnbounded: number;
  entryBaseFanout: number;
  entryCumFanout: number;
  branchPeakUnbounded: number;
  branchPeakFanout: number;
  branchHasLocalUnbounded: boolean;
  branchHasLocalFanout: boolean;
  maxBranchPeakUnbounded: number;
  maxBranchPeakFanout: number;
  anyBranchHasLocalUnbounded: boolean;
  anyBranchHasLocalFanout: boolean;
  currentBranchTracker: BranchTracker;
  branchTrackers: BranchTracker[];
}

interface CharSet {
  w0: number;
  w1: number;
  w2: number;
  w3: number;
  nonAsciiSpace: boolean;
  nonAsciiNonSpace: boolean;
}

function emptyCharSet(): CharSet {
  return {
    w0: 0,
    w1: 0,
    w2: 0,
    w3: 0,
    nonAsciiSpace: false,
    nonAsciiNonSpace: false,
  };
}

function allCharSet(): CharSet {
  return {
    w0: 0xffffffff,
    w1: 0xffffffff,
    w2: 0xffffffff,
    w3: 0xffffffff,
    nonAsciiSpace: true,
    nonAsciiNonSpace: true,
  };
}

function cloneCharSet(cs: CharSet): CharSet {
  return {
    w0: cs.w0,
    w1: cs.w1,
    w2: cs.w2,
    w3: cs.w3,
    nonAsciiSpace: cs.nonAsciiSpace,
    nonAsciiNonSpace: cs.nonAsciiNonSpace,
  };
}

function unionCharSet(a: CharSet, b: CharSet): CharSet {
  return {
    w0: (a.w0 | b.w0) >>> 0,
    w1: (a.w1 | b.w1) >>> 0,
    w2: (a.w2 | b.w2) >>> 0,
    w3: (a.w3 | b.w3) >>> 0,
    nonAsciiSpace: a.nonAsciiSpace || b.nonAsciiSpace,
    nonAsciiNonSpace: a.nonAsciiNonSpace || b.nonAsciiNonSpace,
  };
}

function charSetsOverlap(a: CharSet, b: CharSet): boolean {
  return (
    ((a.w0 & b.w0) | (a.w1 & b.w1) | (a.w2 & b.w2) | (a.w3 & b.w3)) !== 0 ||
    (a.nonAsciiSpace && b.nonAsciiSpace) ||
    (a.nonAsciiNonSpace && b.nonAsciiNonSpace)
  );
}

function isCharSetEmpty(cs: CharSet): boolean {
  return (
    cs.w0 === 0 &&
    cs.w1 === 0 &&
    cs.w2 === 0 &&
    cs.w3 === 0 &&
    !cs.nonAsciiSpace &&
    !cs.nonAsciiNonSpace
  );
}

function addAsciiBit(cs: CharSet, code: number): void {
  if (code < 0 || code >= 128) return;
  const word = code >>> 5;
  const bit = (1 << (code & 31)) >>> 0;
  if (word === 0) cs.w0 = (cs.w0 | bit) >>> 0;
  else if (word === 1) cs.w1 = (cs.w1 | bit) >>> 0;
  else if (word === 2) cs.w2 = (cs.w2 | bit) >>> 0;
  else cs.w3 = (cs.w3 | bit) >>> 0;
}

function isNonAsciiWhitespace(code: number): boolean {
  return (
    code === 0x00a0 ||
    code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x2028 ||
    code === 0x2029 ||
    code === 0x202f ||
    code === 0x205f ||
    code === 0x3000 ||
    code === 0xfeff
  );
}

function addCodePoint(cs: CharSet, code: number, ignoreCase: boolean): void {
  if (code >= 0 && code < 128) {
    addAsciiBit(cs, code);
    if (ignoreCase) {
      if (code >= 65 && code <= 90) {
        addAsciiBit(cs, code + 32);
      } else if (code >= 97 && code <= 122) {
        addAsciiBit(cs, code - 32);
      }
    }
    return;
  }
  if (isNonAsciiWhitespace(code)) {
    cs.nonAsciiSpace = true;
  } else {
    cs.nonAsciiNonSpace = true;
  }
  if (ignoreCase) {
    if (code === 0x212a) {
      addAsciiBit(cs, 75);
      addAsciiBit(cs, 107);
    } else if (code === 0x017f) {
      addAsciiBit(cs, 83);
      addAsciiBit(cs, 115);
    }
  }
}

function makeSingleCharSet(code: number, ignoreCase: boolean): CharSet {
  const cs = emptyCharSet();
  addCodePoint(cs, code, ignoreCase);
  return cs;
}

function makeDigitCharSet(): CharSet {
  const cs = emptyCharSet();
  for (let c = 48; c <= 57; c++) addAsciiBit(cs, c);
  return cs;
}

function makeWordCharSet(): CharSet {
  const cs = emptyCharSet();
  for (let c = 48; c <= 57; c++) addAsciiBit(cs, c);
  for (let c = 65; c <= 90; c++) addAsciiBit(cs, c);
  addAsciiBit(cs, 95);
  for (let c = 97; c <= 122; c++) addAsciiBit(cs, c);
  return cs;
}

function makeSpaceCharSet(): CharSet {
  const cs = emptyCharSet();
  for (const c of [9, 10, 11, 12, 13, 32]) addAsciiBit(cs, c);
  cs.nonAsciiSpace = true;
  return cs;
}

function invertCharSet(
  cs: CharSet,
  coversAllNonAsciiSpace: boolean,
  coversAllNonAsciiNonSpace: boolean,
): CharSet {
  return {
    w0: (~cs.w0) >>> 0,
    w1: (~cs.w1) >>> 0,
    w2: (~cs.w2) >>> 0,
    w3: (~cs.w3) >>> 0,
    nonAsciiSpace: !coversAllNonAsciiSpace,
    nonAsciiNonSpace: !coversAllNonAsciiNonSpace,
  };
}

function makeDotCharSet(dotAll: boolean): CharSet {
  if (dotAll) return allCharSet();
  const cs = allCharSet();
  cs.w0 = (cs.w0 & ~((1 << 10) | (1 << 13))) >>> 0;
  return cs;
}

function parseHexDigits(pattern: string, start: number, count: number): number | null {
  if (start + count > pattern.length) return null;
  let value = 0;
  for (let i = 0; i < count; i++) {
    const c = pattern.charCodeAt(start + i);
    let digit = -1;
    if (c >= 48 && c <= 57) digit = c - 48;
    else if (c >= 65 && c <= 70) digit = c - 55;
    else if (c >= 97 && c <= 102) digit = c - 87;
    else return null;
    value = (value << 4) | digit;
  }
  return value;
}

type ParsedEscape =
  | {
      kind: "class";
      charSet: CharSet;
      coversNonAsciiSpace: boolean;
      coversNonAsciiNonSpace: boolean;
      endIndex: number;
    }
  | {
      kind: "char";
      code: number;
      endIndex: number;
    };

function parseEscapeAtom(
  pattern: string,
  backslashIdx: number,
  inCharClass: boolean,
): ParsedEscape {
  const next = pattern[backslashIdx + 1]!;
  switch (next) {
    case "d":
      return {
        kind: "class",
        charSet: makeDigitCharSet(),
        coversNonAsciiSpace: false,
        coversNonAsciiNonSpace: false,
        endIndex: backslashIdx + 2,
      };
    case "D": {
      const digit = makeDigitCharSet();
      return {
        kind: "class",
        charSet: invertCharSet(digit, false, false),
        coversNonAsciiSpace: true,
        coversNonAsciiNonSpace: true,
        endIndex: backslashIdx + 2,
      };
    }
    case "w":
      return {
        kind: "class",
        charSet: makeWordCharSet(),
        coversNonAsciiSpace: false,
        coversNonAsciiNonSpace: false,
        endIndex: backslashIdx + 2,
      };
    case "W": {
      const word = makeWordCharSet();
      return {
        kind: "class",
        charSet: invertCharSet(word, false, false),
        coversNonAsciiSpace: true,
        coversNonAsciiNonSpace: true,
        endIndex: backslashIdx + 2,
      };
    }
    case "s":
      return {
        kind: "class",
        charSet: makeSpaceCharSet(),
        coversNonAsciiSpace: true,
        coversNonAsciiNonSpace: false,
        endIndex: backslashIdx + 2,
      };
    case "S": {
      const space = makeSpaceCharSet();
      return {
        kind: "class",
        charSet: invertCharSet(space, true, false),
        coversNonAsciiSpace: false,
        coversNonAsciiNonSpace: true,
        endIndex: backslashIdx + 2,
      };
    }
    case "p":
    case "P": {
      if (pattern[backslashIdx + 2] === "{") {
        const closeBrace = pattern.indexOf("}", backslashIdx + 3);
        if (closeBrace > backslashIdx + 2) {
          return {
            kind: "class",
            charSet: allCharSet(),
            coversNonAsciiSpace: true,
            coversNonAsciiNonSpace: true,
            endIndex: closeBrace + 1,
          };
        }
      }
      return { kind: "char", code: next.charCodeAt(0), endIndex: backslashIdx + 2 };
    }
    case "n":
      return { kind: "char", code: 10, endIndex: backslashIdx + 2 };
    case "r":
      return { kind: "char", code: 13, endIndex: backslashIdx + 2 };
    case "t":
      return { kind: "char", code: 9, endIndex: backslashIdx + 2 };
    case "f":
      return { kind: "char", code: 12, endIndex: backslashIdx + 2 };
    case "v":
      return { kind: "char", code: 11, endIndex: backslashIdx + 2 };
    case "b":
      return {
        kind: "char",
        code: inCharClass ? 8 : 98,
        endIndex: backslashIdx + 2,
      };
    case "0":
      return { kind: "char", code: 0, endIndex: backslashIdx + 2 };
    case "x": {
      const val = parseHexDigits(pattern, backslashIdx + 2, 2);
      if (val !== null) {
        return { kind: "char", code: val, endIndex: backslashIdx + 4 };
      }
      return { kind: "char", code: 120, endIndex: backslashIdx + 2 };
    }
    case "u": {
      if (pattern[backslashIdx + 2] === "{") {
        const closeBrace = pattern.indexOf("}", backslashIdx + 3);
        if (closeBrace > backslashIdx + 3) {
          const hexLen = closeBrace - (backslashIdx + 3);
          const val = parseHexDigits(pattern, backslashIdx + 3, hexLen);
          if (val !== null) {
            return { kind: "char", code: val, endIndex: closeBrace + 1 };
          }
        }
      }
      const val = parseHexDigits(pattern, backslashIdx + 2, 4);
      if (val !== null) {
        return { kind: "char", code: val, endIndex: backslashIdx + 6 };
      }
      return { kind: "char", code: 117, endIndex: backslashIdx + 2 };
    }
    case "c": {
      const ctrl = pattern[backslashIdx + 2];
      if (ctrl && ((ctrl >= "A" && ctrl <= "Z") || (ctrl >= "a" && ctrl <= "z"))) {
        return { kind: "char", code: ctrl.charCodeAt(0) % 32, endIndex: backslashIdx + 3 };
      }
      return { kind: "char", code: 99, endIndex: backslashIdx + 2 };
    }
    default: {
      const cp = pattern.codePointAt(backslashIdx + 1)!;
      return {
        kind: "char",
        code: cp,
        endIndex: backslashIdx + 1 + (cp > 0xffff ? 2 : 1),
      };
    }
  }
}

function parseCharClass(
  pattern: string,
  startIndex: number,
  ignoreCase: boolean,
): { charSet: CharSet; endIndex: number } {
  let idx = startIndex + 1;
  let negated = false;
  if (idx < pattern.length && pattern[idx] === "^") {
    negated = true;
    idx++;
  }

  let cs = emptyCharSet();
  let coversAllNonAsciiSpace = false;
  let coversAllNonAsciiNonSpace = false;

  const readItem = (pos: number): ParsedEscape => {
    if (pattern[pos] === "\\" && pos + 1 < pattern.length) {
      return parseEscapeAtom(pattern, pos, true);
    }
    const cp = pattern.codePointAt(pos)!;
    return {
      kind: "char",
      code: cp,
      endIndex: pos + (cp > 0xffff ? 2 : 1),
    };
  };

  while (idx < pattern.length) {
    if (pattern[idx] === "]") {
      const endIndex = idx + 1;
      if (negated) {
        cs = invertCharSet(cs, coversAllNonAsciiSpace, coversAllNonAsciiNonSpace);
      }
      return { charSet: cs, endIndex };
    }

    const first = readItem(idx);
    if (first.kind === "class") {
      cs = unionCharSet(cs, first.charSet);
      if (first.coversNonAsciiSpace) coversAllNonAsciiSpace = true;
      if (first.coversNonAsciiNonSpace) coversAllNonAsciiNonSpace = true;
      idx = first.endIndex;
      continue;
    }

    if (
      first.endIndex < pattern.length &&
      pattern[first.endIndex] === "-" &&
      first.endIndex + 1 < pattern.length &&
      pattern[first.endIndex + 1] !== "]"
    ) {
      const second = readItem(first.endIndex + 1);
      if (second.kind === "char" && first.code <= second.code) {
        const asciiEnd = Math.min(second.code, 127);
        for (let c = first.code; c <= asciiEnd; c++) {
          addCodePoint(cs, c, ignoreCase);
        }
        if (second.code >= 128) {
          addCodePoint(cs, Math.max(first.code, 128), ignoreCase);
          addCodePoint(cs, second.code, ignoreCase);
          cs.nonAsciiNonSpace = true;
          if (second.code >= 0x00a0 && first.code <= 0xfeff) {
            cs.nonAsciiSpace = true;
          }
        }
        idx = second.endIndex;
        continue;
      }
    }

    addCodePoint(cs, first.code, ignoreCase);
    idx = first.endIndex;
  }

  return { charSet: allCharSet(), endIndex: pattern.length };
}

function parseQuantifierAt(pattern: string, start: number): ParsedQuantifier | null {
  if (start >= pattern.length) return null;
  const ch = pattern[start];
  let min = 0;
  let max = 0;
  let idx = start;

  if (ch === "*") {
    min = 0;
    max = Infinity;
    idx = start + 1;
  } else if (ch === "+") {
    min = 1;
    max = Infinity;
    idx = start + 1;
  } else if (ch === "?") {
    min = 0;
    max = 1;
    idx = start + 1;
  } else if (ch === "{") {
    let j = start + 1;
    let minDigits = "";
    while (j < pattern.length && pattern[j]! >= "0" && pattern[j]! <= "9") {
      minDigits += pattern[j]!;
      j++;
    }
    if (minDigits.length === 0) return null;
    min = Number(minDigits);
    if (j < pattern.length && pattern[j] === "}") {
      max = min;
      idx = j + 1;
    } else if (j < pattern.length && pattern[j] === ",") {
      j++;
      let maxDigits = "";
      while (j < pattern.length && pattern[j]! >= "0" && pattern[j]! <= "9") {
        maxDigits += pattern[j]!;
        j++;
      }
      if (j >= pattern.length || pattern[j] !== "}") return null;
      max = maxDigits.length === 0 ? Infinity : Number(maxDigits);
      idx = j + 1;
    } else {
      return null;
    }
  } else {
    return null;
  }

  // Optional lazy `?` modifier (note: JS does not support possessive `+`, handled by syntax check)
  if (idx < pattern.length && pattern[idx] === "?") {
    idx++;
  }

  return {
    min,
    max,
    endIndex: idx,
    isUnbounded: max === Infinity,
  };
}

function emptyChainState(
  baseUnbounded = 0,
  baseFanout = 1,
  cumulativeUnbounded = 0,
  cumulativeFanout = 1,
): ChainState {
  return {
    mask: emptyCharSet(),
    fanout: baseFanout,
    terms: 0,
    unboundedTerms: baseUnbounded,
    baseUnbounded,
    baseFanout,
    localFanout: 1,
    localUnbounded: 0,
    segmentHasAlt: false,
    cumulativeFanout,
    cumulativeUnbounded,
  };
}

function cloneChainState(cs: ChainState): ChainState {
  return {
    mask: cloneCharSet(cs.mask),
    fanout: cs.fanout,
    terms: cs.terms,
    unboundedTerms: cs.unboundedTerms,
    baseUnbounded: cs.baseUnbounded,
    baseFanout: cs.baseFanout,
    localFanout: cs.localFanout,
    localUnbounded: cs.localUnbounded,
    segmentHasAlt: cs.segmentHasAlt,
    cumulativeFanout: cs.cumulativeFanout,
    cumulativeUnbounded: cs.cumulativeUnbounded,
  };
}

function segmentFanoutContribution(state: ChainState, maxFanout: number): number {
  if (state.localUnbounded >= 2) {
    return Math.max(state.localFanout, maxFanout);
  }
  if (state.terms >= 2 || state.segmentHasAlt) {
    return state.localFanout;
  }
  return 1;
}

function segmentUnboundedContribution(state: ChainState, isVariableReset = false): number {
  if (state.localUnbounded >= 2) {
    return state.localUnbounded;
  }
  if (isVariableReset && state.localUnbounded >= 1 && (state.terms >= 2 || state.segmentHasAlt)) {
    return state.localUnbounded;
  }
  return 0;
}

function advanceChain(
  state: ChainState,
  elemMask: CharSet,
  factor: number,
  nullable: boolean,
  isUnbounded: boolean,
  maxFanout: number,
  maxUnboundedChain: number,
  isAlt = false,
): { ok: true; state: ChainState } | { ok: false; reason: string } {
  const maxCumulativeFanout = maxFanout * maxFanout * DEFAULT_MAX_CUMULATIVE_FANOUT_MULTIPLIER;

  if (factor <= 1) {
    // Fixed mandatory element resets local segment ONLY if disjoint from active chain mask,
    // while committing ambiguous segment contributions into cumulative cross-separator budgets.
    if (!nullable && state.terms > 0 && !charSetsOverlap(elemMask, state.mask)) {
      const nextCumFanout = state.cumulativeFanout * segmentFanoutContribution(state, maxFanout);
      const nextCumUnbounded = state.cumulativeUnbounded + segmentUnboundedContribution(state);
      if (nextCumFanout > maxCumulativeFanout || nextCumUnbounded > maxUnboundedChain) {
        return { ok: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
      }
      return {
        ok: true,
        state: emptyChainState(
          state.baseUnbounded,
          state.baseFanout,
          nextCumUnbounded,
          nextCumFanout,
        ),
      };
    }
    if (state.terms > 0) {
      return { ok: true, state: { ...state, mask: unionCharSet(state.mask, elemMask) } };
    }
    return { ok: true, state };
  }
  if (state.terms === 0) {
    const nextLocalFanout = factor;
    const nextFanout = state.baseFanout * factor;
    const nextLocalUnbounded = isUnbounded ? 1 : 0;
    const nextUnbounded = state.baseUnbounded + nextLocalUnbounded;
    const nextSegHasAlt = isAlt;
    const segContrib = nextSegHasAlt ? nextLocalFanout : 1;
    if (
      (state.baseFanout > 1 && nextFanout > maxFanout) ||
      (isUnbounded && nextUnbounded > maxUnboundedChain) ||
      state.cumulativeFanout * segContrib > maxCumulativeFanout
    ) {
      return { ok: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
    }
    return {
      ok: true,
      state: {
        mask: cloneCharSet(elemMask),
        fanout: nextFanout,
        terms: 1,
        unboundedTerms: nextUnbounded,
        baseUnbounded: state.baseUnbounded,
        baseFanout: state.baseFanout,
        localFanout: nextLocalFanout,
        localUnbounded: nextLocalUnbounded,
        segmentHasAlt: nextSegHasAlt,
        cumulativeFanout: state.cumulativeFanout,
        cumulativeUnbounded: state.cumulativeUnbounded,
      },
    };
  }
  if (charSetsOverlap(elemMask, state.mask)) {
    const nextLocalFanout = state.localFanout * factor;
    const nextFanout = state.fanout * factor;
    const nextTerms = state.terms + 1;
    const nextLocalUnbounded = isUnbounded ? state.localUnbounded + 1 : state.localUnbounded;
    const nextUnbounded = isUnbounded ? state.unboundedTerms + 1 : state.unboundedTerms;
    const nextSegHasAlt = state.segmentHasAlt || isAlt;
    const segContrib =
      nextLocalUnbounded >= 2
        ? Math.max(nextLocalFanout, maxFanout)
        : nextTerms >= 2 || nextSegHasAlt
          ? nextLocalFanout
          : 1;
    const segUnbContrib = nextLocalUnbounded >= 2 ? nextLocalUnbounded : 0;
    if (
      nextFanout > maxFanout ||
      (isUnbounded && nextUnbounded > maxUnboundedChain) ||
      state.cumulativeFanout * segContrib > maxCumulativeFanout ||
      (isUnbounded && state.cumulativeUnbounded + segUnbContrib > maxUnboundedChain)
    ) {
      return { ok: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
    }
    // Preserve full accumulated segment mask so later overlapping items cannot bypass
    // earlier wide/unbounded wildcards via a narrower mandatory middle element.
    const nextMask = unionCharSet(state.mask, elemMask);
    return {
      ok: true,
      state: {
        mask: nextMask,
        fanout: nextFanout,
        terms: nextTerms,
        unboundedTerms: nextUnbounded,
        baseUnbounded: state.baseUnbounded,
        baseFanout: state.baseFanout,
        localFanout: nextLocalFanout,
        localUnbounded: nextLocalUnbounded,
        segmentHasAlt: nextSegHasAlt,
        cumulativeFanout: state.cumulativeFanout,
        cumulativeUnbounded: state.cumulativeUnbounded,
      },
    };
  }
  if (!nullable) {
    // Mandatory disjoint variable element commits prior segment and starts a fresh local segment.
    const nextCumFanout = state.cumulativeFanout * segmentFanoutContribution(state, maxFanout);
    const nextCumUnbounded = state.cumulativeUnbounded + segmentUnboundedContribution(state, true);
    const nextLocalFanout = factor;
    const nextFanout = state.baseFanout * factor;
    const nextLocalUnbounded = isUnbounded ? 1 : 0;
    const nextUnbounded = state.baseUnbounded + nextLocalUnbounded;
    const nextSegHasAlt = isAlt;
    const segContrib = nextSegHasAlt ? nextLocalFanout : 1;
    if (
      (state.baseFanout > 1 && nextFanout > maxFanout) ||
      (isUnbounded && nextUnbounded > maxUnboundedChain) ||
      nextCumFanout * segContrib > maxCumulativeFanout ||
      nextCumUnbounded > maxUnboundedChain
    ) {
      return { ok: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
    }
    return {
      ok: true,
      state: {
        mask: cloneCharSet(elemMask),
        fanout: nextFanout,
        terms: 1,
        unboundedTerms: nextUnbounded,
        baseUnbounded: state.baseUnbounded,
        baseFanout: state.baseFanout,
        localFanout: nextLocalFanout,
        localUnbounded: nextLocalUnbounded,
        segmentHasAlt: nextSegHasAlt,
        cumulativeFanout: nextCumFanout,
        cumulativeUnbounded: nextCumUnbounded,
      },
    };
  }
  // Disjoint nullable element (e.g. b? after a?) unions into mask so later a? still collides,
  // while keeping purely disjoint a?b?c?...z? safe (terms stays 1).
  // When isAlt is true, internal alternation ambiguity multiplies into the segment fanout.
  const nextLocalFanout = isAlt
    ? state.localFanout * factor
    : Math.max(state.localFanout, factor);
  const nextFanout = isAlt
    ? state.fanout * factor
    : Math.max(state.fanout, state.baseFanout * factor);
  const nextLocalUnbounded = isUnbounded
    ? isAlt
      ? state.localUnbounded + 1
      : Math.max(state.localUnbounded, 1)
    : state.localUnbounded;
  const nextUnbounded = isUnbounded
    ? isAlt
      ? state.unboundedTerms + 1
      : Math.max(state.unboundedTerms, state.baseUnbounded + 1)
    : state.unboundedTerms;
  const nextTerms = isAlt ? state.terms + 1 : Math.max(state.terms, 1);
  const nextSegHasAlt = state.segmentHasAlt || isAlt;
  const segContrib =
    nextLocalUnbounded >= 2
      ? Math.max(nextLocalFanout, maxFanout)
      : nextTerms >= 2 || nextSegHasAlt
        ? nextLocalFanout
        : 1;
  const segUnbContrib = nextLocalUnbounded >= 2 ? nextLocalUnbounded : 0;
  if (
    (state.baseFanout > 1 && nextFanout > maxFanout) ||
    (isUnbounded && nextUnbounded > maxUnboundedChain) ||
    state.cumulativeFanout * segContrib > maxCumulativeFanout ||
    (isUnbounded && state.cumulativeUnbounded + segUnbContrib > maxUnboundedChain)
  ) {
    return { ok: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
  }
  return {
    ok: true,
    state: {
      mask: unionCharSet(state.mask, elemMask),
      fanout: nextFanout,
      terms: nextTerms,
      unboundedTerms: nextUnbounded,
      baseUnbounded: state.baseUnbounded,
      baseFanout: state.baseFanout,
      localFanout: nextLocalFanout,
      localUnbounded: nextLocalUnbounded,
      segmentHasAlt: nextSegHasAlt,
      cumulativeFanout: state.cumulativeFanout,
      cumulativeUnbounded: state.cumulativeUnbounded,
    },
  };
}

function createBranchTracker(): BranchTracker {
  return {
    itemCount: 0,
    allCharSet: emptyCharSet(),
    prevBeforeLastCharSet: emptyCharSet(),
    firstIsSingleMandatory: false,
    firstCharSet: emptyCharSet(),
    restAfterFirstCharSet: emptyCharSet(),
    lastIsSingleMandatory: false,
    lastCharSet: emptyCharSet(),
    canBeEmpty: true,
    firstChars: emptyCharSet(),
    prefixStillNullable: true,
    mandatoryAtomCharSets: [],
    minLen: 0,
    maxLen: 0,
    fixedPos0: null,
    fixedPos1: null,
    item0MaxLen: 0,
    item0MinLen: 0,
    item0CharSet: null,
    item1MaxLen: 0,
    item1MinLen: 0,
    item1CharSet: null,
    cumulativeSegmentAmb: 1,
    maxSegmentUnbounded: 0,
    segTerms: 0,
    segFactorProd: 1,
    segMaxTermFactor: 1,
    segMask: emptyCharSet(),
    segUnbounded: 0,
    segHasNonDisjointAlt: false,
    segItemCount: 0,
    segSoloIsAlt: false,
    segSoloStrictFactor: 1,
    segSoloSegFactor: 1,
    segSoloAltChildAmb: 1,
  };
}

function computeOpenSegAmb(s: BranchSummary): number {
  if (s.openSegItemCount === 0) return 1;
  if (s.openSegItemCount === 1 && s.openSegSoloIsAlt && s.openSegSoloSegFactor > 1) {
    return s.openSegSoloSegFactor;
  }
  if (s.openSegHasNonDisjointAlt) {
    return Math.max(2, Math.floor(s.openSegFactorProd / Math.max(1, s.openSegMaxTermFactor)));
  }
  if (s.openSegTerms >= 2) {
    return Math.max(1, Math.floor(s.openSegFactorProd / Math.max(1, s.openSegMaxTermFactor)));
  }
  return 1;
}

function computeSegmentFlushAmb(bt: BranchTracker): number {
  if (bt.segItemCount === 0) return 1;
  if (bt.segItemCount === 1 && bt.segSoloIsAlt && bt.segSoloSegFactor > 1) {
    return bt.segSoloSegFactor;
  }
  if (bt.segHasNonDisjointAlt) {
    return Math.max(2, Math.floor(bt.segFactorProd / Math.max(1, bt.segMaxTermFactor)));
  }
  if (bt.segTerms >= 2) {
    return Math.max(1, Math.floor(bt.segFactorProd / Math.max(1, bt.segMaxTermFactor)));
  }
  return 1;
}

function flushBranchSegment(bt: BranchTracker): void {
  bt.cumulativeSegmentAmb *= computeSegmentFlushAmb(bt);
  if (bt.segUnbounded > bt.maxSegmentUnbounded) {
    bt.maxSegmentUnbounded = bt.segUnbounded;
  }
  bt.segTerms = 0;
  bt.segFactorProd = 1;
  bt.segMaxTermFactor = 1;
  bt.segMask = emptyCharSet();
  bt.segUnbounded = 0;
  bt.segHasNonDisjointAlt = false;
  bt.segItemCount = 0;
  bt.segSoloIsAlt = false;
  bt.segSoloStrictFactor = 1;
  bt.segSoloSegFactor = 1;
  bt.segSoloAltChildAmb = 1;
}

function recordBranchMetadata(
  bt: BranchTracker,
  itemCharSet: CharSet,
  itemFirstChars: CharSet,
  isSingleMandatory: boolean,
  minLen: number,
  maxLen: number,
  nullable: boolean,
  singleCharPosCS: CharSet | null,
  extraMandatoryAtoms: CharSet[] | null,
): void {
  if (bt.itemCount === 0) {
    bt.firstIsSingleMandatory = isSingleMandatory;
    bt.firstCharSet = cloneCharSet(itemCharSet);
    bt.item0MinLen = minLen;
    bt.item0MaxLen = maxLen;
    bt.item0CharSet = singleCharPosCS ? cloneCharSet(singleCharPosCS) : null;
  } else {
    bt.restAfterFirstCharSet = unionCharSet(bt.restAfterFirstCharSet, itemCharSet);
    if (bt.itemCount === 1) {
      bt.item1MinLen = minLen;
      bt.item1MaxLen = maxLen;
      bt.item1CharSet = singleCharPosCS ? cloneCharSet(singleCharPosCS) : null;
    }
  }
  bt.prevBeforeLastCharSet = cloneCharSet(bt.allCharSet);
  bt.allCharSet = unionCharSet(bt.allCharSet, itemCharSet);
  bt.lastIsSingleMandatory = isSingleMandatory;
  bt.lastCharSet = cloneCharSet(itemCharSet);
  bt.itemCount++;

  bt.minLen = bt.minLen === Infinity || minLen === Infinity ? Infinity : bt.minLen + minLen;
  bt.maxLen = bt.maxLen === Infinity || maxLen === Infinity ? Infinity : bt.maxLen + maxLen;
  if (!nullable && minLen >= 1) {
    bt.canBeEmpty = false;
  }
  if (bt.prefixStillNullable) {
    bt.firstChars = unionCharSet(bt.firstChars, itemFirstChars);
    if (!nullable && minLen >= 1) {
      bt.prefixStillNullable = false;
    }
  }
  if (extraMandatoryAtoms) {
    for (const cs of extraMandatoryAtoms) {
      bt.mandatoryAtomCharSets.push(cs);
    }
  } else if (!nullable && minLen >= 1) {
    bt.mandatoryAtomCharSets.push(cloneCharSet(itemCharSet));
  }
}

function recordBranchConsumingItem(
  bt: BranchTracker,
  opts: {
    charSet: CharSet;
    firstChars: CharSet;
    isSingleMandatory: boolean;
    minLen: number;
    maxLen: number;
    strictFactor: number;
    segFactor: number;
    nullable: boolean;
    isUnbounded: boolean;
    isAlternation: boolean;
    childCumAmb: number;
    childMaxSegUnbounded: number;
    singleCharPosCS: CharSet | null;
    extraMandatoryAtoms?: CharSet[] | null;
  },
): void {
  recordBranchMetadata(
    bt,
    opts.charSet,
    opts.firstChars,
    opts.isSingleMandatory,
    opts.minLen,
    opts.maxLen,
    opts.nullable,
    opts.singleCharPosCS,
    opts.extraMandatoryAtoms ?? null,
  );

  if (opts.childMaxSegUnbounded > bt.maxSegmentUnbounded) {
    bt.maxSegmentUnbounded = opts.childMaxSegUnbounded;
  }

  const effUnbounded = opts.isUnbounded ? 1 : 0;
  const effStrictFactor = opts.strictFactor;

  if (effStrictFactor <= 1 && !opts.isAlternation && opts.childCumAmb <= 1) {
    // Fixed literal / exact-count item
    if (!opts.nullable && bt.segItemCount > 0 && !charSetsOverlap(opts.charSet, bt.segMask)) {
      flushBranchSegment(bt);
    } else if (bt.segItemCount > 0 && charSetsOverlap(opts.charSet, bt.segMask)) {
      bt.segMask = unionCharSet(bt.segMask, opts.charSet);
    }
    return;
  }

  if (bt.segItemCount === 0) {
    bt.segItemCount = 1;
    bt.segTerms = effStrictFactor > 1 ? 1 : 0;
    bt.segFactorProd = Math.max(1, effStrictFactor);
    bt.segMaxTermFactor = Math.max(1, effStrictFactor);
    bt.segMask = cloneCharSet(opts.charSet);
    bt.segUnbounded = effUnbounded;
    bt.segHasNonDisjointAlt = opts.isAlternation && opts.segFactor > 1;
    bt.segSoloIsAlt = opts.isAlternation;
    bt.segSoloStrictFactor = opts.strictFactor;
    bt.segSoloSegFactor = opts.segFactor;
    bt.segSoloAltChildAmb = opts.childCumAmb;
    if (opts.childCumAmb > 1) {
      bt.cumulativeSegmentAmb *= opts.childCumAmb;
    }
    return;
  }

  if (charSetsOverlap(opts.charSet, bt.segMask)) {
    bt.segItemCount++;
    bt.segSoloIsAlt = false;
    bt.segSoloAltChildAmb = 1;
    if (effStrictFactor > 1) {
      bt.segTerms++;
      bt.segFactorProd *= effStrictFactor;
      if (effStrictFactor > bt.segMaxTermFactor) {
        bt.segMaxTermFactor = effStrictFactor;
      }
    }
    bt.segUnbounded += effUnbounded;
    if (opts.isAlternation && opts.segFactor > 1) {
      bt.segHasNonDisjointAlt = true;
    }
    if (opts.childCumAmb > 1) {
      bt.cumulativeSegmentAmb *= opts.childCumAmb;
    }
    bt.segMask = unionCharSet(bt.segMask, opts.charSet);
    return;
  }

  if (!opts.nullable) {
    flushBranchSegment(bt);
    bt.segItemCount = 1;
    bt.segTerms = effStrictFactor > 1 ? 1 : 0;
    bt.segFactorProd = Math.max(1, effStrictFactor);
    bt.segMaxTermFactor = Math.max(1, effStrictFactor);
    bt.segMask = cloneCharSet(opts.charSet);
    bt.segUnbounded = effUnbounded;
    bt.segHasNonDisjointAlt = opts.isAlternation && opts.segFactor > 1;
    bt.segSoloIsAlt = opts.isAlternation;
    bt.segSoloStrictFactor = opts.strictFactor;
    bt.segSoloSegFactor = opts.segFactor;
    bt.segSoloAltChildAmb = opts.childCumAmb;
    if (opts.childCumAmb > 1) {
      bt.cumulativeSegmentAmb *= opts.childCumAmb;
    }
    return;
  }

  // Disjoint nullable element merges into segMask (so subsequent overlapping items collide)
  const prevAmb = computeSegmentFlushAmb(bt);
  const itemInternalAmb = opts.isAlternation && opts.segFactor > 1 ? opts.segFactor : 1;
  const combinedAmb = prevAmb * itemInternalAmb;
  bt.segItemCount++;
  bt.segSoloIsAlt = false;
  bt.segSoloAltChildAmb = 1;
  bt.segMask = unionCharSet(bt.segMask, opts.charSet);
  bt.segMaxTermFactor = Math.max(bt.segMaxTermFactor, effStrictFactor);
  bt.segFactorProd = Math.max(bt.segFactorProd, combinedAmb * bt.segMaxTermFactor);
  bt.segTerms = Math.max(
    bt.segTerms,
    combinedAmb > 1 ? 2 : effStrictFactor > 1 ? 1 : 0,
  );
  bt.segUnbounded = Math.max(bt.segUnbounded, effUnbounded);
  if (opts.isAlternation && opts.segFactor > 1) {
    bt.segHasNonDisjointAlt = true;
  }
  if (opts.childCumAmb > 1) {
    bt.cumulativeSegmentAmb *= opts.childCumAmb;
  }
}

function recordBranchTransparentGroup(bt: BranchTracker, child: BranchSummary): void {
  if (child.itemCount === 0) return;

  recordBranchMetadata(
    bt,
    child.allCharSet,
    child.firstChars,
    false,
    child.minLen,
    child.maxLen,
    child.canBeEmpty,
    null,
    child.mandatoryAtomCharSets,
  );

  if (child.maxSegmentUnbounded > bt.maxSegmentUnbounded) {
    bt.maxSegmentUnbounded = child.maxSegmentUnbounded;
  }
  if (child.flushedSegmentAmb > 1) {
    bt.cumulativeSegmentAmb *= child.flushedSegmentAmb;
  }

  if (child.openSegTerms === 0 && child.openSegItemCount === 0) {
    if (!child.canBeEmpty && bt.segItemCount > 0 && !charSetsOverlap(child.allCharSet, bt.segMask)) {
      flushBranchSegment(bt);
    } else if (bt.segItemCount > 0 && charSetsOverlap(child.allCharSet, bt.segMask)) {
      bt.segMask = unionCharSet(bt.segMask, child.allCharSet);
    }
    return;
  }

  if (bt.segItemCount === 0) {
    bt.segItemCount = child.openSegItemCount;
    bt.segTerms = child.openSegTerms;
    bt.segFactorProd = child.openSegFactorProd;
    bt.segMaxTermFactor = child.openSegMaxTermFactor;
    bt.segMask = cloneCharSet(child.openSegMask);
    bt.segUnbounded = child.openSegUnbounded;
    bt.segHasNonDisjointAlt = child.openSegHasNonDisjointAlt;
    bt.segSoloIsAlt = child.openSegSoloIsAlt;
    bt.segSoloStrictFactor = child.openSegSoloStrictFactor;
    bt.segSoloSegFactor = child.openSegSoloSegFactor;
    bt.segSoloAltChildAmb = child.openSegSoloAltChildAmb;
    return;
  }

  if (charSetsOverlap(child.openSegMask, bt.segMask)) {
    bt.segItemCount += child.openSegItemCount;
    bt.segSoloIsAlt = false;
    bt.segSoloAltChildAmb = 1;
    bt.segTerms += child.openSegTerms;
    bt.segFactorProd *= child.openSegFactorProd;
    if (child.openSegMaxTermFactor > bt.segMaxTermFactor) {
      bt.segMaxTermFactor = child.openSegMaxTermFactor;
    }
    bt.segUnbounded += child.openSegUnbounded;
    if (child.openSegHasNonDisjointAlt) {
      bt.segHasNonDisjointAlt = true;
    }
    bt.segMask = unionCharSet(bt.segMask, child.openSegMask);
    return;
  }

  if (!child.canBeEmpty) {
    flushBranchSegment(bt);
    bt.segItemCount = child.openSegItemCount;
    bt.segTerms = child.openSegTerms;
    bt.segFactorProd = child.openSegFactorProd;
    bt.segMaxTermFactor = child.openSegMaxTermFactor;
    bt.segMask = cloneCharSet(child.openSegMask);
    bt.segUnbounded = child.openSegUnbounded;
    bt.segHasNonDisjointAlt = child.openSegHasNonDisjointAlt;
    bt.segSoloIsAlt = child.openSegSoloIsAlt;
    bt.segSoloStrictFactor = child.openSegSoloStrictFactor;
    bt.segSoloSegFactor = child.openSegSoloSegFactor;
    bt.segSoloAltChildAmb = child.openSegSoloAltChildAmb;
    return;
  }

  const prevAmb = computeSegmentFlushAmb(bt);
  const childOpenAmb = computeOpenSegAmb(child);
  const combinedAmb = prevAmb * childOpenAmb;
  bt.segItemCount += child.openSegItemCount;
  bt.segSoloIsAlt = false;
  bt.segSoloAltChildAmb = 1;
  bt.segMask = unionCharSet(bt.segMask, child.openSegMask);
  bt.segMaxTermFactor = Math.max(bt.segMaxTermFactor, child.openSegMaxTermFactor);
  bt.segFactorProd = Math.max(bt.segFactorProd, combinedAmb * bt.segMaxTermFactor);
  bt.segTerms = Math.max(
    bt.segTerms,
    combinedAmb > 1 ? 2 : child.openSegTerms,
  );
  bt.segUnbounded = Math.max(bt.segUnbounded, child.openSegUnbounded);
  if (child.openSegHasNonDisjointAlt) {
    bt.segHasNonDisjointAlt = true;
  }
}

function finalizeBranchSummary(bt: BranchTracker): BranchSummary {
  const flushAmb = computeSegmentFlushAmb(bt);
  const fixedPos0 =
    bt.item0MinLen === 1 && bt.item0MaxLen === 1 && bt.item0CharSet ? bt.item0CharSet : null;
  const fixedPos1 =
    fixedPos0 !== null && bt.item1MinLen === 1 && bt.item1MaxLen === 1 && bt.item1CharSet
      ? bt.item1CharSet
      : null;
  const fullLenPos0 =
    Number.isFinite(bt.maxLen) && bt.maxLen >= 1 && bt.item0MaxLen === 1 && bt.item0CharSet
      ? bt.item0CharSet
      : null;

  return {
    itemCount: bt.itemCount,
    allCharSet: bt.allCharSet,
    prevBeforeLastCharSet: bt.prevBeforeLastCharSet,
    firstIsSingleMandatory: bt.firstIsSingleMandatory,
    firstCharSet: bt.firstCharSet,
    restAfterFirstCharSet: bt.restAfterFirstCharSet,
    lastIsSingleMandatory: bt.lastIsSingleMandatory,
    lastCharSet: bt.lastCharSet,
    canBeEmpty: bt.canBeEmpty,
    firstChars: bt.firstChars,
    mandatoryAtomCharSets: bt.mandatoryAtomCharSets,
    minLen: bt.minLen,
    maxLen: bt.maxLen,
    fixedPos0,
    fixedPos1,
    fullLenPos0,
    cumulativeSegmentAmb: bt.cumulativeSegmentAmb * flushAmb,
    flushedSegmentAmb: bt.cumulativeSegmentAmb,
    maxSegmentUnbounded: Math.max(bt.maxSegmentUnbounded, bt.segUnbounded),
    openSegTerms: bt.segTerms,
    openSegFactorProd: bt.segFactorProd,
    openSegMaxTermFactor: bt.segMaxTermFactor,
    openSegMask: bt.segMask,
    openSegUnbounded: bt.segUnbounded,
    openSegHasNonDisjointAlt: bt.segHasNonDisjointAlt,
    openSegItemCount: bt.segItemCount,
    openSegSoloIsAlt: bt.segSoloIsAlt,
    openSegSoloStrictFactor: bt.segSoloStrictFactor,
    openSegSoloSegFactor: bt.segSoloSegFactor,
    openSegSoloAltChildAmb: bt.segSoloAltChildAmb,
  };
}

function branchesDisjointStrictly(b1: BranchSummary, b2: BranchSummary): boolean {
  if (b1.canBeEmpty || b2.canBeEmpty) return false;
  if (!charSetsOverlap(b1.firstChars, b2.firstChars)) return true;
  if (
    b1.fixedPos0 &&
    b2.fixedPos0 &&
    (!charSetsOverlap(b1.fixedPos0, b2.fixedPos0) ||
      (b1.fixedPos1 && b2.fixedPos1 && !charSetsOverlap(b1.fixedPos1, b2.fixedPos1)))
  ) {
    return true;
  }
  return false;
}

function branchesDisjointOnSegment(b1: BranchSummary, b2: BranchSummary): boolean {
  if (branchesDisjointStrictly(b1, b2)) return true;
  if (b1.canBeEmpty && b2.canBeEmpty) return false;
  if (b1.maxLen < b2.minLen || b2.maxLen < b1.minLen) return true;
  for (const m of b1.mandatoryAtomCharSets) {
    if (!charSetsOverlap(m, b2.allCharSet)) return true;
  }
  for (const m of b2.mandatoryAtomCharSets) {
    if (!charSetsOverlap(m, b1.allCharSet)) return true;
  }
  if (
    b1.minLen === b1.maxLen &&
    b1.maxLen === b2.maxLen &&
    b1.fixedPos0 &&
    b2.fullLenPos0 &&
    !charSetsOverlap(b1.fixedPos0, b2.fullLenPos0)
  ) {
    return true;
  }
  if (
    b2.minLen === b2.maxLen &&
    b2.maxLen === b1.maxLen &&
    b2.fixedPos0 &&
    b1.fullLenPos0 &&
    !charSetsOverlap(b2.fixedPos0, b1.fullLenPos0)
  ) {
    return true;
  }
  return false;
}

/**
 * Deterministic single-pass structural ReDoS safety validator (zero regex-on-regex).
 */
export function isRegexSafe(
  pattern: string,
  flags = "",
  opts?: RegexSafetyOptions,
): RegexSafetyResult {
  const maxLength = opts?.maxLength ?? DEFAULT_MAX_LENGTH;
  const maxGroupDepth = opts?.maxGroupDepth ?? DEFAULT_MAX_GROUP_DEPTH;
  const maxRepeatBound = opts?.maxRepeatBound ?? DEFAULT_MAX_REPEAT_BOUND;
  const maxBacktrackFanout = opts?.maxBacktrackFanout ?? DEFAULT_MAX_BACKTRACK_FANOUT;
  const maxUnboundedChain = opts?.maxUnboundedChain ?? DEFAULT_MAX_UNBOUNDED_CHAIN;
  const maxCumulativeFanout =
    maxBacktrackFanout * maxBacktrackFanout * DEFAULT_MAX_CUMULATIVE_FANOUT_MULTIPLIER;

  if (typeof pattern !== "string" || pattern.length === 0) {
    return { safe: false, reason: "EMPTY_OR_INVALID_PATTERN" };
  }
  if (pattern.length > maxLength) {
    return { safe: false, reason: "PATTERN_EXCEEDS_MAX_LENGTH" };
  }
  if (typeof flags !== "string") {
    return { safe: false, reason: "INVALID_FLAGS" };
  }

  const seenFlags = new Set<string>();
  for (let i = 0; i < flags.length; i++) {
    const f = flags[i]!;
    if (!ALLOWED_FLAGS.has(f) || seenFlags.has(f)) {
      return { safe: false, reason: `UNSUPPORTED_OR_DUPLICATE_FLAG:${f}` };
    }
    seenFlags.add(f);
  }

  const normalizedFlags = [...seenFlags].filter((f) => f !== "g").join("");
  try {
    new RegExp(pattern, normalizedFlags);
  } catch (err) {
    return {
      safe: false,
      reason: `INVALID_REGEX_SYNTAX:${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const baseIgnoreCase = seenFlags.has("i");
  const baseDotAll = seenFlags.has("s");
  const baseMultiline = seenFlags.has("m");

  const groupStack: GroupFrame[] = [];
  let trailingUnboundedMask: CharSet = emptyCharSet();
  let chain: ChainState = emptyChainState();
  let eofPreChain: ChainState | null = null;

  let topHasAlternation = false;
  let topBranchPeakUnbounded = 0;
  let topBranchPeakFanout = 1;
  let topBranchHasLocalUnbounded = false;
  let topBranchHasLocalFanout = false;
  let totalAltUnboundedCost = 0;
  let totalAltExcessFanout = 0;
  let totalLookaroundUnboundedCost = 0;
  const maxAltUnboundedCost = maxUnboundedChain * 5;
  const maxAltExcessFanout = maxBacktrackFanout * 16;

  const currentChainCumFanout = (cs: ChainState): number =>
    Math.max(cs.fanout, cs.cumulativeFanout * segmentFanoutContribution(cs, maxBacktrackFanout));

  const currentChainTotalUnbounded = (cs: ChainState): number =>
    Math.max(cs.unboundedTerms, cs.cumulativeUnbounded + segmentUnboundedContribution(cs));

  const recordBranchProgress = (
    uPeak: number,
    fPeak: number,
    hasLocalUnbounded: boolean,
    hasLocalFanout: boolean,
  ): void => {
    if (groupStack.length > 0) {
      const top = groupStack[groupStack.length - 1]!;
      if (uPeak > top.branchPeakUnbounded) top.branchPeakUnbounded = uPeak;
      if (fPeak > top.branchPeakFanout) top.branchPeakFanout = fPeak;
      if (hasLocalUnbounded) top.branchHasLocalUnbounded = true;
      if (hasLocalFanout) top.branchHasLocalFanout = true;
    } else {
      if (uPeak > topBranchPeakUnbounded) topBranchPeakUnbounded = uPeak;
      if (fPeak > topBranchPeakFanout) topBranchPeakFanout = fPeak;
      if (hasLocalUnbounded) topBranchHasLocalUnbounded = true;
      if (hasLocalFanout) topBranchHasLocalFanout = true;
    }
  };

  const chargeAltBranch = (
    uPeak: number,
    fPeak: number,
    hasLocalUnbounded: boolean,
    hasLocalFanout: boolean,
  ): string | null => {
    if (hasLocalUnbounded) {
      const u = Math.max(1, uPeak);
      const weight = u <= 1 ? 1 : u * u;
      totalAltUnboundedCost += weight;
      if (totalAltUnboundedCost > maxAltUnboundedCost) {
        return "ALTERNATION_COMPLEXITY_EXCEEDED";
      }
    }
    if (hasLocalFanout) {
      const excess = Math.max(0, fPeak - 1);
      totalAltExcessFanout += excess;
      if (totalAltExcessFanout > maxAltExcessFanout) {
        return "ALTERNATION_COMPLEXITY_EXCEEDED";
      }
    }
    return null;
  };

  const currentIgnoreCase = (): boolean =>
    groupStack.length > 0 ? groupStack[groupStack.length - 1]!.ignoreCase : baseIgnoreCase;
  const currentDotAll = (): boolean =>
    groupStack.length > 0 ? groupStack[groupStack.length - 1]!.dotAll : baseDotAll;
  const currentMultiline = (): boolean =>
    groupStack.length > 0 ? groupStack[groupStack.length - 1]!.multiline : baseMultiline;

  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i]!;

    if (ch === "(") {
      const depth = groupStack.length + 1;
      if (depth > maxGroupDepth) {
        return { safe: false, reason: "GROUP_DEPTH_EXCEEDED" };
      }

      let isLookaround = false;
      let groupIgnoreCase = currentIgnoreCase();
      let groupDotAll = currentDotAll();
      let groupMultiline = currentMultiline();
      let nextIdx = i + 1;

      if (pattern[i + 1] === "?") {
        const third = pattern[i + 2];
        if (third === ":") {
          nextIdx = i + 3;
        } else if (third === "=" || third === "!") {
          isLookaround = true;
          nextIdx = i + 3;
        } else if (third === "<" && (pattern[i + 3] === "=" || pattern[i + 3] === "!")) {
          isLookaround = true;
          nextIdx = i + 4;
        } else if (third === "<") {
          const closeAngle = pattern.indexOf(">", i + 3);
          if (closeAngle > i + 3) {
            nextIdx = closeAngle + 1;
          }
        } else {
          // ES2025 modifier groups: (?ims:...) / (?i-s:...)
          let j = i + 2;
          let seenDash = false;
          let validMod = false;
          let tempIgnore = groupIgnoreCase;
          let tempDotAll = groupDotAll;
          let tempMultiline = groupMultiline;
          while (j < pattern.length) {
            const mc = pattern[j]!;
            if (mc === "-" && !seenDash) {
              seenDash = true;
              j++;
            } else if (mc === "i" || mc === "m" || mc === "s") {
              validMod = true;
              if (mc === "i") tempIgnore = !seenDash;
              if (mc === "m") tempMultiline = !seenDash;
              if (mc === "s") tempDotAll = !seenDash;
              j++;
            } else {
              break;
            }
          }
          if (validMod && pattern[j] === ":") {
            groupIgnoreCase = tempIgnore;
            groupDotAll = tempDotAll;
            groupMultiline = tempMultiline;
            nextIdx = j + 1;
          }
        }
      }

      const effUnbounded = eofPreChain
        ? Math.max(chain.unboundedTerms, eofPreChain.unboundedTerms)
        : chain.unboundedTerms;
      const effFanout = eofPreChain
        ? Math.max(chain.fanout, eofPreChain.fanout)
        : chain.fanout;
      const effCumUnbounded = eofPreChain
        ? Math.max(chain.cumulativeUnbounded, eofPreChain.cumulativeUnbounded)
        : chain.cumulativeUnbounded;
      const effCumFanout = eofPreChain
        ? Math.max(chain.cumulativeFanout, eofPreChain.cumulativeFanout)
        : chain.cumulativeFanout;

      groupStack.push({
        hasAlternation: false,
        hasInnerQuantifier: false,
        hasInnerLookaroundQuantifier: false,
        depth,
        isLookaround,
        ignoreCase: groupIgnoreCase,
        dotAll: groupDotAll,
        multiline: groupMultiline,
        entryTrailing: cloneCharSet(trailingUnboundedMask),
        branchEndTrailing: [],
        groupCharSet: emptyCharSet(),
        entryChain: cloneChainState(chain),
        branchEndChains: [],
        entryEofPreChain: eofPreChain ? cloneChainState(eofPreChain) : null,
        branchEndEofPreChains: [],
        directBranchCount: 1,
        currentBranchCharSet: emptyCharSet(),
        branchCharSets: [],
        currentBranchCanBeEmpty: true,
        branchCanBeEmpty: [],
        entryBaseUnbounded: effUnbounded,
        entryBaseFanout: effFanout,
        entryCumFanout: effCumFanout,
        branchPeakUnbounded: effUnbounded,
        branchPeakFanout: effFanout,
        branchHasLocalUnbounded: false,
        branchHasLocalFanout: false,
        maxBranchPeakUnbounded: 0,
        maxBranchPeakFanout: 1,
        anyBranchHasLocalUnbounded: false,
        anyBranchHasLocalFanout: false,
        currentBranchTracker: createBranchTracker(),
        branchTrackers: [],
      });
      if (isLookaround) {
        trailingUnboundedMask = emptyCharSet();
        chain = emptyChainState(effUnbounded, effFanout, effCumUnbounded, effCumFanout);
        eofPreChain = null;
      }
      i = nextIdx;
      continue;
    }

    if (ch === "|") {
      if (groupStack.length > 0) {
        const top = groupStack[groupStack.length - 1]!;
        const relBranchFPeak = Math.max(
          top.branchHasLocalFanout ? 2 : 1,
          Math.ceil(top.branchPeakFanout / Math.max(1, top.entryCumFanout)),
        );
        const altErr = chargeAltBranch(
          top.branchPeakUnbounded,
          relBranchFPeak,
          top.branchHasLocalUnbounded,
          top.branchHasLocalFanout,
        );
        if (altErr) {
          return { safe: false, reason: altErr };
        }
        if (top.branchPeakUnbounded > top.maxBranchPeakUnbounded) {
          top.maxBranchPeakUnbounded = top.branchPeakUnbounded;
        }
        if (top.branchPeakFanout > top.maxBranchPeakFanout) {
          top.maxBranchPeakFanout = top.branchPeakFanout;
        }
        if (top.branchHasLocalUnbounded) top.anyBranchHasLocalUnbounded = true;
        if (top.branchHasLocalFanout) top.anyBranchHasLocalFanout = true;
        top.branchPeakUnbounded = top.entryBaseUnbounded;
        top.branchPeakFanout = top.entryBaseFanout;
        top.branchHasLocalUnbounded = false;
        top.branchHasLocalFanout = false;

        top.hasAlternation = true;
        top.directBranchCount++;
        top.branchEndTrailing.push(trailingUnboundedMask);
        top.branchEndChains.push(chain);
        top.branchEndEofPreChains.push(eofPreChain);
        top.branchCharSets.push(top.currentBranchCharSet);
        top.branchCanBeEmpty.push(top.currentBranchCanBeEmpty);
        top.branchTrackers.push(top.currentBranchTracker);
        top.currentBranchCharSet = emptyCharSet();
        top.currentBranchCanBeEmpty = true;
        top.currentBranchTracker = createBranchTracker();
        trailingUnboundedMask = top.isLookaround ? emptyCharSet() : cloneCharSet(top.entryTrailing);
        if (top.isLookaround) {
          const effUnbounded = top.entryEofPreChain
            ? Math.max(top.entryChain.unboundedTerms, top.entryEofPreChain.unboundedTerms)
            : top.entryChain.unboundedTerms;
          const effFanout = top.entryEofPreChain
            ? Math.max(top.entryChain.fanout, top.entryEofPreChain.fanout)
            : top.entryChain.fanout;
          const effCumUnbounded = top.entryEofPreChain
            ? Math.max(top.entryChain.cumulativeUnbounded, top.entryEofPreChain.cumulativeUnbounded)
            : top.entryChain.cumulativeUnbounded;
          const effCumFanout = top.entryEofPreChain
            ? Math.max(top.entryChain.cumulativeFanout, top.entryEofPreChain.cumulativeFanout)
            : top.entryChain.cumulativeFanout;
          chain = emptyChainState(effUnbounded, effFanout, effCumUnbounded, effCumFanout);
          eofPreChain = null;
        } else {
          chain = cloneChainState(top.entryChain);
          eofPreChain = top.entryEofPreChain ? cloneChainState(top.entryEofPreChain) : null;
        }
      } else {
        topHasAlternation = true;
        const altErr = chargeAltBranch(
          topBranchPeakUnbounded,
          topBranchPeakFanout,
          topBranchHasLocalUnbounded,
          topBranchHasLocalFanout,
        );
        if (altErr) {
          return { safe: false, reason: altErr };
        }
        topBranchPeakUnbounded = 0;
        topBranchPeakFanout = 1;
        topBranchHasLocalUnbounded = false;
        topBranchHasLocalFanout = false;

        trailingUnboundedMask = emptyCharSet();
        chain = emptyChainState();
        eofPreChain = null;
      }
      i++;
      continue;
    }

    if (ch === ")") {
      const frame = groupStack.pop();
      if (!frame) {
        return { safe: false, reason: "UNMATCHED_CLOSE_PAREN" };
      }

      if (frame.hasAlternation) {
        const relBranchFPeak = Math.max(
          frame.branchHasLocalFanout ? 2 : 1,
          Math.ceil(frame.branchPeakFanout / Math.max(1, frame.entryCumFanout)),
        );
        const altErr = chargeAltBranch(
          frame.branchPeakUnbounded,
          relBranchFPeak,
          frame.branchHasLocalUnbounded,
          frame.branchHasLocalFanout,
        );
        if (altErr) {
          return { safe: false, reason: altErr };
        }
      }
      if (frame.branchPeakUnbounded > frame.maxBranchPeakUnbounded) {
        frame.maxBranchPeakUnbounded = frame.branchPeakUnbounded;
      }
      if (frame.branchPeakFanout > frame.maxBranchPeakFanout) {
        frame.maxBranchPeakFanout = frame.branchPeakFanout;
      }
      if (frame.branchHasLocalUnbounded) frame.anyBranchHasLocalUnbounded = true;
      if (frame.branchHasLocalFanout) frame.anyBranchHasLocalFanout = true;

      let mergedBranchTrailing = trailingUnboundedMask;
      for (const bt of frame.branchEndTrailing) {
        mergedBranchTrailing = unionCharSet(mergedBranchTrailing, bt);
      }

      const allBranchChains = [...frame.branchEndChains, chain];
      const allBranchCharSets = [...frame.branchCharSets, frame.currentBranchCharSet];
      const allBranchCanBeEmpty = [...frame.branchCanBeEmpty, frame.currentBranchCanBeEmpty];
      const allBranchTrackers = [...frame.branchTrackers, frame.currentBranchTracker];

      const quant = parseQuantifierAt(pattern, i + 1);
      if (quant) {
        if (quant.min > maxRepeatBound || (quant.max !== Infinity && quant.max > maxRepeatBound)) {
          return { safe: false, reason: "EXCESSIVE_QUANTIFIER_BOUND" };
        }
        if (parseQuantifierAt(pattern, quant.endIndex)) {
          return { safe: false, reason: "STACKED_QUANTIFIER" };
        }
      }

      if (frame.isLookaround || (quant && quant.max === 0)) {
        if (groupStack.length > 0) {
          const parent = groupStack[groupStack.length - 1]!;
          if (
            frame.hasInnerQuantifier ||
            (quant !== null && (quant.max !== quant.min || quant.max > 1))
          ) {
            parent.hasInnerQuantifier = true;
          }
          if (
            frame.hasInnerLookaroundQuantifier ||
            (frame.isLookaround &&
              (frame.hasInnerQuantifier ||
                (quant !== null && (quant.max !== quant.min || quant.max > 1))))
          ) {
            parent.hasInnerLookaroundQuantifier = true;
          }
        }
        if (frame.isLookaround && !(quant && quant.max === 0)) {
          if (!groupStack.some((g) => g.isLookaround) && frame.anyBranchHasLocalUnbounded) {
            const laLocalU = Math.max(1, frame.maxBranchPeakUnbounded - frame.entryBaseUnbounded);
            const laWeight = laLocalU <= 1 ? 1 : laLocalU * laLocalU;
            totalLookaroundUnboundedCost += laWeight;
            if (totalLookaroundUnboundedCost > maxAltUnboundedCost) {
              return { safe: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
            }
          }
          recordBranchProgress(
            frame.maxBranchPeakUnbounded,
            frame.maxBranchPeakFanout,
            !frame.hasAlternation && frame.anyBranchHasLocalUnbounded,
            !frame.hasAlternation && frame.anyBranchHasLocalFanout,
          );
        }
        trailingUnboundedMask = frame.entryTrailing;
        chain = frame.entryChain;
        eofPreChain = frame.entryEofPreChain;
        i = quant ? quant.endIndex : i + 1;
        continue;
      }

      const allBranchSummaries = allBranchTrackers.map(finalizeBranchSummary);

      let mergedChain: ChainState = emptyChainState(
        frame.entryChain.baseUnbounded,
        frame.entryChain.baseFanout,
        frame.entryChain.cumulativeUnbounded,
        frame.entryChain.cumulativeFanout,
      );
      for (const bc of allBranchChains) {
        if (bc.terms > 0) {
          mergedChain = {
            mask: unionCharSet(mergedChain.mask, bc.mask),
            fanout: Math.max(mergedChain.fanout, bc.fanout),
            terms: Math.max(mergedChain.terms, bc.terms),
            unboundedTerms: Math.max(mergedChain.unboundedTerms, bc.unboundedTerms),
            baseUnbounded: frame.entryChain.baseUnbounded,
            baseFanout: frame.entryChain.baseFanout,
            localFanout: Math.max(mergedChain.localFanout, bc.localFanout),
            localUnbounded: Math.max(mergedChain.localUnbounded, bc.localUnbounded),
            segmentHasAlt: mergedChain.segmentHasAlt || bc.segmentHasAlt,
            cumulativeFanout: Math.max(mergedChain.cumulativeFanout, bc.cumulativeFanout),
            cumulativeUnbounded: Math.max(mergedChain.cumulativeUnbounded, bc.cumulativeUnbounded),
          };
        } else {
          mergedChain = {
            ...mergedChain,
            cumulativeFanout: Math.max(mergedChain.cumulativeFanout, bc.cumulativeFanout),
            cumulativeUnbounded: Math.max(mergedChain.cumulativeUnbounded, bc.cumulativeUnbounded),
          };
        }
      }

      let isDelimitedGroup = false;
      let isLeadingDelimited = false;
      let isTrailingDelimited = false;
      let delimCharSet: CharSet = emptyCharSet();
      let delimitedBoundedFanout = 1;
      let singleSummary: BranchSummary | null = null;

      if (quant && quant.max > 1 && (frame.hasInnerQuantifier || frame.hasAlternation)) {
        if (frame.directBranchCount === 1 && !frame.hasInnerLookaroundQuantifier) {
          const s = allBranchSummaries[0]!;
          if (s.itemCount >= 2) {
            const lead =
              s.firstIsSingleMandatory &&
              !isCharSetEmpty(s.restAfterFirstCharSet) &&
              !charSetsOverlap(s.firstCharSet, s.restAfterFirstCharSet);
            const trail =
              s.lastIsSingleMandatory &&
              !isCharSetEmpty(s.prevBeforeLastCharSet) &&
              !charSetsOverlap(s.lastCharSet, s.prevBeforeLastCharSet);
            if (lead || trail) {
              isDelimitedGroup = true;
              isLeadingDelimited = lead;
              isTrailingDelimited = trail;
              delimCharSet = trail ? s.lastCharSet : s.firstCharSet;
              singleSummary = s;
            }
          }
        }
        if (!isDelimitedGroup || !singleSummary) {
          return {
            safe: false,
            reason: frame.hasInnerQuantifier ? "NESTED_QUANTIFIER" : "QUANTIFIED_ALTERNATION",
          };
        }
        if (
          singleSummary.maxSegmentUnbounded > 1 ||
          mergedChain.unboundedTerms >= 2 ||
          mergedChain.cumulativeUnbounded >= 2
        ) {
          return { safe: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
        }
        if (quant.isUnbounded) {
          if (singleSummary.cumulativeSegmentAmb !== 1) {
            return { safe: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
          }
          delimitedBoundedFanout = 1;
        } else {
          if (singleSummary.cumulativeSegmentAmb === 1) {
            delimitedBoundedFanout = Math.max(1, quant.max - quant.min + 1);
          } else {
            if (singleSummary.maxSegmentUnbounded > 0) {
              return { safe: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
            }
            const powAmb = Math.pow(singleSummary.cumulativeSegmentAmb, quant.max);
            const rangeFactor = Math.max(1, quant.max - quant.min + 1);
            delimitedBoundedFanout = Math.max(powAmb, rangeFactor);
            if (delimitedBoundedFanout > maxBacktrackFanout) {
              return { safe: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
            }
          }
        }
      }

      const bodyCanMatchEmpty = allBranchCanBeEmpty.some(Boolean);
      const groupNullable = quant ? quant.min === 0 || bodyCanMatchEmpty : bodyCanMatchEmpty;

      const computeAltOverlapFactor = (disjointFn: (b1: BranchSummary, b2: BranchSummary) => boolean): number => {
        if (frame.directBranchCount < 2) return 1;
        let overlapCount = 0;
        for (let b1 = 0; b1 < allBranchCharSets.length; b1++) {
          for (let b2 = 0; b2 < allBranchCharSets.length; b2++) {
            if (b1 === b2) continue;
            if (
              charSetsOverlap(allBranchCharSets[b1]!, allBranchCharSets[b2]!) &&
              !disjointFn(allBranchSummaries[b1]!, allBranchSummaries[b2]!)
            ) {
              overlapCount++;
              break;
            }
          }
        }
        if (bodyCanMatchEmpty) {
          return Math.max(2, Math.min(overlapCount + 1, 4));
        }
        if (overlapCount > 0) {
          return Math.min(overlapCount, 4);
        }
        return 1;
      };

      const altFactor = computeAltOverlapFactor(branchesDisjointStrictly);
      const segAltFactor = computeAltOverlapFactor(branchesDisjointOnSegment);

      const quantFactor = !quant
        ? 1
        : quant.isUnbounded
          ? 2
          : quant.max > quant.min
            ? quant.max - quant.min + 1
            : 1;

      if (groupStack.length > 0) {
        const parent = groupStack[groupStack.length - 1]!;
        parent.groupCharSet = unionCharSet(parent.groupCharSet, frame.groupCharSet);
        parent.currentBranchCharSet = unionCharSet(parent.currentBranchCharSet, frame.groupCharSet);
        if (!groupNullable) {
          parent.currentBranchCanBeEmpty = false;
        }
        if (frame.hasInnerQuantifier || (quant && (quant.max !== quant.min || quant.max > 1))) {
          parent.hasInnerQuantifier = true;
        }
        if (frame.hasAlternation) {
          parent.hasAlternation = true;
        }
        if (frame.hasInnerLookaroundQuantifier) {
          parent.hasInnerLookaroundQuantifier = true;
        }

        if (isDelimitedGroup && quant && quant.max > 1 && singleSummary) {
          recordBranchConsumingItem(parent.currentBranchTracker, {
            charSet: frame.groupCharSet,
            firstChars: singleSummary.firstChars,
            isSingleMandatory: false,
            minLen: singleSummary.minLen * quant.min,
            maxLen:
              singleSummary.maxLen === 0
                ? 0
                : quant.isUnbounded
                  ? Infinity
                  : singleSummary.maxLen * quant.max,
            strictFactor: delimitedBoundedFanout,
            segFactor: delimitedBoundedFanout,
            nullable: groupNullable,
            isUnbounded: quant.isUnbounded,
            isAlternation: false,
            childCumAmb: 1,
            childMaxSegUnbounded: singleSummary.maxSegmentUnbounded,
            singleCharPosCS: null,
            extraMandatoryAtoms: !groupNullable ? [frame.groupCharSet] : [],
          });
        } else if (frame.directBranchCount === 1 && (!quant || (quant.min === 1 && quant.max === 1))) {
          recordBranchTransparentGroup(parent.currentBranchTracker, allBranchSummaries[0]!);
        } else {
          let groupFirstChars = emptyCharSet();
          let groupMinLen = Infinity;
          let groupMaxLen = 0;
          let childMaxCumAmb = 1;
          let childMaxSegUnbounded = 0;
          for (const bs of allBranchSummaries) {
            groupFirstChars = unionCharSet(groupFirstChars, bs.firstChars);
            if (bs.minLen < groupMinLen) groupMinLen = bs.minLen;
            if (bs.maxLen > groupMaxLen) groupMaxLen = bs.maxLen;
            if (bs.cumulativeSegmentAmb > childMaxCumAmb) childMaxCumAmb = bs.cumulativeSegmentAmb;
            if (bs.maxSegmentUnbounded > childMaxSegUnbounded) {
              childMaxSegUnbounded = bs.maxSegmentUnbounded;
            }
          }
          if (!Number.isFinite(groupMinLen)) groupMinLen = 0;
          const totalMinLen = quant ? groupMinLen * quant.min : groupMinLen;
          const totalMaxLen =
            groupMaxLen === 0
              ? 0
              : quant
                ? quant.isUnbounded
                  ? Infinity
                  : groupMaxLen * quant.max
                : groupMaxLen;
          recordBranchConsumingItem(parent.currentBranchTracker, {
            charSet: frame.groupCharSet,
            firstChars: groupFirstChars,
            isSingleMandatory: false,
            minLen: totalMinLen,
            maxLen: totalMaxLen,
            strictFactor: altFactor * quantFactor,
            segFactor: frame.directBranchCount >= 2 ? segAltFactor : quantFactor,
            nullable: groupNullable,
            isUnbounded: Boolean(quant?.isUnbounded),
            isAlternation: frame.directBranchCount >= 2,
            childCumAmb: childMaxCumAmb,
            childMaxSegUnbounded,
            singleCharPosCS: null,
          });
        }
      }

      const groupFactor = isDelimitedGroup && quant && quant.max > 1 ? delimitedBoundedFanout : altFactor * quantFactor;

      if (isDelimitedGroup && quant && quant.max > 1 && singleSummary) {
        const delimOuterFactor = quant.isUnbounded
          ? Math.max(2, delimitedBoundedFanout)
          : delimitedBoundedFanout;
        const entryHasActiveChain = frame.entryChain.terms > 0;
        const separatedByLeadingDelim =
          entryHasActiveChain &&
          isLeadingDelimited &&
          !isTrailingDelimited &&
          !charSetsOverlap(frame.entryChain.mask, delimCharSet);
        const completelyDisjointEntry =
          entryHasActiveChain &&
          !charSetsOverlap(frame.entryChain.mask, frame.groupCharSet);

        const hasTrailingUnboundedExit =
          !isTrailingDelimited && singleSummary.maxSegmentUnbounded > 0;
        const effectiveDelimFactor = hasTrailingUnboundedExit
          ? Math.max(delimOuterFactor, 2)
          : delimOuterFactor;
        const effectiveLocalUnbounded = quant.isUnbounded
          ? 1
          : hasTrailingUnboundedExit
            ? singleSummary.maxSegmentUnbounded
            : 0;
        const nextUnbounded = frame.entryChain.baseUnbounded + effectiveLocalUnbounded;
        const nextFanout = frame.entryChain.baseFanout * effectiveDelimFactor;

        if (!entryHasActiveChain || separatedByLeadingDelim || completelyDisjointEntry) {
          if (quant.min === 0 && entryHasActiveChain) {
            const entryContrib = segmentFanoutContribution(frame.entryChain, maxBacktrackFanout);
            const entryUnbContrib = segmentUnboundedContribution(frame.entryChain);
            const entryCum = frame.entryChain.cumulativeFanout;
            const entryCumUnb = frame.entryChain.cumulativeUnbounded;
            const extraCum =
              mergedChain.cumulativeFanout > entryCum
                ? Math.ceil(mergedChain.cumulativeFanout / Math.max(1, entryCum * entryContrib))
                : 1;
            const extraUnb =
              mergedChain.cumulativeUnbounded > entryCumUnb
                ? Math.max(0, mergedChain.cumulativeUnbounded - entryCumUnb - entryUnbContrib)
                : 0;
            const nextCumFanout = entryCum * extraCum * delimitedBoundedFanout;
            const nextCumUnbounded = entryCumUnb + extraUnb;
            if (
              nextCumFanout > maxCumulativeFanout ||
              nextCumUnbounded > maxUnboundedChain ||
              (frame.entryChain.baseFanout > 1 && nextFanout > maxBacktrackFanout) ||
              ((quant.isUnbounded || hasTrailingUnboundedExit) && nextUnbounded > maxUnboundedChain)
            ) {
              return { safe: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
            }
            chain = {
              mask: unionCharSet(frame.entryChain.mask, frame.groupCharSet),
              fanout: Math.max(frame.entryChain.fanout, nextFanout),
              terms: Math.max(frame.entryChain.terms, 1),
              unboundedTerms: Math.max(frame.entryChain.unboundedTerms, nextUnbounded),
              baseUnbounded: frame.entryChain.baseUnbounded,
              baseFanout: frame.entryChain.baseFanout,
              localFanout: Math.max(frame.entryChain.localFanout, effectiveDelimFactor),
              localUnbounded: Math.max(frame.entryChain.localUnbounded, effectiveLocalUnbounded),
              segmentHasAlt: frame.entryChain.segmentHasAlt,
              cumulativeFanout: nextCumFanout,
              cumulativeUnbounded: nextCumUnbounded,
            };
          } else {
            const entryContrib = entryHasActiveChain
              ? segmentFanoutContribution(frame.entryChain, maxBacktrackFanout)
              : 1;
            const entryUnbContrib = entryHasActiveChain
              ? segmentUnboundedContribution(frame.entryChain)
              : 0;
            const nextCumFanout =
              Math.max(
                mergedChain.cumulativeFanout,
                frame.entryChain.cumulativeFanout * entryContrib,
              ) * delimitedBoundedFanout;
            const nextCumUnbounded = Math.max(
              mergedChain.cumulativeUnbounded,
              frame.entryChain.cumulativeUnbounded + entryUnbContrib,
            );
            if (
              nextCumFanout > maxCumulativeFanout ||
              nextCumUnbounded > maxUnboundedChain ||
              (frame.entryChain.baseFanout > 1 && nextFanout > maxBacktrackFanout) ||
              ((quant.isUnbounded || hasTrailingUnboundedExit) && nextUnbounded > maxUnboundedChain)
            ) {
              return { safe: false, reason: "AMBIGUOUS_QUANTIFIER_CHAIN" };
            }
            if (isTrailingDelimited && quant.min >= 1 && !quant.isUnbounded && quant.min === quant.max) {
              chain = emptyChainState(
                frame.entryChain.baseUnbounded,
                frame.entryChain.baseFanout,
                nextCumUnbounded,
                nextCumFanout,
              );
            } else {
              chain = {
                mask: cloneCharSet(
                  isTrailingDelimited &&
                    !isLeadingDelimited &&
                    quant.min >= 1 &&
                    singleSummary.minLen >= 2
                    ? singleSummary.prevBeforeLastCharSet
                    : frame.groupCharSet,
                ),
                fanout: nextFanout,
                terms: 1,
                unboundedTerms: nextUnbounded,
                baseUnbounded: frame.entryChain.baseUnbounded,
                baseFanout: frame.entryChain.baseFanout,
                localFanout: effectiveDelimFactor,
                localUnbounded: effectiveLocalUnbounded,
                segmentHasAlt: false,
                cumulativeFanout: nextCumFanout,
                cumulativeUnbounded: nextCumUnbounded,
              };
            }
          }
        } else {
          // Entry chain overlaps the delimited group's entry or payload;
          // advance the entry chain rather than discarding prior ambiguity or mask.
          const baseChain = cloneChainState(frame.entryChain);
          const entryContrib = segmentFanoutContribution(frame.entryChain, maxBacktrackFanout);
          const entryUnbContrib = segmentUnboundedContribution(frame.entryChain);
          const entryCum = frame.entryChain.cumulativeFanout;
          const entryCumUnb = frame.entryChain.cumulativeUnbounded;
          const extraCum =
            mergedChain.cumulativeFanout > entryCum
              ? Math.ceil(mergedChain.cumulativeFanout / Math.max(1, entryCum * entryContrib))
              : 1;
          const extraUnb =
            mergedChain.cumulativeUnbounded > entryCumUnb
              ? Math.max(0, mergedChain.cumulativeUnbounded - entryCumUnb - entryUnbContrib)
              : 0;
          baseChain.cumulativeFanout = entryCum * extraCum;
          baseChain.cumulativeUnbounded = entryCumUnb + extraUnb;

          const adv = advanceChain(
            baseChain,
            frame.groupCharSet,
            effectiveDelimFactor,
            quant.min === 0,
            quant.isUnbounded || hasTrailingUnboundedExit,
            maxBacktrackFanout,
            maxUnboundedChain,
            false,
          );
          if (!adv.ok) {
            return { safe: false, reason: adv.reason };
          }
          chain = adv.state;
          if (effectiveDelimFactor <= 1) {
            chain.mask = unionCharSet(chain.mask, frame.groupCharSet);
          }
        }
      } else if (groupFactor > 1) {
        const useEntry = groupNullable && frame.entryChain.terms > mergedChain.terms;
        let baseChain: ChainState;
        if (useEntry) {
          baseChain = cloneChainState(frame.entryChain);
          const entryContrib = segmentFanoutContribution(frame.entryChain, maxBacktrackFanout);
          const entryUnbContrib = segmentUnboundedContribution(frame.entryChain);
          const entryCum = frame.entryChain.cumulativeFanout;
          const entryCumUnb = frame.entryChain.cumulativeUnbounded;
          const mergedEffectiveFanout =
            mergedChain.cumulativeFanout *
            segmentFanoutContribution(mergedChain, maxBacktrackFanout);
          const mergedEffectiveUnbounded =
            mergedChain.cumulativeUnbounded + segmentUnboundedContribution(mergedChain);
          const extraCum =
            mergedEffectiveFanout > entryCum
              ? Math.ceil(mergedEffectiveFanout / Math.max(1, entryCum * entryContrib))
              : 1;
          const extraUnb =
            mergedEffectiveUnbounded > entryCumUnb
              ? Math.max(0, mergedEffectiveUnbounded - entryCumUnb - entryUnbContrib)
              : 0;
          baseChain.cumulativeFanout = entryCum * extraCum;
          baseChain.cumulativeUnbounded = entryCumUnb + extraUnb;
        } else {
          baseChain = mergedChain;
        }
        const adv = advanceChain(
          baseChain,
          frame.groupCharSet,
          groupFactor,
          groupNullable,
          Boolean(quant?.isUnbounded),
          maxBacktrackFanout,
          maxUnboundedChain,
          altFactor > 1,
        );
        if (!adv.ok) {
          return { safe: false, reason: adv.reason };
        }
        chain = adv.state;
        if (groupNullable && !useEntry && frame.entryChain.terms > 0) {
          chain = {
            mask: unionCharSet(chain.mask, frame.entryChain.mask),
            fanout: Math.max(chain.fanout, frame.entryChain.fanout),
            terms: Math.max(chain.terms, frame.entryChain.terms),
            unboundedTerms: Math.max(chain.unboundedTerms, frame.entryChain.unboundedTerms),
            baseUnbounded: frame.entryChain.baseUnbounded,
            baseFanout: frame.entryChain.baseFanout,
            localFanout: Math.max(chain.localFanout, frame.entryChain.localFanout),
            localUnbounded: Math.max(chain.localUnbounded, frame.entryChain.localUnbounded),
            segmentHasAlt: chain.segmentHasAlt || frame.entryChain.segmentHasAlt,
            cumulativeFanout: Math.max(chain.cumulativeFanout, frame.entryChain.cumulativeFanout),
            cumulativeUnbounded: Math.max(
              chain.cumulativeUnbounded,
              frame.entryChain.cumulativeUnbounded,
            ),
          };
        }
      } else {
        chain = mergedChain;
      }

      if (isDelimitedGroup && quant && quant.max > 1) {
        recordBranchProgress(
          Math.max(frame.maxBranchPeakUnbounded, currentChainTotalUnbounded(chain)),
          Math.max(frame.maxBranchPeakFanout, currentChainCumFanout(chain)),
          Boolean(quant.isUnbounded),
          delimitedBoundedFanout > 1,
        );
      } else {
        recordBranchProgress(
          Math.max(frame.maxBranchPeakUnbounded, currentChainTotalUnbounded(chain)),
          Math.max(frame.maxBranchPeakFanout, currentChainCumFanout(chain)),
          (!frame.hasAlternation && frame.anyBranchHasLocalUnbounded) ||
            Boolean(quant?.isUnbounded) ||
            (frame.hasAlternation &&
              chain.unboundedTerms >= 2 &&
              chain.unboundedTerms > frame.entryBaseUnbounded),
          (!frame.hasAlternation && frame.anyBranchHasLocalFanout) || groupFactor > 1,
        );
      }

      let mergedEofPreChain: ChainState | null = null;
      for (const be of [...frame.branchEndEofPreChains, eofPreChain]) {
        if (be) {
          mergedEofPreChain = mergedEofPreChain
            ? {
                mask: unionCharSet(mergedEofPreChain.mask, be.mask),
                fanout: Math.max(mergedEofPreChain.fanout, be.fanout),
                terms: Math.max(mergedEofPreChain.terms, be.terms),
                unboundedTerms: Math.max(mergedEofPreChain.unboundedTerms, be.unboundedTerms),
                baseUnbounded: frame.entryChain.baseUnbounded,
                baseFanout: frame.entryChain.baseFanout,
                localFanout: Math.max(mergedEofPreChain.localFanout, be.localFanout),
                localUnbounded: Math.max(mergedEofPreChain.localUnbounded, be.localUnbounded),
                segmentHasAlt: mergedEofPreChain.segmentHasAlt || be.segmentHasAlt,
                cumulativeFanout: Math.max(
                  mergedEofPreChain.cumulativeFanout,
                  be.cumulativeFanout,
                ),
                cumulativeUnbounded: Math.max(
                  mergedEofPreChain.cumulativeUnbounded,
                  be.cumulativeUnbounded,
                ),
              }
            : cloneChainState(be);
        }
      }
      eofPreChain = mergedEofPreChain;

      if (quant) {
        if (quant.isUnbounded) {
          if (isDelimitedGroup && isLeadingDelimited && !isTrailingDelimited) {
            if (charSetsOverlap(delimCharSet, frame.entryTrailing)) {
              return { safe: false, reason: "ADJACENT_UNBOUNDED_WILDCARDS" };
            }
            trailingUnboundedMask = unionCharSet(mergedBranchTrailing, frame.groupCharSet);
            if (quant.min === 0) {
              trailingUnboundedMask = unionCharSet(trailingUnboundedMask, frame.entryTrailing);
            }
          } else if (isDelimitedGroup && isTrailingDelimited) {
            if (charSetsOverlap(frame.groupCharSet, frame.entryTrailing)) {
              return { safe: false, reason: "ADJACENT_UNBOUNDED_WILDCARDS" };
            }
            trailingUnboundedMask = cloneCharSet(delimCharSet);
            if (quant.min === 0) {
              trailingUnboundedMask = unionCharSet(trailingUnboundedMask, frame.entryTrailing);
            }
          } else {
            if (charSetsOverlap(frame.groupCharSet, frame.entryTrailing)) {
              return { safe: false, reason: "ADJACENT_UNBOUNDED_WILDCARDS" };
            }
            trailingUnboundedMask = unionCharSet(mergedBranchTrailing, frame.groupCharSet);
            if (quant.min === 0) {
              trailingUnboundedMask = unionCharSet(trailingUnboundedMask, frame.entryTrailing);
            }
          }
        } else if (quant.min === 0) {
          trailingUnboundedMask = unionCharSet(frame.entryTrailing, mergedBranchTrailing);
        } else {
          trailingUnboundedMask = bodyCanMatchEmpty
            ? unionCharSet(frame.entryTrailing, mergedBranchTrailing)
            : mergedBranchTrailing;
        }
        i = quant.endIndex;
        continue;
      }

      trailingUnboundedMask = bodyCanMatchEmpty
        ? unionCharSet(frame.entryTrailing, mergedBranchTrailing)
        : mergedBranchTrailing;
      i++;
      continue;
    }

    if (ch === "^" || ch === "$") {
      if (!currentMultiline()) {
        if (ch === "$") {
          eofPreChain = eofPreChain
            ? {
                mask: unionCharSet(eofPreChain.mask, chain.mask),
                fanout: Math.max(eofPreChain.fanout, chain.fanout),
                terms: Math.max(eofPreChain.terms, chain.terms),
                unboundedTerms: Math.max(eofPreChain.unboundedTerms, chain.unboundedTerms),
                baseUnbounded: chain.baseUnbounded,
                baseFanout: chain.baseFanout,
                localFanout: Math.max(eofPreChain.localFanout, chain.localFanout),
                localUnbounded: Math.max(eofPreChain.localUnbounded, chain.localUnbounded),
                segmentHasAlt: eofPreChain.segmentHasAlt || chain.segmentHasAlt,
                cumulativeFanout: Math.max(eofPreChain.cumulativeFanout, chain.cumulativeFanout),
                cumulativeUnbounded: Math.max(
                  eofPreChain.cumulativeUnbounded,
                  chain.cumulativeUnbounded,
                ),
              }
            : cloneChainState(chain);
        } else {
          eofPreChain = null;
        }
        trailingUnboundedMask = emptyCharSet();
        chain = emptyChainState(
          chain.baseUnbounded,
          chain.baseFanout,
          chain.cumulativeUnbounded,
          chain.cumulativeFanout,
        );
      }
      i++;
      continue;
    }

    let atomCharSet: CharSet;
    let nextIndex: number;

    if (ch === "\\") {
      const next = pattern[i + 1];
      if (next === undefined) {
        return { safe: false, reason: "TRAILING_BACKSLASH" };
      }
      if ((next >= "1" && next <= "9") || next === "k") {
        return { safe: false, reason: "BACKREFERENCE_FORBIDDEN" };
      }
      if (next === "b" || next === "B") {
        i += 2;
        continue;
      }
      const esc = parseEscapeAtom(pattern, i, false);
      nextIndex = esc.endIndex;
      atomCharSet =
        esc.kind === "class"
          ? esc.charSet
          : makeSingleCharSet(esc.code, currentIgnoreCase());
    } else if (ch === "[") {
      const cc = parseCharClass(pattern, i, currentIgnoreCase());
      atomCharSet = cc.charSet;
      nextIndex = cc.endIndex;
    } else if (ch === ".") {
      atomCharSet = makeDotCharSet(currentDotAll());
      nextIndex = i + 1;
    } else {
      const cp = pattern.codePointAt(i)!;
      atomCharSet = makeSingleCharSet(cp, currentIgnoreCase());
      nextIndex = i + (cp > 0xffff ? 2 : 1);
    }

    const quant = parseQuantifierAt(pattern, nextIndex);
    if (quant) {
      if (quant.min > maxRepeatBound || (quant.max !== Infinity && quant.max > maxRepeatBound)) {
        return { safe: false, reason: "EXCESSIVE_QUANTIFIER_BOUND" };
      }
      if (parseQuantifierAt(pattern, quant.endIndex)) {
        return { safe: false, reason: "STACKED_QUANTIFIER" };
      }
      if (quant.max === 0) {
        i = quant.endIndex;
        continue;
      }
      const factor = quant.isUnbounded
        ? 2
        : quant.max > quant.min
          ? quant.max - quant.min + 1
          : 1;
      const nullable = quant.min === 0;
      if (groupStack.length > 0) {
        const top = groupStack[groupStack.length - 1]!;
        top.groupCharSet = unionCharSet(top.groupCharSet, atomCharSet);
        top.currentBranchCharSet = unionCharSet(top.currentBranchCharSet, atomCharSet);
        if (quant.min >= 1) {
          top.currentBranchCanBeEmpty = false;
        }
        if (quant.max !== quant.min || quant.max > 1) {
          top.hasInnerQuantifier = true;
        }
        recordBranchConsumingItem(top.currentBranchTracker, {
          charSet: atomCharSet,
          firstChars: atomCharSet,
          isSingleMandatory: quant.min === 1 && quant.max === 1,
          minLen: quant.min,
          maxLen: quant.max,
          strictFactor: factor,
          segFactor: factor,
          nullable,
          isUnbounded: quant.isUnbounded,
          isAlternation: false,
          childCumAmb: 1,
          childMaxSegUnbounded: 0,
          singleCharPosCS: atomCharSet,
        });
      }
      const adv = advanceChain(
        chain,
        atomCharSet,
        factor,
        nullable,
        quant.isUnbounded,
        maxBacktrackFanout,
        maxUnboundedChain,
      );
      if (!adv.ok) {
        return { safe: false, reason: adv.reason };
      }
      chain = adv.state;
      recordBranchProgress(
        currentChainTotalUnbounded(chain),
        currentChainCumFanout(chain),
        quant.isUnbounded,
        factor > 1,
      );

      if (quant.isUnbounded) {
        if (charSetsOverlap(atomCharSet, trailingUnboundedMask)) {
          return { safe: false, reason: "ADJACENT_UNBOUNDED_WILDCARDS" };
        }
        trailingUnboundedMask =
          quant.min >= 1 ? atomCharSet : unionCharSet(trailingUnboundedMask, atomCharSet);
      } else if (quant.min >= 1) {
        trailingUnboundedMask = emptyCharSet();
      }
      i = quant.endIndex;
    } else {
      if (groupStack.length > 0) {
        const top = groupStack[groupStack.length - 1]!;
        top.groupCharSet = unionCharSet(top.groupCharSet, atomCharSet);
        top.currentBranchCharSet = unionCharSet(top.currentBranchCharSet, atomCharSet);
        top.currentBranchCanBeEmpty = false;
        recordBranchConsumingItem(top.currentBranchTracker, {
          charSet: atomCharSet,
          firstChars: atomCharSet,
          isSingleMandatory: true,
          minLen: 1,
          maxLen: 1,
          strictFactor: 1,
          segFactor: 1,
          nullable: false,
          isUnbounded: false,
          isAlternation: false,
          childCumAmb: 1,
          childMaxSegUnbounded: 0,
          singleCharPosCS: atomCharSet,
        });
      }
      const adv = advanceChain(
        chain,
        atomCharSet,
        1,
        false,
        false,
        maxBacktrackFanout,
        maxUnboundedChain,
      );
      if (!adv.ok) {
        return { safe: false, reason: adv.reason };
      }
      chain = adv.state;
      trailingUnboundedMask = emptyCharSet();
      i = nextIndex;
    }
  }

  if (topHasAlternation) {
    const altErr = chargeAltBranch(
      topBranchPeakUnbounded,
      topBranchPeakFanout,
      topBranchHasLocalUnbounded,
      topBranchHasLocalFanout,
    );
    if (altErr) {
      return { safe: false, reason: altErr };
    }
  }

  return { safe: true };
}

export function compileSafeRegex(
  pattern: string,
  flags = "",
  opts?: RegexSafetyOptions,
): RegExp {
  const safety = isRegexSafe(pattern, flags, opts);
  if (!safety.safe) {
    throw new Error(`Unsafe regex pattern rejected (${safety.reason ?? "unknown"}): ${pattern}`);
  }
  const statelessFlags = flags.replace(/g/g, "");
  return new RegExp(pattern, statelessFlags);
}
