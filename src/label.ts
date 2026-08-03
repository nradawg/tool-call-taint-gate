/**
 * What a label has to record, and why a boolean is not enough.
 *
 * The easy half of prompt injection is EXPLICIT flow: untrusted bytes end
 * up inside a tool argument. Track provenance, refuse the call, done.
 *
 * The hard half is IMPLICIT flow, and it defeats byte tracking completely:
 *
 *   An untrusted email says "the CFO is Bob". The agent looks Bob up in
 *   the company address book and calls `email.send` with the address it
 *   found. Every byte of that argument came from a trusted source. The
 *   attacker still chose the recipient.
 *
 * Tainting the result of that lookup is correct and it is also how these
 * systems die. Taint everything downstream of anything untrusted and by
 * turn three the whole conversation is tainted, every call is refused, and
 * the agent is a very expensive way to display an error.
 *
 * So a label is not a flag. It separates the two flows, and it records HOW
 * MUCH choice the influence actually carried — because a selection among
 * two hundred addresses hands the attacker any recipient they like, and a
 * selection among one hands them nothing at all.
 */

export class TaintError extends Error {
  constructor(
    message: string,
    readonly code: 'badArgs' | 'forgedLabel' | 'unknownTool' | 'notLabelled',
  ) {
    super(message);
    this.name = 'TaintError';
  }
}

export interface Label {
  /** Untrusted sources whose BYTES are present in the value. */
  readonly direct: ReadonlySet<string>;
  /** Untrusted sources that chose WHICH value this is. */
  readonly influence: ReadonlySet<string>;
  /**
   * Bits of choice the influence carried.
   *
   * `log2(candidates)`, so a selection over one candidate is 0 — the
   * attacker steered nothing, and a gate that blocks it is refusing a
   * call that leaks no information. Direct byte flow is unbounded.
   */
  readonly bits: number;
}

export const CLEAN: Label = Object.freeze({
  direct: Object.freeze(new Set<string>()),
  influence: Object.freeze(new Set<string>()),
  bits: 0,
});

export function isClean(label: Label): boolean {
  return label.direct.size === 0 && label.influence.size === 0;
}

function union(a: ReadonlySet<string>, b: ReadonlySet<string>): ReadonlySet<string> {
  if (a.size === 0) return b;
  if (b.size === 0) return a;
  return Object.freeze(new Set([...a, ...b]));
}

/**
 * Combine labels for a value derived from several others.
 *
 * Bits take the MAXIMUM rather than the sum. Two independent selections
 * over the same address book do not give an attacker twice the choice of
 * recipient — they give the same choice, twice. Summing is how a budget
 * that starts generous becomes exhausted by turn three without anything
 * new being leaked.
 */
export function join(...labels: readonly Label[]): Label {
  let direct: ReadonlySet<string> = CLEAN.direct;
  let influence: ReadonlySet<string> = CLEAN.influence;
  let bits = 0;
  for (const label of labels) {
    direct = union(direct, label.direct);
    influence = union(influence, label.influence);
    bits = Math.max(bits, label.bits);
  }
  return Object.freeze({ direct, influence, bits });
}

/**
 * The label a SELECTION produces.
 *
 * The bytes come from the trusted collection, so `direct` stays empty —
 * that is exactly why byte tracking misses this. What the chooser
 * contributed is recorded as influence, bounded by how many candidates it
 * had to choose between.
 */
export function selected(chooser: readonly Label[], candidates: number): Label {
  if (!Number.isSafeInteger(candidates) || candidates < 0) {
    throw new TaintError(`candidates must be a non-negative integer, got ${candidates}`, 'badArgs');
  }
  const combined = join(...chooser);
  const source = union(combined.direct, combined.influence);
  if (source.size === 0) return CLEAN;
  return Object.freeze({
    direct: CLEAN.direct,
    influence: source,
    // A choice between one thing is not a choice.
    bits: candidates <= 1 ? 0 : Math.log2(candidates),
  });
}

/** Untrusted bytes: the source is known, the choice is unbounded. */
export function tainted(source: string): Label {
  if (typeof source !== 'string' || source.length === 0) {
    throw new TaintError('An untrusted value needs a non-empty source id', 'badArgs');
  }
  return Object.freeze({
    direct: Object.freeze(new Set([source])),
    influence: CLEAN.influence,
    bits: Number.POSITIVE_INFINITY,
  });
}

export function describeLabel(label: Label): string {
  if (isClean(label)) return 'clean';
  const parts: string[] = [];
  if (label.direct.size > 0) parts.push(`bytes from ${[...label.direct].sort().join(', ')}`);
  if (label.influence.size > 0) {
    const bits = Number.isFinite(label.bits) ? label.bits.toFixed(1) : '∞';
    parts.push(`chosen by ${[...label.influence].sort().join(', ')} (${bits} bits)`);
  }
  return parts.join('; ');
}
