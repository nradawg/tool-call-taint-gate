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

/**
 * A label, immutable in fact rather than by convention.
 *
 * `Object.freeze` on a Set freezes the Set OBJECT and not its contents —
 * `.clear()` still works. A consumer holding a label could therefore empty
 * `direct`, make `isClean` return true, and walk an attacker-controlled
 * recipient straight past the gate. So the state lives in private frozen
 * arrays and every view of it is a fresh copy.
 */
export class Label {
  readonly #direct: readonly string[];
  readonly #influence: readonly string[];
  readonly #choices: readonly (readonly [string, number])[];
  readonly #bits: number;

  /** @internal */
  constructor(
    direct: readonly string[],
    influence: readonly string[],
    choices: readonly (readonly [string, number])[],
  ) {
    this.#direct = Object.freeze([...new Set(direct)].sort());
    this.#influence = Object.freeze([...new Set(influence)].sort());
    this.#choices = Object.freeze(
      [...new Map(choices.map((each) => [each[0], each[1]] as const))]
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map((each) => Object.freeze(each) as readonly [string, number]),
    );
    this.#bits =
      this.#direct.length > 0
        ? Number.POSITIVE_INFINITY
        : this.#choices.reduce((sum, [, bits]) => sum + bits, 0);
    Object.freeze(this);
  }

  /** Untrusted sources whose BYTES are present in the value. A fresh copy. */
  get direct(): ReadonlySet<string> {
    return new Set(this.#direct);
  }

  /** Untrusted sources that chose WHICH value this is. A fresh copy. */
  get influence(): ReadonlySet<string> {
    return new Set(this.#influence);
  }

  /**
   * Every distinct choice an attacker made, by event id, with its width.
   *
   * A single number cannot express this. Two selections of four options
   * each let an attacker reach sixteen steering values, so their bits add
   * — but the SAME selection used in two places is one choice used twice,
   * and adding there charges an attacker twice for nothing. Only an
   * identity per choice event tells those apart.
   */
  get choices(): ReadonlyMap<string, number> {
    return new Map(this.#choices);
  }

  /** Total bits of attacker choice. Infinite when bytes flowed directly. */
  get bits(): number {
    return this.#bits;
  }

  /** @internal — no allocation, for the gate's hot path. */
  get directList(): readonly string[] {
    return this.#direct;
  }

  /** @internal */
  get influenceList(): readonly string[] {
    return this.#influence;
  }

  /** @internal */
  get choiceList(): readonly (readonly [string, number])[] {
    return this.#choices;
  }
}

export const CLEAN: Label = new Label([], [], []);

export function isClean(label: Label): boolean {
  return label.directList.length === 0 && label.influenceList.length === 0;
}

/**
 * Combine labels for a value derived from several others.
 *
 * Widths take the maximum PER EVENT and then sum across events. Two
 * independent selections compose into a wider space and their bits add;
 * the same selection used twice is one decision and is charged once.
 */
export function join(...labels: readonly Label[]): Label {
  const direct: string[] = [];
  const influence: string[] = [];
  const choices = new Map<string, number>();
  for (const label of labels) {
    direct.push(...label.directList);
    influence.push(...label.influenceList);
    for (const [event, bits] of label.choiceList) {
      choices.set(event, Math.max(choices.get(event) ?? 0, bits));
    }
  }
  return new Label(direct, influence, [...choices]);
}

/**
 * The label a SELECTION produces.
 *
 * The bytes come from the trusted collection, so `direct` stays empty —
 * that is exactly why byte tracking misses this. What the chooser
 * contributed is recorded as influence, bounded by how many candidates it
 * had to choose between.
 */
export function selected(
  chooser: readonly Label[],
  candidates: number,
  event: string,
): Label {
  if (!Number.isSafeInteger(candidates) || candidates < 1) {
    throw new TaintError(
      `candidates must be a positive integer, got ${candidates} — a selection from an empty ` +
        'collection did not happen, and labelling its result describes nothing',
      'badArgs',
    );
  }
  if (typeof event !== 'string' || event.length === 0) {
    throw new TaintError('A selection needs a choice-event id', 'badArgs');
  }
  const combined = join(...chooser);
  if (isClean(combined)) return CLEAN;

  // The prior choices are KEPT, and a repeated event only ever widens.
  // Letting a selection replace them means an attacker picks Bob from two
  // hundred employees, then looks up Bob's one address, and the label
  // resets to zero bits — influence laundered through a lookup that had no
  // choice to make. Overwriting a reused event does the same thing more
  // quietly: an 8-bit choice re-recorded as a 1-bit one.
  const choices = new Map(combined.choiceList);
  if (candidates > 1) {
    choices.set(event, Math.max(choices.get(event) ?? 0, Math.log2(candidates)));
  }
  return new Label([], [...combined.directList, ...combined.influenceList], [...choices]);
}

/** Untrusted bytes: the source is known, the choice is unbounded. */
export function tainted(source: string): Label {
  if (typeof source !== 'string' || source.length === 0) {
    throw new TaintError('An untrusted value needs a non-empty source id', 'badArgs');
  }
  return new Label([source], [], []);
}

export function describeLabel(label: Label): string {
  if (isClean(label)) return 'clean';
  const parts: string[] = [];
  if (label.directList.length > 0) parts.push(`bytes from ${label.directList.join(', ')}`);
  if (label.influenceList.length > 0) {
    const bits = Number.isFinite(label.bits) ? label.bits.toFixed(1) : '∞';
    parts.push(`chosen by ${label.influenceList.join(', ')} (${bits} bits)`);
  }
  return parts.join('; ');
}
