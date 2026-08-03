/**
 * Labelled values, and where labels attach.
 *
 * The label lives beside the value, not inside it — a plain object with a
 * `label` field can be built by anything, including a value that came out
 * of a model, and a gate that trusts a self-declared label is a gate that
 * asks the attacker whether they are an attacker.
 *
 * Labels are held in a WeakMap this module owns, keyed by handle identity.
 * Nothing outside can put an entry in it, and a handle that is not in it
 * is not a handle.
 */

import { CLEAN, TaintError, join, selected, tainted, type Label } from './label.js';

const REGISTRY = new WeakMap<object, Label>();

/**
 * A value with a provenance this module vouches for.
 *
 * `unwrap()` rather than a public field, so reading the value is a call
 * the tracker sees. It cannot stop a caller passing the raw value around
 * afterwards — see the README — but the boundary is at least visible.
 */
export class Labelled<T> {
  readonly #value: T;

  /** @internal — construct through a Tracker. */
  constructor(value: T, label: Label, token: symbol) {
    if (token !== MINT) {
      throw new TaintError(
        'Labelled values are minted by a Tracker. A value that labels itself is a value that ' +
          'assigns its own trust, which is the thing being defended against.',
        'forgedLabel',
      );
    }
    this.#value = value;
    REGISTRY.set(this, label);
  }

  unwrap(): T {
    return this.#value;
  }

  get label(): Label {
    return labelOf(this);
  }
}

const MINT = Symbol('tool-call-taint-gate.mint');

/** The label of a handle this module minted, or a throw. */
export function labelOf(handle: unknown): Label {
  if (typeof handle !== 'object' || handle === null) {
    throw new TaintError(
      `Expected a Labelled value, got ${handle === null ? 'null' : typeof handle}`,
      'notLabelled',
    );
  }
  const label = REGISTRY.get(handle);
  if (!label) {
    throw new TaintError(
      'This value carries no label from this tracker. An unlabelled value has unknown ' +
        'provenance, which is not the same as trusted provenance.',
      'notLabelled',
    );
  }
  return label;
}

export function isLabelled(handle: unknown): boolean {
  return typeof handle === 'object' && handle !== null && REGISTRY.has(handle);
}

export interface DeclassifyRecord {
  /** Why this value stopped being untrusted. */
  reason: string;
  /** Who decided. A principal id, not a component name. */
  by: string;
  before: Label;
}

/**
 * Distinguishes one Tracker's generated event ids from another's.
 *
 * Two Trackers both starting at `choice:1` means two independent choices
 * dedupe against each other when their values are combined — and an
 * attacker gets two decisions charged as one.
 */
let TRACKERS = 0;

export class Tracker {
  readonly #declassifications: DeclassifyRecord[] = [];
  readonly #id = ++TRACKERS;
  /** Deterministic within a Tracker: same sequence of calls, same ids. */
  #events = 0;

  /** A value from a source the principal controls. */
  trusted<T>(value: T): Labelled<T> {
    return new Labelled(value, CLEAN, MINT);
  }

  /** A value whose bytes came from somewhere the principal does not control. */
  untrusted<T>(source: string, value: T): Labelled<T> {
    return new Labelled(value, tainted(source), MINT);
  }

  /**
   * A value computed from others. Explicit flow: labels union.
   *
   * This is the easy half, and the half a byte tracker gets right.
   */
  derive<T>(inputs: readonly Labelled<unknown>[], value: T): Labelled<T> {
    return new Labelled(value, join(...inputs.map((input) => labelOf(input))), MINT);
  }

  /**
   * A value CHOSEN from a trusted collection, where something else chose.
   *
   * The whole point. Every byte of the result is trusted, and the result
   * is still attacker-controlled if an attacker controlled the query. The
   * label records that as influence rather than as bytes, and bounds it by
   * how many candidates there were — because choosing among two hundred
   * addresses gives away a recipient and choosing among one gives away
   * nothing.
   */
  select<T>(
    value: T,
    options: {
      chosenBy: readonly Labelled<unknown>[];
      candidates: number;
      /**
       * Identity of the choice, when two selections are the SAME choice.
       *
       * Two lookups driven by one attacker decision are one choice used
       * twice; leaving them distinct charges the attacker twice for a
       * decision they made once, and that over-counting is how a budget
       * empties without anything new leaking.
       */
      event?: string;
    },
  ): Labelled<T> {
    if (!Array.isArray(options?.chosenBy)) {
      throw new TaintError('select() needs the values that drove the choice', 'badArgs');
    }
    const label = selected(
      options.chosenBy.map((input) => labelOf(input)),
      options.candidates,
      // Namespaced, and disjoint from anything a caller can supply — a
      // caller passing `choice:1` must not collide with a generated one.
      options.event === undefined
        ? `auto:${this.#id}:${++this.#events}`
        : `user:${options.event}`,
    );
    return new Labelled(value, label, MINT);
  }

  /**
   * Remove a label, on the record.
   *
   * The escape hatch every information-flow system needs and most hide.
   * It exists because the alternative is a system nobody can use, and it
   * is auditable because the alternative is a system nobody can review.
   */
  declassify<T>(handle: Labelled<T>, options: { reason: string; by: string }): Labelled<T> {
    const before = labelOf(handle);
    if (typeof options?.reason !== 'string' || options.reason.trim().length === 0) {
      throw new TaintError('Declassification needs a reason', 'badArgs');
    }
    if (typeof options?.by !== 'string' || options.by.trim().length === 0) {
      throw new TaintError('Declassification needs a principal', 'badArgs');
    }
    this.#declassifications.push({ reason: options.reason, by: options.by, before });
    return new Labelled(handle.unwrap(), CLEAN, MINT);
  }

  /** Everything that was declassified, in order. */
  get declassifications(): readonly DeclassifyRecord[] {
    return [...this.#declassifications];
  }
}
