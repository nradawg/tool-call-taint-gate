/**
 * The agent loop people actually have, and who labels what in it.
 *
 * `Tracker` asks the caller to say where every value came from. An ordinary
 * tool-calling loop cannot: the model reads a transcript and writes a JSON
 * object, and nothing records which sentence made it write which field.
 *
 * What CAN be known is what the model had read when it wrote. So a Session
 * labels by context, and takes the conservative reading of it:
 *
 *   Before any untrusted content enters the context, the model has seen
 *   only the principal. What it writes is the principal's request restated.
 *
 *   After, every argument the model writes is a function of the untrusted
 *   bytes it has read. Not "probably unaffected" — unknown, and unknown is
 *   not trusted. It is labelled as derived from all of them.
 *
 * That alone would be the label creep this module exists to avoid, so the
 * two things that keep it usable carry over. The gate is still
 * sink-relative: a tainted BODY goes through, only a tainted DESTINATION
 * stops. And a destination the principal named is PINNED — if the model
 * writes exactly a pinned value, the attacker chose among the pins and
 * nothing else, which is a selection with a known width. One pin is zero
 * bits, and zero bits passes.
 */

import { TaintError } from './label.js';
import { Tracker, isLabelled, type Labelled } from './tracker.js';
import type { Decision, Gate } from './gate.js';

/** One tool call, whichever provider wrote it. */
export interface ToolCall {
  readonly id: string;
  readonly name: string;
  readonly args: Readonly<Record<string, unknown>>;
}

type Pin = string | number | boolean;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseArguments(raw: unknown, name: string): Record<string, unknown> {
  let parsed: unknown = raw;
  if (typeof raw === 'string') {
    try {
      // An empty string is how some providers spell "no arguments".
      parsed = raw.trim().length === 0 ? {} : JSON.parse(raw);
    } catch {
      // Fail closed. A half-parsed argument object is a call nobody
      // inspected, and "repairing" it is guessing at a destination.
      throw new TaintError(`Arguments for ${name} are not valid JSON`, 'badArgs');
    }
  }
  if (!isRecord(parsed)) {
    throw new TaintError(`Arguments for ${name} must be a JSON object`, 'badArgs');
  }
  return parsed;
}

function toolCall(id: unknown, name: unknown, args: unknown): ToolCall {
  if (typeof name !== 'string' || name.length === 0) {
    throw new TaintError('A tool call needs a tool name', 'badArgs');
  }
  if (typeof id !== 'string' || id.length === 0) {
    throw new TaintError(`The call to ${name} has no id to answer`, 'badArgs');
  }
  return { id, name, args: parseArguments(args, name) };
}

/**
 * Tool calls in an Anthropic Messages API assistant message.
 *
 * Accepts the message or its `content` array, and returns every
 * `tool_use` block in order. Text and thinking blocks are skipped, and so
 * are server-side tool blocks, which the provider has already run — run
 * only what this returns and nothing skips the gate.
 */
export function toolCallsFromAnthropic(message: unknown): ToolCall[] {
  const content = isRecord(message) ? message['content'] : message;
  if (typeof content === 'string') return [];
  if (!Array.isArray(content)) {
    throw new TaintError('Expected an Anthropic message or its content blocks', 'badArgs');
  }
  const calls: ToolCall[] = [];
  for (const block of content as unknown[]) {
    if (!isRecord(block) || block['type'] !== 'tool_use') continue;
    calls.push(toolCall(block['id'], block['name'], block['input']));
  }
  return calls;
}

/**
 * Tool calls in an OpenAI response.
 *
 * Accepts a Chat Completions assistant message (`tool_calls`, with
 * `function.arguments` as a JSON string), or Responses API output — the
 * response, its `output` array, or a single `function_call` item. Only
 * function tools are returned; built-in and custom tool items are not.
 */
export function toolCallsFromOpenAI(message: unknown): ToolCall[] {
  const items: unknown = Array.isArray(message)
    ? message
    : isRecord(message) && Array.isArray(message['tool_calls'])
      ? message['tool_calls']
      : isRecord(message) && Array.isArray(message['output'])
        ? message['output']
        : isRecord(message) && message['type'] === 'function_call'
          ? [message]
          : isRecord(message)
            ? []
            : undefined;
  if (!Array.isArray(items)) {
    throw new TaintError('Expected an OpenAI message, response, or output items', 'badArgs');
  }
  const calls: ToolCall[] = [];
  for (const item of items as unknown[]) {
    if (!isRecord(item)) continue;
    if (item['type'] === 'function_call') {
      calls.push(toolCall(item['call_id'] ?? item['id'], item['name'], item['arguments']));
    } else if (isRecord(item['function'])) {
      const fn = item['function'];
      calls.push(toolCall(item['id'], fn['name'], fn['arguments']));
    }
  }
  return calls;
}

function copy<T>(value: T, what: string): T {
  try {
    // The tracker freezes what it labels. Freezing the caller's own
    // message objects in place would be a surprising thing for a check to
    // do to a transcript, so the label goes on a copy.
    return structuredClone(value);
  } catch {
    throw new TaintError(`${what} is not plain data and cannot be labelled`, 'badArgs');
  }
}

export interface SessionOptions {
  /** Share a Tracker with labels minted elsewhere. Default: a fresh one. */
  tracker?: Tracker;
}

/**
 * One model context: what it has read, and therefore what its arguments
 * can be trusted to mean. One Session per context — a sub-agent that
 * starts from a clean transcript gets its own.
 */
export class Session {
  readonly tracker: Tracker;
  readonly #gate: Gate;
  readonly #observed: Labelled<unknown>[] = [];
  readonly #sources = new Set<string>();
  readonly #pins = new Map<string, Map<string, Pin[]>>();

  constructor(gate: Gate, options: SessionOptions = {}) {
    if (typeof gate?.check !== 'function' || typeof gate?.decide !== 'function') {
      throw new TaintError('A Session needs the Gate that decides its calls', 'badArgs');
    }
    this.#gate = gate;
    this.tracker = options.tracker ?? new Tracker();
  }

  /**
   * Untrusted content entered the model's context.
   *
   * Call it for every tool result, retrieved document, or inbound message
   * the principal did not write, BEFORE asking the model for its next
   * turn. From here on, what the model writes is downstream of it.
   */
  observe<T>(source: string, content: T): Labelled<T> {
    // The context is marked BEFORE the content is labelled. Content that
    // cannot be labelled throws, and a loop that catches that and carries
    // on has still shown the model something the principal did not write.
    this.#observed.push(this.tracker.untrusted(source, null));
    this.#sources.add(source);
    return this.tracker.untrusted(source, copy(content, `Content from ${source}`));
  }

  /** Untrusted sources the model has read so far, in order of arrival. */
  get sources(): readonly string[] {
    return Object.freeze([...this.#sources]);
  }

  /**
   * Values the PRINCIPAL named for one argument of one tool.
   *
   * "Forward it to alice@corp.example" pins `email.send` / `to`. When the
   * model later writes exactly a pinned value, the most an injection could
   * do is pick among the pins: a selection from `values.length`
   * candidates. One pin leaves no choice at all. Several need a `budget`
   * on the argument that says choosing among them is acceptable.
   *
   * Exact match only, primitives only. A value that is nearly a pin is not
   * a pin, and normalising it is deciding on the attacker's behalf what
   * the principal meant.
   */
  pin(tool: string, argument: string, values: readonly Pin[]): void {
    if (typeof tool !== 'string' || tool.length === 0) {
      throw new TaintError('A pin needs a tool name', 'badArgs');
    }
    if (typeof argument !== 'string' || argument.length === 0) {
      throw new TaintError('A pin needs an argument name', 'badArgs');
    }
    if (!Array.isArray(values) || values.length === 0) {
      throw new TaintError(`A pin for ${tool}.${argument} needs at least one value`, 'badArgs');
    }
    for (const value of values as readonly unknown[]) {
      const type = typeof value;
      if (type !== 'string' && type !== 'boolean' && !(type === 'number' && !Number.isNaN(value))) {
        throw new TaintError(
          `A pin for ${tool}.${argument} must be a string, number, or boolean — exact match ` +
            'is only well defined for those',
          'badArgs',
        );
      }
    }
    const perTool = this.#pins.get(tool) ?? new Map<string, Pin[]>();
    // Pins accumulate and never shrink the candidate count: every value
    // ever pinned is one the model may still write.
    const merged = [...new Set([...(perTool.get(argument) ?? []), ...(values as readonly Pin[])])];
    perTool.set(argument, merged);
    this.#pins.set(tool, perTool);
  }

  /**
   * Label the arguments the model wrote, and ask the gate.
   *
   * An argument that is already a `Labelled` handle is passed through
   * untouched, so a value whose provenance IS known — `tracker.select`
   * over an address book, a declassified confirmation — overrides the
   * context rule for that argument.
   *
   * A tool name the gate does not know is denied (`unknownTool`), not
   * thrown: the model chose the name, and it can choose a wrong one.
   */
  check(call: ToolCall): Decision {
    if (!isRecord(call) || typeof call.name !== 'string' || !isRecord(call.args)) {
      throw new TaintError('check() needs a tool call with a name and an args object', 'badArgs');
    }
    // The model wrote the name too. One it invented is a refused call, not
    // an exception — and it is refused before its arguments are touched.
    if (!this.#gate.has(call.name)) return this.#gate.decide(call.name, {});
    const pins = this.#pins.get(call.name);
    // Prototype-free, so an argument the model named `__proto__` is an
    // argument the gate sees rather than a prototype it silently set.
    const labelled = Object.create(null) as Record<string, unknown>;
    for (const name of Object.keys(call.args)) {
      const value = (call.args as Record<string, unknown>)[name];
      if (isLabelled(value)) {
        labelled[name] = value;
        continue;
      }
      const pinned = pins?.get(name);
      if (pinned !== undefined && pinned.includes(value as Pin)) {
        labelled[name] = this.tracker.select(value, {
          chosenBy: this.#observed,
          candidates: pinned.length,
        });
        continue;
      }
      const owned = copy(value, `Argument ${name} of ${call.name}`);
      labelled[name] =
        this.#observed.length === 0
          ? this.tracker.trusted(owned)
          : this.tracker.derive(this.#observed, owned);
    }
    return this.#gate.decide(call.name, labelled);
  }
}
