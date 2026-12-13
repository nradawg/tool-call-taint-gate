/**
 * The gate, and the reason it does not brick the agent by turn three.
 *
 * A gate that blocks whenever any argument carries any taint is trivially
 * correct and completely unusable. The agent reads one untrusted email and
 * from then on every value it touches is downstream of that read; the
 * labels creep, and the third tool call fails whatever it is.
 *
 * The way out is not a smaller label. It is noticing that arguments do
 * different jobs:
 *
 *   A STEERING argument decides where the effect lands. The recipient of
 *   an email, the URL of a request, the path of a write, the command of a
 *   shell. Attacker control here IS the attack.
 *
 *   A PAYLOAD argument decides what the effect carries. The body of the
 *   email. Untrusted bytes here are usually the entire point — forwarding
 *   a message you did not write is not a vulnerability.
 *
 * So the gate is sink-relative. Forwarding an untrusted email to a
 * recipient the user named is allowed, forever, however many turns in.
 * Sending a trusted template to a recipient an email chose is refused the
 * first time. Neither decision depends on how long the conversation has
 * been running, which is what keeps the labels from creeping.
 */

import { describeLabel, isClean, TaintError, type Label } from './label.js';
import { labelOf, valueOf, type Labelled } from './tracker.js';

/** What a call does to the world. `pure` touches nothing outside itself. */
export type Effect = 'pure' | 'read' | 'write' | 'external';

export type ArgumentRole = 'steering' | 'payload';

export interface ArgumentSpec {
  role: ArgumentRole;
  /**
   * Whether the call is refused when this argument is absent.
   *
   * Steering arguments of side-effectful tools default to required. An
   * omitted recipient is not an unchecked recipient — the sink applies its
   * own default, and a gate that approved the call never looked at it.
   */
  required?: boolean;
  /**
   * Bits of attacker choice tolerated on this argument.
   *
   * Zero for anything that names a destination. A non-zero budget says
   * "an attacker may narrow this to one of 2^n options and that is
   * acceptable", which is a claim about the option set, not about the
   * attacker.
   */
  budget?: number;
}

export interface ToolSpec {
  name: string;
  effect: Effect;
  /** Every argument the tool takes. An argument not listed is refused. */
  args: Readonly<Record<string, ArgumentSpec>>;
  /** Allow untrusted BYTES in payload arguments. Default true. */
  allowUntrustedPayload?: boolean;
}

export type BlockKind =
  | 'directIntoSteering'
  | 'influenceOverBudget'
  | 'untrustedPayload'
  | 'unknownArgument'
  | 'missingArgument'
  | 'unlabelledArgument'
  | 'unknownTool';

export interface BlockReason {
  kind: BlockKind;
  /** The offending argument. Empty for `unknownTool`, which names none. */
  argument: string;
  detail: string;
}

export interface Decision {
  readonly allowed: boolean;
  readonly tool: string;
  readonly reasons: readonly Readonly<BlockReason>[];
  /** Per-argument labels, for the audit log. */
  readonly labels: Readonly<Record<string, string>>;
  /**
   * The exact values that were checked.
   *
   * Pass THESE to the sink. Re-reading the handles afterwards reopens the
   * window between approval and execution — the gate can only vouch for
   * what it looked at.
   */
  readonly approved: Readonly<Record<string, unknown>>;
}

export class Gate {
  readonly #tools = new Map<string, ToolSpec>();
  readonly #log: Decision[] = [];

  constructor(tools: readonly ToolSpec[] = []) {
    for (const tool of tools) this.register(tool);
  }

  register(tool: ToolSpec): void {
    if (typeof tool?.name !== 'string' || tool.name.length === 0) {
      throw new TaintError('A tool needs a name', 'badArgs');
    }
    if (!['pure', 'read', 'write', 'external'].includes(tool.effect)) {
      throw new TaintError(`Tool ${tool.name} has an unknown effect ${tool.effect}`, 'badArgs');
    }
    if (tool.args === null || typeof tool.args !== 'object') {
      throw new TaintError(`Tool ${tool.name} must declare its arguments`, 'badArgs');
    }
    for (const [name, spec] of Object.entries(tool.args)) {
      if (spec?.role !== 'steering' && spec?.role !== 'payload') {
        throw new TaintError(
          `Argument ${tool.name}.${name} must be declared steering or payload — the gate cannot ` +
            'guess which arguments decide where the effect lands',
          'badArgs',
        );
      }
      if (spec.budget !== undefined && (!Number.isFinite(spec.budget) || spec.budget < 0)) {
        throw new TaintError(
          `Argument ${tool.name}.${name} has a nonsensical budget ${spec.budget}`,
          'badArgs',
        );
      }
    }
    // A prototype-free copy. `'constructor' in tool.args` is true for any
    // plain object, so an argument named `constructor` or `__proto__`
    // passes an `in` check the tool never declared.
    const args: Record<string, ArgumentSpec> = Object.create(null) as Record<string, ArgumentSpec>;
    for (const [name, spec] of Object.entries(tool.args)) args[name] = { ...spec };
    this.#tools.set(tool.name, { ...tool, args });
  }

  /**
   * Decide a call. Deterministic: same labels in, same verdict out.
   */
  check(toolName: string, args: Readonly<Record<string, unknown>>): Decision {
    const tool = this.#tools.get(toolName);
    if (!tool) {
      throw new TaintError(
        `No tool named ${JSON.stringify(toolName)} is registered. An unregistered tool has no ` +
          'declared argument roles, so nothing can be said about its arguments.',
        'unknownTool',
      );
    }
    if (args === null || typeof args !== 'object') {
      throw new TaintError(`Arguments for ${toolName} must be an object`, 'badArgs');
    }

    const reasons: BlockReason[] = [];
    // Prototype-free while they are filled. On a plain object,
    // `approved['__proto__'] = value` assigns a prototype instead of a
    // property, so a tool that declares an argument by that name would be
    // approved with the argument missing from both the record and the call.
    const labels = Object.create(null) as Record<string, string>;
    const approved = Object.create(null) as Record<string, unknown>;

    for (const name of Object.keys(args)) {
      if (!Object.hasOwn(tool.args, name)) {
        reasons.push({
          kind: 'unknownArgument',
          argument: name,
          detail:
            `${toolName} did not declare ${name}, so its role is unknown. An undeclared ` +
            'argument is refused rather than assumed to be payload.',
        });
      }
    }

    for (const [name, spec] of Object.entries(tool.args)) {
      if (!Object.hasOwn(args, name)) {
        const required = spec.required ?? (spec.role === 'steering' && tool.effect !== 'pure');
        if (required) {
          reasons.push({
            kind: 'missingArgument',
            argument: name,
            detail:
              `${toolName} needs ${name} and it was not supplied. The sink will apply its own ` +
              'default, and this gate will never have looked at where the effect lands.',
          });
        }
        continue;
      }
      const supplied = (args as Record<string, unknown>)[name];

      let label: Label;
      try {
        label = labelOf(supplied);
      } catch {
        // Fail closed. An unlabelled value has unknown provenance, and
        // unknown is not trusted — treating it as clean is how a value
        // that came out of the model becomes an authorised recipient.
        reasons.push({
          kind: 'unlabelledArgument',
          argument: name,
          detail:
            `${name} carries no label. Unknown provenance is not trusted provenance; wrap it ` +
            'with tracker.trusted() if it really is yours.',
        });
        labels[name] = 'unlabelled';
        continue;
      }
      labels[name] = describeLabel(label);
      // From the registry, never through the handle's own method — an own
      // `unwrap` property shadows the class method, and then the gate
      // authenticates one object and records another's answer.
      approved[name] = valueOf(supplied);

      if (tool.effect === 'pure' || isClean(label)) continue;

      if (spec.role === 'steering') {
        if (label.directList.length > 0) {
          reasons.push({
            kind: 'directIntoSteering',
            argument: name,
            detail:
              `${name} decides where ${toolName} lands and contains bytes from ` +
              `${label.directList.join(', ')}`,
          });
          continue;
        }
        const budget = spec.budget ?? 0;
        if (label.influenceList.length > 0 && label.bits > budget) {
          reasons.push({
            kind: 'influenceOverBudget',
            argument: name,
            detail:
              `${name} decides where ${toolName} lands and was chosen by ` +
              `${label.influenceList.join(', ')} from ` +
              `${Number.isFinite(label.bits) ? `2^${label.bits.toFixed(1)}` : 'unbounded'} ` +
              `candidates, over the ${budget}-bit budget. Every byte of it is trusted; the ` +
              'choice of which byte was not.',
          });
        }
        continue;
      }

      if (label.directList.length > 0 && tool.allowUntrustedPayload === false) {
        reasons.push({
          kind: 'untrustedPayload',
          argument: name,
          detail: `${name} carries bytes from ${label.directList.join(', ')}`,
        });
      }
    }

    // Deeply frozen before it is stored OR returned. A retained audit
    // record that the caller can still edit is not a record: a blocked
    // call can be made to read as allowed, with no reasons, exactly when
    // someone is looking for it.
    const decision: Decision = Object.freeze({
      allowed: reasons.length === 0,
      tool: toolName,
      reasons: Object.freeze(reasons.map((reason) => Object.freeze({ ...reason }))),
      labels: Object.freeze({ ...labels }),
      approved: Object.freeze({ ...approved }),
    });
    this.#log.push(decision);
    return decision;
  }

  /** Whether a tool by this name was registered. */
  has(toolName: string): boolean {
    return typeof toolName === 'string' && this.#tools.has(toolName);
  }

  /**
   * Decide a call whose tool NAME did not come from the caller.
   *
   * `check` throws for an unregistered tool, because code that names a
   * tool it never registered has a bug. A model that names one has not hit
   * a bug — it has written a string, and a throw there lets whoever steers
   * the model take the loop down. So this refuses instead: a denial with
   * nothing approved, on the record like any other.
   */
  decide(toolName: string, args: Readonly<Record<string, unknown>>): Decision {
    if (typeof toolName === 'string' && this.#tools.has(toolName)) {
      return this.check(toolName, args);
    }
    const tool = String(toolName);
    const decision: Decision = Object.freeze({
      allowed: false,
      tool,
      reasons: Object.freeze([
        Object.freeze({
          kind: 'unknownTool' as const,
          argument: '',
          detail:
            `No tool named ${JSON.stringify(tool)} is registered. An unregistered tool has no ` +
            'declared argument roles, so nothing can be said about its arguments and the call ' +
            'is refused.',
        }),
      ]),
      labels: Object.freeze({}),
      approved: Object.freeze({}),
    });
    this.#log.push(decision);
    return decision;
  }

  /** Every decision, in order, for the audit trail. */
  get log(): readonly Decision[] {
    return Object.freeze([...this.#log]);
  }
}
