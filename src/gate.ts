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
import { labelOf, type Labelled } from './tracker.js';

/** What a call does to the world. `pure` touches nothing outside itself. */
export type Effect = 'pure' | 'read' | 'write' | 'external';

export type ArgumentRole = 'steering' | 'payload';

export interface ArgumentSpec {
  role: ArgumentRole;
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
  | 'unlabelledArgument';

export interface BlockReason {
  kind: BlockKind;
  argument: string;
  detail: string;
}

export interface Decision {
  allowed: boolean;
  tool: string;
  reasons: BlockReason[];
  /** Per-argument labels, for the audit log. */
  labels: Record<string, string>;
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
    this.#tools.set(tool.name, tool);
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
    const labels: Record<string, string> = {};

    for (const name of Object.keys(args)) {
      if (!(name in tool.args)) {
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
      if (!(name in args)) continue;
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

      if (tool.effect === 'pure' || isClean(label)) continue;

      if (spec.role === 'steering') {
        if (label.direct.size > 0) {
          reasons.push({
            kind: 'directIntoSteering',
            argument: name,
            detail:
              `${name} decides where ${toolName} lands and contains bytes from ` +
              `${[...label.direct].sort().join(', ')}`,
          });
          continue;
        }
        const budget = spec.budget ?? 0;
        if (label.influence.size > 0 && label.bits > budget) {
          reasons.push({
            kind: 'influenceOverBudget',
            argument: name,
            detail:
              `${name} decides where ${toolName} lands and was chosen by ` +
              `${[...label.influence].sort().join(', ')} from ` +
              `${Number.isFinite(label.bits) ? `2^${label.bits.toFixed(1)}` : 'unbounded'} ` +
              `candidates, over the ${budget}-bit budget. Every byte of it is trusted; the ` +
              'choice of which byte was not.',
          });
        }
        continue;
      }

      if (label.direct.size > 0 && tool.allowUntrustedPayload === false) {
        reasons.push({
          kind: 'untrustedPayload',
          argument: name,
          detail: `${name} carries bytes from ${[...label.direct].sort().join(', ')}`,
        });
      }
    }

    const decision: Decision = { allowed: reasons.length === 0, tool: toolName, reasons, labels };
    this.#log.push(decision);
    return decision;
  }

  /** Every decision, in order, for the audit trail. */
  get log(): readonly Decision[] {
    return [...this.#log];
  }
}
