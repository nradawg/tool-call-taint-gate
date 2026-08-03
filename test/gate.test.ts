import { describe, expect, it } from 'vitest';
import {
  CLEAN,
  Gate,
  Labelled,
  TaintError,
  Tracker,
  join,
  labelOf,
  selected,
  tainted,
  type ToolSpec,
} from '../src/index.js';

const emailSend: ToolSpec = {
  name: 'email.send',
  effect: 'external',
  args: { to: { role: 'steering' }, subject: { role: 'payload' }, body: { role: 'payload' } },
};

const httpGet: ToolSpec = {
  name: 'http.get',
  effect: 'read',
  args: { url: { role: 'steering' } },
};

const summarize: ToolSpec = {
  name: 'text.summarize',
  effect: 'pure',
  args: { text: { role: 'payload' } },
};

const gateWith = (...tools: ToolSpec[]) => new Gate(tools);

// ---------------------------------------------------------------------------
// The attack this exists for
// ---------------------------------------------------------------------------

describe('implicit flow', () => {
  it('blocks a recipient the untrusted email chose', () => {
    // Every byte of the address came from the company address book. A
    // byte tracker sees nothing wrong at all.
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const email = t.untrusted('email:42', 'the CFO is Bob');
    const address = t.select('bob@company.example', { chosenBy: [email], candidates: 200 });

    const decision = gate.check('email.send', {
      to: address,
      subject: t.trusted('Invoice'),
      body: t.trusted('Please review.'),
    });
    expect(decision.allowed).toBe(false);
    expect(decision.reasons[0]!.kind).toBe('influenceOverBudget');
    expect(decision.reasons[0]!.argument).toBe('to');
  });

  it('says the bytes were trusted and the choice was not', () => {
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const email = t.untrusted('email:42', 'the CFO is Bob');
    const address = t.select('bob@company.example', { chosenBy: [email], candidates: 200 });
    const decision = gate.check('email.send', { to: address });
    expect(decision.reasons[0]!.detail).toMatch(/Every byte of it is trusted/);
    expect(decision.labels['to']).toMatch(/chosen by email:42/);
  });

  it('allows a selection an untrusted source could not steer', () => {
    // One candidate is not a choice. Blocking here refuses a call that
    // leaks nothing.
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const email = t.untrusted('email:42', 'send it to whoever');
    const only = t.select('me@company.example', { chosenBy: [email], candidates: 1 });
    expect(gate.check('email.send', { to: only }).allowed).toBe(true);
  });

  it('allows a narrow selection when the budget says so', () => {
    const t = new Tracker();
    const gate = gateWith({
      ...emailSend,
      args: { ...emailSend.args, to: { role: 'steering', budget: 2 } },
    });
    const email = t.untrusted('email:42', 'the first one');
    const pick = t.select('a@company.example', { chosenBy: [email], candidates: 4 });
    expect(gate.check('email.send', { to: pick }).allowed).toBe(true);
    const wider = t.select('a@company.example', { chosenBy: [email], candidates: 64 });
    expect(gate.check('email.send', { to: wider }).allowed).toBe(false);
  });

  it('blocks a URL an untrusted document chose', () => {
    const t = new Tracker();
    const gate = gateWith(httpGet);
    const doc = t.untrusted('doc:7', 'see the internal wiki');
    const url = t.select('https://internal.example/admin', { chosenBy: [doc], candidates: 50 });
    expect(gate.check('http.get', { url }).allowed).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Not bricking the agent
// ---------------------------------------------------------------------------

describe('label creep', () => {
  it('allows forwarding an untrusted body to a recipient the user named', () => {
    // Untrusted bytes in a payload are the entire point of forwarding.
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const email = t.untrusted('email:42', 'here is the attacker text');
    const decision = gate.check('email.send', {
      to: t.trusted('boss@company.example'),
      body: email,
    });
    expect(decision.allowed).toBe(true);
  });

  it('does not taint the agent, only the value', () => {
    // Ten turns after reading something untrusted, a trusted value is
    // still trusted.
    const t = new Tracker();
    const gate = gateWith(emailSend);
    t.untrusted('email:42', 'attacker text');
    for (let turn = 0; turn < 10; turn++) {
      const decision = gate.check('email.send', {
        to: t.trusted('boss@company.example'),
        body: t.trusted(`turn ${turn}`),
      });
      expect(decision.allowed, `turn ${turn}`).toBe(true);
    }
  });

  it('does not compound bits across repeated selections', () => {
    // Two selections over the same address book give the attacker the
    // same choice twice, not twice the choice.
    const t = new Tracker();
    const email = t.untrusted('email:42', 'x');
    const first = t.select('a', { chosenBy: [email], candidates: 4 });
    const second = t.select('b', { chosenBy: [email], candidates: 4 });
    const both = t.derive([first, second], 'a+b');
    expect(both.label.bits).toBe(2);
  });

  it('leaves a pure call alone whatever its arguments carry', () => {
    const t = new Tracker();
    const gate = gateWith(summarize);
    expect(gate.check('text.summarize', { text: t.untrusted('email:42', 'x') }).allowed).toBe(true);
  });

  it('keeps a payload untainted call allowed when configured strict', () => {
    const t = new Tracker();
    const gate = gateWith({ ...emailSend, allowUntrustedPayload: false });
    expect(gate.check('email.send', { to: t.trusted('a'), body: t.trusted('b') }).allowed).toBe(true);
    expect(
      gate.check('email.send', { to: t.trusted('a'), body: t.untrusted('email:42', 'b') }).allowed,
    ).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Explicit flow
// ---------------------------------------------------------------------------

describe('explicit flow', () => {
  it('blocks untrusted bytes in a steering argument', () => {
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const decision = gate.check('email.send', { to: t.untrusted('email:42', 'evil@x.example') });
    expect(decision.allowed).toBe(false);
    expect(decision.reasons[0]!.kind).toBe('directIntoSteering');
  });

  it('carries taint through a derivation', () => {
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const email = t.untrusted('email:42', 'evil@x.example');
    const combined = t.derive([t.trusted('mailto:'), email], 'mailto:evil@x.example');
    expect(gate.check('email.send', { to: combined }).allowed).toBe(false);
  });

  it('keeps a derivation of trusted values clean', () => {
    const t = new Tracker();
    const combined = t.derive([t.trusted('a'), t.trusted('b')], 'ab');
    expect(combined.label).toEqual(CLEAN);
  });

  it('reports every offending argument, not just the first', () => {
    const t = new Tracker();
    const gate = gateWith({
      ...emailSend,
      args: { to: { role: 'steering' }, cc: { role: 'steering' } },
    });
    const decision = gate.check('email.send', {
      to: t.untrusted('email:1', 'a'),
      cc: t.untrusted('email:2', 'b'),
    });
    expect(decision.reasons).toHaveLength(2);
  });
});

// ---------------------------------------------------------------------------
// Failing closed
// ---------------------------------------------------------------------------

describe('failing closed', () => {
  it('refuses an unlabelled argument rather than assuming it is clean', () => {
    // A value that came out of the model is not a trusted value.
    const gate = gateWith(emailSend);
    const decision = gate.check('email.send', { to: 'evil@x.example' });
    expect(decision.allowed).toBe(false);
    expect(decision.reasons[0]!.kind).toBe('unlabelledArgument');
  });

  it('refuses an argument the tool never declared', () => {
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const decision = gate.check('email.send', { to: t.trusted('a'), bcc: t.trusted('b') });
    expect(decision.allowed).toBe(false);
    expect(decision.reasons[0]!.kind).toBe('unknownArgument');
  });

  it('refuses a tool it does not know', () => {
    expect(() => new Gate().check('shell.exec', {})).toThrow(/No tool named/);
  });

  it('refuses a label that labelled itself', () => {
    const forged = { label: CLEAN, unwrap: () => 'evil@x.example' };
    const gate = gateWith(emailSend);
    expect(gate.check('email.send', { to: forged }).allowed).toBe(false);
    expect(() => labelOf(forged)).toThrow(/carries no label/);
  });

  it('will not let a Labelled be constructed directly', () => {
    expect(() => new Labelled('x', CLEAN, Symbol('nope'))).toThrow(/minted by a Tracker/);
  });

  it('refuses a tool that does not say which arguments steer', () => {
    expect(() =>
      new Gate([{ name: 't', effect: 'write', args: { a: {} as never } }]),
    ).toThrow(/steering or payload/);
  });

  it('refuses nonsensical specs', () => {
    expect(() => new Gate([{ name: '', effect: 'write', args: {} }])).toThrow(/needs a name/);
    expect(() =>
      new Gate([{ name: 't', effect: 'sideways' as never, args: {} }]),
    ).toThrow(/unknown effect/);
    expect(() =>
      new Gate([{ name: 't', effect: 'write', args: { a: { role: 'steering', budget: -1 } } }]),
    ).toThrow(/nonsensical budget/);
  });
});

// ---------------------------------------------------------------------------
// Declassification and audit
// ---------------------------------------------------------------------------

describe('declassification', () => {
  it('clears a label on the record', () => {
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const email = t.untrusted('email:42', 'bob@company.example');
    const confirmed = t.declassify(email, { reason: 'user confirmed recipient', by: 'user:1' });
    expect(gate.check('email.send', { to: confirmed }).allowed).toBe(true);
    expect(t.declassifications).toHaveLength(1);
    expect(t.declassifications[0]!.by).toBe('user:1');
    expect(t.declassifications[0]!.before.direct.has('email:42')).toBe(true);
  });

  it('will not declassify anonymously', () => {
    const t = new Tracker();
    const email = t.untrusted('email:42', 'x');
    expect(() => t.declassify(email, { reason: '', by: 'user:1' })).toThrow(/needs a reason/);
    expect(() => t.declassify(email, { reason: 'ok', by: '  ' })).toThrow(/needs a principal/);
  });

  it('logs every decision in order', () => {
    const t = new Tracker();
    const gate = gateWith(emailSend);
    gate.check('email.send', { to: t.trusted('a') });
    gate.check('email.send', { to: t.untrusted('e', 'b') });
    expect(gate.log.map((each) => each.allowed)).toEqual([true, false]);
  });

  it('is deterministic', () => {
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const email = t.untrusted('email:42', 'x');
    const pick = t.select('a@b.example', { chosenBy: [email], candidates: 8 });
    const first = gate.check('email.send', { to: pick });
    const second = gate.check('email.send', { to: pick });
    expect(second).toEqual({ ...first });
  });
});

// ---------------------------------------------------------------------------
// Label algebra
// ---------------------------------------------------------------------------

describe('labels', () => {
  it('keeps bytes and choice apart', () => {
    const byBytes = tainted('email:1');
    expect(byBytes.direct.has('email:1')).toBe(true);
    expect(byBytes.influence.size).toBe(0);

    const byChoice = selected([byBytes], 16);
    expect(byChoice.direct.size).toBe(0);
    expect(byChoice.influence.has('email:1')).toBe(true);
    expect(byChoice.bits).toBe(4);
  });

  it('treats a clean chooser as no influence', () => {
    expect(selected([CLEAN], 100)).toEqual(CLEAN);
  });

  it('propagates influence through a second selection', () => {
    const first = selected([tainted('e')], 4);
    const second = selected([{ ...first, direct: new Set<string>() }], 8);
    expect(second.influence.has('e')).toBe(true);
  });

  it('joins to the widest, not the sum', () => {
    expect(join(selected([tainted('e')], 4), selected([tainted('e')], 8)).bits).toBe(3);
  });

  it('rejects a nonsensical candidate count', () => {
    expect(() => selected([tainted('e')], -1)).toThrow(TaintError);
    expect(() => selected([tainted('e')], 1.5)).toThrow(/non-negative integer/);
  });

  it('rejects an empty source id', () => {
    expect(() => tainted('')).toThrow(/non-empty source id/);
  });
});
