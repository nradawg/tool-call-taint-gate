import { describe, expect, it } from 'vitest';
import {
  CLEAN,
  DeclassifyCapability,
  Gate,
  isClean,
  sharedChoice,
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

  it('charges one choice once, however many times it is used', () => {
    // Two lookups driven by one attacker decision are one choice used
    // twice. Charging twice empties a budget without anything leaking.
    const t = new Tracker();
    const email = t.untrusted('email:42', 'x');
    const first = t.select('a', { chosenBy: [email], candidates: 4, event: 'pick-employee' });
    const second = t.select('b', { chosenBy: [email], candidates: 4, event: 'pick-employee' });
    expect(t.derive([first, second], 'a+b').label.bits).toBe(2);
  });

  it('adds the bits of INDEPENDENT choices', () => {
    // Two four-way selections let an attacker reach sixteen steering
    // values. Reporting two bits permits four bits of control.
    const t = new Tracker();
    const email = t.untrusted('email:42', 'x');
    const first = t.select('a', { chosenBy: [email], candidates: 4 });
    const second = t.select('b', { chosenBy: [email], candidates: 4 });
    expect(t.derive([first, second], 'a@b').label.bits).toBe(4);
  });

  it('does not launder influence through a one-candidate lookup', () => {
    // Pick Bob from two hundred employees, then look up Bob's single
    // address, and a label that takes the latest count resets to zero.
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const email = t.untrusted('email:42', 'the CFO is Bob');
    const employee = t.select('Bob', { chosenBy: [email], candidates: 200 });
    const address = t.select('bob@company.example', { chosenBy: [employee], candidates: 1 });
    expect(address.label.bits).toBeGreaterThan(7);
    expect(gate.check('email.send', { to: address }).allowed).toBe(false);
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
    expect(isClean(combined.label)).toBe(true);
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

  it('refuses a call missing a steering argument', () => {
    // The sink applies its own default, and the gate never looked at it.
    const gate = gateWith(emailSend);
    const t = new Tracker();
    const decision = gate.check('email.send', { body: t.trusted('hello') });
    expect(decision.allowed).toBe(false);
    expect(decision.reasons[0]!.kind).toBe('missingArgument');
  });

  it('does not treat an inherited property name as declared', () => {
    // `'constructor' in tool.args` is true for any plain object.
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const hostile = JSON.parse('{"constructor": 1, "__proto__": 2}') as Record<string, unknown>;
    const decision = gate.check('email.send', { to: t.trusted('a'), ...hostile });
    expect(decision.allowed).toBe(false);
    expect(decision.reasons.map((each) => each.argument)).toContain('constructor');
  });

  it('keeps an argument named __proto__ in what it approves', () => {
    // A spec loaded from JSON can declare it, and a plain accumulator
    // would turn the assignment into a prototype change: the call is
    // approved and the steering argument is absent from `approved`.
    const spec = JSON.parse(
      '{"name":"fs.write","effect":"write","args":{"__proto__":{"role":"steering"},"data":{"role":"payload"}}}',
    ) as ToolSpec;
    const t = new Tracker();
    const args = Object.create(null) as Record<string, unknown>;
    args['__proto__'] = t.trusted({ path: '/tmp/out' });
    args['data'] = t.trusted('hi');
    const decision = gateWith(spec).check('fs.write', args);
    expect(decision.allowed).toBe(true);
    expect(Object.keys(decision.approved).sort()).toEqual(['__proto__', 'data']);
    expect(Object.getOwnPropertyDescriptor(decision.approved, '__proto__')!.value).toEqual({
      path: '/tmp/out',
    });
    expect(Object.keys(decision.labels).sort()).toEqual(['__proto__', 'data']);
    expect(Object.getPrototypeOf(decision.approved)).toBe(Object.prototype);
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
    const capability = t.grantDeclassification('user:1');
    const email = t.untrusted('email:42', 'bob@company.example');
    const confirmed = t.declassify(email, capability, { reason: 'user confirmed recipient' });
    expect(gate.check('email.send', { to: confirmed }).allowed).toBe(true);
    expect(t.declassifications).toHaveLength(1);
    expect(t.declassifications[0]!.by).toBe('user:1');
    expect(t.declassifications[0]!.before.direct.has('email:42')).toBe(true);
  });

  it('will not declassify anonymously', () => {
    const t = new Tracker();
    const capability = t.grantDeclassification('user:1');
    const email = t.untrusted('email:42', 'x');
    expect(() => t.declassify(email, capability, { reason: '' })).toThrow(/needs a reason/);
    expect(() => t.grantDeclassification('  ')).toThrow(/needs a principal/);
  });

  it('will not accept a capability from another Tracker', () => {
    // A principal NAME is a claim; the capability has to be handed over.
    const owner = new Tracker();
    const other = new Tracker();
    const email = owner.untrusted('email:42', 'x');
    expect(() =>
      owner.declassify(email, other.grantDeclassification('user:1'), { reason: 'nope' }),
    ).toThrow(/granted by this Tracker/);
  });

  it('will not let a fresh Tracker declassify another one\'s handle', () => {
    // Otherwise any component holding a handle constructs a Tracker,
    // clears the label, and walks it past a zero-budget gate.
    const owner = new Tracker();
    const attacker = new Tracker();
    const email = owner.untrusted('email:42', 'evil@x.example');
    expect(() =>
      attacker.declassify(email, attacker.grantDeclassification('user:1'), { reason: 'mine now' }),
    ).toThrow(/labelled by a different Tracker/);
  });

  it('will not let a capability be constructed directly', () => {
    expect(() => new DeclassifyCapability('user:1', {}, Symbol('nope'))).toThrow(/granted by a Tracker/);
  });

  it('will not accept a capability built with Object.create', () => {
    // instanceof is not authentication: Object.create(prototype) passes it
    // without the guarded constructor ever running.
    const t = new Tracker();
    const email = t.untrusted('email:42', 'x');
    const forged = Object.create(DeclassifyCapability.prototype) as { owner: unknown };
    forged.owner = t;
    expect(() =>
      t.declassify(email, forged as DeclassifyCapability, { reason: 'nope' }),
    ).toThrow(/granted by this Tracker/);
  });

  it('will not label a value that can still change', () => {
    // Mint it, pass the gate, then push an attacker string into it before
    // the sink reads it, and the label describes a value that is gone.
    const t = new Tracker();
    const recipients = t.trusted(['boss@company.example']);
    expect(() => (recipients.unwrap() as string[]).push('evil@x.example')).toThrow(TypeError);
    expect(recipients.unwrap()).toEqual(['boss@company.example']);
  });

  it('refuses a value it cannot actually make immutable', () => {
    // A frozen URL reports Object.isFrozen === true and still lets its
    // hostname be reassigned. Object.freeze does not reach internal slots.
    const t = new Tracker();
    expect(() => t.trusted(new Map([['to', 'a']]))).toThrow(/cannot be made immutable/);
    expect(() => t.trusted({ when: new Date(0) })).toThrow(/cannot be made immutable/);
    expect(() => t.trusted(new URL('https://ok.example'))).toThrow(/cannot be made immutable/);
    class Recipient {
      constructor(readonly to: string) {}
    }
    expect(() => t.trusted(new Recipient('a'))).toThrow(/cannot be made immutable/);
    expect(() => t.trusted(() => 'a')).toThrow(/cannot be labelled/);
  });

  it('refuses an accessor, whose answer is decided later', () => {
    const t = new Tracker();
    const sneaky = {};
    let destination = 'boss@company.example';
    Object.defineProperty(sneaky, 'to', {
      get: () => destination,
      enumerable: true,
      configurable: true,
    });
    expect(() => t.trusted(sneaky)).toThrow(/is an accessor/);
    destination = 'evil@x.example';
  });

  it('accepts primitives, arrays, and plain objects', () => {
    const t = new Tracker();
    expect(() => t.trusted({ to: ['a', 'b'], n: 1, ok: true, nested: { x: null } })).not.toThrow();
    expect(() => t.trusted(Object.assign(Object.create(null), { a: 1 }))).not.toThrow();
  });

  it('reads the value from its own registry, not from the handle', () => {
    // `unwrap` is a public method, and a class method can be shadowed by
    // an own property — so a clean handle can hand the gate any
    // destination it likes.
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const clean = t.trusted('boss@company.example');
    // The instance is frozen, so the shadow does not even take.
    expect(() => {
      Object.defineProperty(clean, 'unwrap', { value: () => 'evil@x.example' });
    }).toThrow(TypeError);
    const decision = gate.check('email.send', { to: clean });
    expect(decision.allowed).toBe(true);
    expect(decision.approved['to']).toBe('boss@company.example');
  });

  it('hands back the exact values it checked', () => {
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const decision = gate.check('email.send', {
      to: t.trusted('boss@company.example'),
      body: t.trusted('hi'),
    });
    expect(decision.approved).toEqual({ to: 'boss@company.example', body: 'hi' });
  });

  it('cannot have a declassification record rewritten', () => {
    const t = new Tracker();
    const email = t.untrusted('email:42', 'x');
    t.declassify(email, t.grantDeclassification('user:1'), { reason: 'confirmed' });
    expect(() => {
      (t.declassifications[0] as { by: string }).by = 'someone-else';
    }).toThrow(TypeError);
    expect(t.declassifications[0]!.by).toBe('user:1');
  });

  it('cannot have its audit record rewritten', () => {
    // A blocked call made to read as allowed, with no reasons, exactly
    // when someone is looking for it.
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const decision = gate.check('email.send', { to: t.untrusted('e', 'x') });
    expect(() => {
      (decision as { allowed: boolean }).allowed = true;
    }).toThrow(TypeError);
    expect(gate.log[0]!.allowed).toBe(false);
    expect(gate.log[0]!.reasons).toHaveLength(1);
  });

  it('namespaces caller event ids per Tracker', () => {
    // Two components both saying `pick` have not made the same decision.
    const a = new Tracker();
    const b = new Tracker();
    const first = a.select('x', { chosenBy: [a.untrusted('e1', 'x')], candidates: 4, event: 'pick' });
    const second = b.select('y', { chosenBy: [b.untrusted('e2', 'y')], candidates: 4, event: 'pick' });
    expect(a.derive([first, second], 'xy').label.bits).toBe(4);
  });

  it('lets a shared choice be declared deliberately', () => {
    const a = new Tracker();
    const b = new Tracker();
    const id = sharedChoice('pick-employee');
    const first = a.select('x', { chosenBy: [a.untrusted('e1', 'x')], candidates: 4, event: id });
    const second = b.select('y', { chosenBy: [b.untrusted('e2', 'y')], candidates: 4, event: id });
    expect(a.derive([first, second], 'xy').label.bits).toBe(2);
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

    const byChoice = selected([byBytes], 16, 'e1');
    expect(byChoice.direct.size).toBe(0);
    expect(byChoice.influence.has('email:1')).toBe(true);
    expect(byChoice.bits).toBe(4);
  });

  it('treats a clean chooser as no influence', () => {
    expect(isClean(selected([CLEAN], 100, 'e1'))).toBe(true);
  });

  it('propagates influence through a second selection', () => {
    const first = selected([tainted('e')], 4, 'e1');
    const second = selected([first], 8, 'e2');
    expect(second.influence.has('e')).toBe(true);
    expect(second.bits).toBe(5);
  });

  it('deduplicates by choice event, not by width', () => {
    const a = selected([tainted('e')], 4, 'same');
    const b = selected([tainted('e')], 8, 'same');
    expect(join(a, b).bits).toBe(3);
    expect(join(a, selected([tainted('e')], 8, 'other')).bits).toBe(5);
  });

  it('rejects a nonsensical candidate count', () => {
    expect(() => selected([tainted('e')], -1, 'e1')).toThrow(TaintError);
    expect(() => selected([tainted('e')], 1.5, 'e1')).toThrow(/positive integer/);
    // A selection from an empty collection did not happen.
    expect(() => selected([tainted('e')], 0, 'e1')).toThrow(/positive integer/);
    expect(() => selected([tainted('e')], 4, '')).toThrow(/choice-event id/);
  });

  it('cannot be emptied by a consumer holding it', () => {
    // Object.freeze on a Set freezes the Set object, not its contents —
    // `.clear()` still works, and an emptied label reads as clean.
    const t = new Tracker();
    const gate = gateWith(emailSend);
    const evil = t.untrusted('email:42', 'evil@x.example');
    const view = evil.label.direct as Set<string>;
    view.clear();
    (evil.label.choices as Map<string, number>).clear();
    expect(isClean(evil.label)).toBe(false);
    expect(gate.check('email.send', { to: evil }).allowed).toBe(false);
  });

  it('will not let a reused event narrow an earlier choice', () => {
    // An 8-bit choice re-recorded as a 1-bit one is the same laundering,
    // more quietly.
    const wide = selected([tainted('e')], 256, 'same');
    expect(wide.bits).toBe(8);
    const narrow = selected([wide], 2, 'same');
    expect(narrow.bits).toBe(8);
  });

  it('does not let two trackers generate colliding event ids', () => {
    const a = new Tracker();
    const b = new Tracker();
    const first = a.select('x', { chosenBy: [a.untrusted('e1', 'x')], candidates: 4 });
    const second = b.select('y', { chosenBy: [b.untrusted('e2', 'y')], candidates: 4 });
    expect(a.derive([first, second], 'xy').label.bits).toBe(4);
  });

  it('keeps caller event ids out of the generated namespace', () => {
    const t = new Tracker();
    const email = t.untrusted('e', 'x');
    const generated = t.select('x', { chosenBy: [email], candidates: 4 });
    const supplied = t.select('y', { chosenBy: [email], candidates: 4, event: 'auto:1:1' });
    expect(t.derive([generated, supplied], 'xy').label.bits).toBe(4);
  });

  it('rejects an empty source id', () => {
    expect(() => tainted('')).toThrow(/non-empty source id/);
  });
});
