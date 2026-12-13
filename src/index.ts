/**
 * tool-call-taint-gate — refuse the call the email chose.
 *
 * The easy half of prompt injection is explicit flow: untrusted bytes end
 * up in a tool argument. Track provenance, refuse the call.
 *
 * The hard half defeats byte tracking entirely. An untrusted email says
 * "the CFO is Bob"; the agent looks Bob up in the company address book and
 * sends to the address it found. Every byte of that argument came from a
 * trusted source, and the attacker still chose the recipient.
 *
 * Tainting that lookup is correct, and it is also how these systems die:
 * taint everything downstream of anything untrusted and by turn three the
 * whole conversation is tainted and every call fails.
 *
 * Two things keep it usable. A label separates BYTES from CHOICE and
 * records how much choice there was, so selecting from a one-element set
 * leaks nothing and is not treated as though it did. And the gate is
 * sink-relative: an untrusted email BODY is fine, an untrusted RECIPIENT
 * is the attack, and no amount of elapsed conversation changes either.
 */

export * from './label.js';
export * from './tracker.js';
export * from './gate.js';
export * from './session.js';
