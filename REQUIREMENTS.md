# Requirements & Design Notes

## Motivation

Enterprises commonly require periodic password rotation. Changing a
password and then typing it correctly on the first real login attempt is
harder than it sounds, especially for long or complex passwords. Get it
wrong enough times and you're locked out, waiting on IT — a real
productivity killer. This tool lets you rehearse a new password dozens of
times, with immediate feedback, before it becomes your actual password.

**Scope:** this is a memorization aid, not a password strength checker.
It assumes you've already picked a password that satisfies whatever
policy your organization requires, and it never judges the password's
quality. Every feature — stats, live ticks, pass/fail — exists to answer
one question: *can you reliably reproduce this exact password from
memory?* It does not evaluate, score, or advise on password strength or
policy compliance, and never will — that's explicitly out of scope.

## Requirements

- Prompt for the new password twice up front (standard "confirm password"
  pattern) before starting practice.
- Practice by re-typing the password a configurable number of times,
  between 20 and 50 attempts (default 20).
- All password input must be hidden — never echoed to the terminal.
- After each attempt, show secondary signal without revealing the
  password itself: length, and counts of uppercase letters, lowercase
  letters, digits, symbols, and spaces.
- While typing each practice attempt, show a live checklist (✓/✗) on its
  own line above a stable prompt line, updating on every keystroke — one
  entry per stat category, ticking when that category's count currently
  matches the real password's. Checked against the actual password,
  never a generic policy (see Scope above). Falls back to a plain hidden
  prompt (no live checklist) when stdin/stdout aren't a real terminal.
- Report a final summary: successful attempts vs. total attempts.

## Security Considerations

- **Never written to disk.** The password is not saved, logged, or cached
  in any file, at any point.
- **Not stored as plaintext.** After the initial confirmation, the
  password is immediately hashed (SHA-256 with a random per-run salt).
  From then on, every practice attempt is hashed the same way and
  compared against that hash using a constant-time comparison
  (`hmac.compare_digest`) — the original plaintext is never kept around
  for comparison.
- **Plaintext lifetime is minimized.** Each plaintext variable (the
  initial entry, the confirmation, each practice attempt) is deleted
  immediately after it's hashed, with a `gc.collect()` nudge afterward.
- **Honest limitation:** Python cannot guarantee that an immutable `str`
  object is scrubbed from process memory the instant it's deleted — the
  interpreter may leave copies in memory until they're overwritten or the
  process exits. True zero-retention isn't achievable in pure Python for
  a program that must compare what you type against what you set.
  Exposure is minimized (no disk, no logs, hashed as soon as possible,
  references dropped immediately), but this is best-effort hygiene, not a
  formal guarantee. If that residual risk matters to you, run this on a
  machine you trust and close the terminal when you're done.
- No network access, no third-party dependencies — only the Python
  standard library.
