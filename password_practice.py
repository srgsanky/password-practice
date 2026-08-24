#!/usr/bin/env python3
"""
password_practice.py — drill a newly-changed password into muscle memory
before you get locked out of everything and have to call IT.

Security notes (read once, then forget about it):
  * The password is NEVER written to disk, logged, printed, or echoed to
    the terminal. All input uses getpass, which suppresses echo.
  * The password itself is only held in memory for the brief moment needed
    to hash it. From then on, only a salted SHA-256 hash is kept — every
    later attempt is hashed the same way and compared to that hash, not to
    the original plaintext. Comparisons use hmac.compare_digest to avoid
    timing side-channels.
  * Plaintext variables are `del`-ed as soon as they're hashed, and a
    gc.collect() is nudged afterwards. Caveat: CPython cannot guarantee
    immediate, deterministic scrubbing of immutable str objects from
    memory — this is best-effort hygiene, not a formal guarantee. Fully
    avoiding any in-memory plaintext isn't possible for a program that
    must compare what you type against what you originally set.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import hmac
import os
import secrets
import select
import sys
from dataclasses import dataclass
from getpass import getpass

try:
    import termios
    import tty

    _HAS_TERMIOS = True
except ImportError:  # non-POSIX platform (e.g. Windows)
    _HAS_TERMIOS = False

MIN_ROUNDS = 20
MAX_ROUNDS = 50
DEFAULT_ROUNDS = 20

USE_COLOR = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    if not USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def green(text: str) -> str:
    return _c("32", text)


def red(text: str) -> str:
    return _c("31", text)


def bold(text: str) -> str:
    return _c("1", text)


def dim(text: str) -> str:
    return _c("2", text)


@dataclass(frozen=True)
class PasswordStats:
    length: int
    uppercase: int
    lowercase: int
    digits: int
    symbols: int
    spaces: int

    def render(self) -> str:
        return (
            f"length={self.length} "
            f"upper={self.uppercase} lower={self.lowercase} "
            f"digits={self.digits} symbols={self.symbols} spaces={self.spaces}"
        )


def compute_stats(password: str) -> PasswordStats:
    length = len(password)
    uppercase = sum(1 for ch in password if ch.isupper())
    lowercase = sum(1 for ch in password if ch.islower())
    digits = sum(1 for ch in password if ch.isdigit())
    spaces = sum(1 for ch in password if ch.isspace())
    symbols = length - uppercase - lowercase - digits - spaces
    return PasswordStats(length, uppercase, lowercase, digits, symbols, spaces)


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.sha256(salt + password.encode("utf-8")).digest()


TICK_FIELDS = ("length", "uppercase", "lowercase", "digits", "symbols", "spaces")
TICK_LABELS = {
    "length": "length",
    "uppercase": "upper",
    "lowercase": "lower",
    "digits": "digits",
    "symbols": "symbols",
    "spaces": "spaces",
}


def render_ticks(current: PasswordStats, target: PasswordStats) -> str:
    """A live checklist of which stat categories currently match the
    target password — a memorization aid, not a strength check."""
    parts = []
    for field in TICK_FIELDS:
        ok = getattr(current, field) == getattr(target, field)
        mark = green("✓") if ok else red("✗")
        parts.append(f"{mark} {TICK_LABELS[field]}")
    return "  ".join(parts)


def _live_input_supported() -> bool:
    return _HAS_TERMIOS and sys.stdin.isatty() and sys.stdout.isatty()


def _drain_escape_sequence(fd: int) -> None:
    """Swallow the bytes of an arrow/function-key escape sequence so they
    don't get treated as printable characters and land in the buffer."""
    while select.select([fd], [], [], 0.01)[0]:
        os.read(fd, 1)


def read_password_live(prompt: str, target_stats: PasswordStats) -> str:
    """Read a hidden password character-by-character, redrawing a live
    per-category checklist (against target_stats) after every keystroke.

    Falls back to a plain hidden getpass() read — no live checklist —
    when raw terminal control isn't available (piped input, a
    non-interactive shell, or a non-POSIX platform)."""
    if not _live_input_supported():
        return getpass(prompt)

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    buf: list[str] = []
    first_draw = True

    def redraw() -> None:
        # Two lines: a live stats checklist above a stable prompt line,
        # so the cursor always rests right after the prompt, like a
        # normal input line, while the checklist updates above it.
        nonlocal first_draw
        ticks = render_ticks(compute_stats("".join(buf)), target_stats)
        stats_line = f"Stats: {ticks}"
        if first_draw:
            first_draw = False
        else:
            sys.stdout.write("\x1b[1A\r\x1b[K")
        sys.stdout.write(f"{stats_line}\n\r\x1b[K{prompt}")
        sys.stdout.flush()

    try:
        tty.setcbreak(fd)
        redraw()
        while True:
            ch = os.read(fd, 1).decode("utf-8", errors="ignore")
            if ch in ("\r", "\n"):
                break
            elif ch in ("\x7f", "\x08"):
                if buf:
                    buf.pop()
            elif ch == "\x03":
                raise KeyboardInterrupt
            elif ch == "\x04":
                if not buf:
                    raise EOFError
            elif ch == "\x1b":
                _drain_escape_sequence(fd)
            elif ch.isprintable():
                buf.append(ch)
            redraw()
        sys.stdout.write("\n")
        sys.stdout.flush()
        return "".join(buf)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


def resolve_rounds(cli_value: int | None) -> int:
    value = DEFAULT_ROUNDS if cli_value is None else cli_value
    if not (MIN_ROUNDS <= value <= MAX_ROUNDS):
        sys.exit(
            f"--rounds must be between {MIN_ROUNDS} and {MAX_ROUNDS} "
            f"(got {value})"
        )
    return value


def setup_password() -> tuple[bytes, bytes, PasswordStats]:
    """Ask for the password twice, confirm they match, and return
    (salt, hash, stats) — the plaintext is discarded immediately after.
    The stats (counts only, no characters) are kept so practice attempts
    can be checked against them."""
    print(bold("Setup: enter the password you want to practice."))
    print(dim("Input is hidden — nothing will appear as you type.\n"))

    while True:
        first = getpass("New password: ")
        second = getpass("Confirm password: ")

        if first != second:
            print(red("Those didn't match. Let's try again.\n"))
            del first, second
            continue

        salt = secrets.token_bytes(16)
        digest = hash_password(first, salt)

        stats = compute_stats(first)
        del first, second
        gc.collect()

        print(green("\nPassword captured.") + f" Stats: {stats.render()}\n")
        return salt, digest, stats


def run_practice(
    salt: bytes, digest: bytes, target_stats: PasswordStats, rounds: int
) -> tuple[int, int]:
    successes = 0
    attempts = 0

    print(bold(f"Practice time: {rounds} attempts. Ctrl+C to stop early.\n"))
    print(dim("The checklist below updates live as you type.\n"))

    try:
        for i in range(1, rounds + 1):
            attempt = read_password_live(f"[{i}/{rounds}] Type the password: ", target_stats)
            attempts += 1

            stats = compute_stats(attempt)
            attempt_digest = hash_password(attempt, salt)
            ok = hmac.compare_digest(attempt_digest, digest)
            del attempt
            gc.collect()

            if ok:
                successes += 1
                result = green("CORRECT")
            else:
                result = red("INCORRECT")

            print(f"  {result}  {dim(stats.render())}\n")
    except (KeyboardInterrupt, EOFError):
        print("\n" + dim("Stopped early."))

    return successes, attempts


def print_summary(successes: int, attempts: int) -> None:
    print("\n" + bold("Summary"))
    if attempts == 0:
        print("No attempts made.")
        return
    rate = 100.0 * successes / attempts
    print(f"  Successful attempts: {successes}/{attempts} ({rate:.0f}%)")
    if rate == 100:
        print(green("  You've got it down. Go change your password with confidence."))
    elif rate >= 80:
        print(green("  Looking solid. A few more reps wouldn't hurt."))
    else:
        print(red("  Keep practicing before you commit to this password."))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Practice typing a new password before it's set for real, "
        "so you don't lock yourself out. Nothing is ever written to disk.",
    )
    parser.add_argument(
        "-r",
        "--rounds",
        type=int,
        default=None,
        help=f"number of practice attempts ({MIN_ROUNDS}-{MAX_ROUNDS}, "
        f"default {DEFAULT_ROUNDS})",
    )
    args = parser.parse_args()

    rounds = resolve_rounds(args.rounds)
    salt, digest, target_stats = setup_password()
    successes, attempts = run_practice(salt, digest, target_stats, rounds)
    print_summary(successes, attempts)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nAborted.")
        sys.exit(1)
