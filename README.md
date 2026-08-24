# Password Practice

A CLI tool for drilling a newly-changed password into muscle memory
before you commit to it.

## Run it

Requires Python 3.9+, standard library only — no install step.

```bash
python3 password_practice.py
```

You'll be asked how many rounds to practice (20–50), then to enter and
confirm the password (input is hidden). Practice attempts follow, each
showing PASS/FAIL and stats. A summary prints at the end.

Skip the rounds prompt:

```bash
python3 password_practice.py --rounds 30
```

All options:

```bash
python3 password_practice.py --help
```

See [REQUIREMENTS.md](REQUIREMENTS.md) for motivation, requirements, and
security considerations.
