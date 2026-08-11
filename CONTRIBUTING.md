# Contributing to python-siem

Thanks for your interest in contributing! This project focuses exclusively on
**defensive** security monitoring, detection, and investigation. Contributions
that add offensive capabilities (exploitation, credential theft, malware
deployment, evasion of security controls) will not be accepted.

## Getting started

```bash
git clone https://github.com/<your-org>/python-siem.git
cd python-siem
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
pytest
```

## Development workflow

1. Fork the repository and create a feature branch.
2. Make your changes, following the code style below.
3. Add or update tests - PRs without tests for new behavior will be asked for changes.
4. Run the full check suite locally:
   ```bash
   ruff check .
   mypy siem --ignore-missing-imports
   python -m siem rules validate
   pytest --cov=siem
   ```
5. Open a pull request using the provided template.

## Code style

- Python 3.12+, PEP 8, full type hints on public functions.
- Keep functions small and single-purpose; prefer composition over large classes.
- Docstrings on modules and non-trivial functions explaining *why*, not just *what*.
- No hard-coded secrets, real hostnames, real IP addresses, or personal data anywhere
  in code, tests, fixtures, or documentation. Use RFC 5737 documentation IP ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) for examples.
- All database queries go through SQLAlchemy's ORM/query builder - no raw
  string-interpolated SQL.

## Adding a detection rule

New rules live in `rules/*.yaml` and are validated against the schema in
`siem/models/rule.py`. See `docs/detection-rules.md` for the full field
reference. Please:
- Use a unique, descriptive `id` (e.g. `AUTH-BRUTE-002`).
- Include a clear `description` explaining what behavior is detected and why
  it matters.
- Use example/placeholder indicators only (no real attacker infrastructure).
- Add a test in `tests/test_detection.py` demonstrating the rule fires (and,
  ideally, that it doesn't fire on benign activity).

## Reporting bugs / requesting features

Please use the issue templates under `.github/ISSUE_TEMPLATE/`.

## Code of conduct

Be respectful and constructive. This project exists to help defenders; please
keep discussion focused on that goal.
