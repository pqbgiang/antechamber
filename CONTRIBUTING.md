# Contributing

Small, tested changes are easiest to review.

- Standard library only. A new dependency needs a very good reason.
- Every change comes with a test, and a security fix starts with a failing test that shows the leak.
- Keep the core free of I/O (sinks and importers are the only places that read or write).
- `python -m unittest discover -s tests` must pass on Python 3.10 and newer.
- Behaviour that changes what may leave (profiles, the gate) needs a note in `CHANGELOG.md`.
- Please do not post real secrets, customer data or private hostnames in issues or tests: use obviously fake values.

By contributing you agree that your contribution is licensed under Apache-2.0.
