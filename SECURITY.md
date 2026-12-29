# Security policy

antechamber is a security control, so a bypass is a vulnerability. Examples: a value that should be blocked or dropped but reaches a package; a way to make two names share a code; a ledger change that verifies; a trace that reveals a source to a viewer who should not see it.

**Report privately.** Use GitHub's "Report a vulnerability" (Security tab, private advisory) on this repository. Please do not open a public issue for a bypass. Include a small input that shows it. You will get an answer within a few days, and a fix and credit (if you want it) once it is released.

**Scope.** This library only. It cannot make a model provider safe, and it is one layer, not the whole defence: it is meant to sit beside least-privilege tools, human approval of changes and logging. Known limits are listed in the README under "What it does not claim".

Supported: the latest release.

**Using the library safely:** keep the per-scope salt and the ledger signing key out of the repository and out of logs (never commit them), give the gate every secret you hold, and treat `refs` and the resolver as trusted-side only.
