# Changelog

## 0.2.0
- Strict strings: a string field must be declared `enums`, `tokens` or `text`; undeclared strings are dropped (was: any short alphanumeric text passed).
- Exact times are never sent without `now`.
- Codes are 8 characters; a collision raises `CodeCollision` instead of silently merging two names. `Resolver.learn_evidence` rebuilds a resolver from evidence.
- Gate: hex digests, UUIDs and commit URLs no longer block; `password is ...` text blocks; `Gate.extended`; the names a projection replaced are added to the gate.
- New: `Ledger` (hash chain, optional signature, file and memory sinks), `walk`/`calls_using` (trace back), `effective` policy, `sarif.from_sarif`, `schema`,
  `otel.span`, `prov.to_prov`, `compact`/`estimate_tokens`, `testkit.validate`/`ab_compare`, `python -m antechamber`.

## 0.1.0
- Evidence, profiles, stable codes, projection, egress gate, leak test kit.
