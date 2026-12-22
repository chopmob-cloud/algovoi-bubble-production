# Supply chain and reproducible packaging (Stage 5)

This private package is deliberately small: its wheel declares only
`cryptography==51.0.1`, with `cffi==2.0.0` pinned in `requirements.lock`. The
frozen public Bubble v1.0.0 source that supplies PQC primitives is a separate
pinned input and is not vendored into this repository.

## Gate

Run from the repository root with a fixed release timestamp:

```sh
SOURCE_DATE_EPOCH=1767225600 python scripts/supply_chain_check.py
```

The check performs four steps:

1. Every non-comment line in `requirements.lock` must be an exact `==` pin.
2. `pip-audit -r requirements.lock --strict` must report no known
   vulnerabilities.
3. `detect-secrets scan` runs over the tracked tree (excluding the baseline
   itself) and its JSON results are compared with `.secrets.baseline`; any
   finding not already audited there fails the gate, and the baseline file is
   never rewritten. The baseline carries one audited test-fixture match in
   `tests/test_tls_revocation.py` marked `is_secret: false`.
   `requirements.lock` must be a complete exact-pinned closure and must agree
   with `evidence/sbom.cdx.json`, which must be present and valid CycloneDX.
4. The wheel and sdist are built twice with setuptools 84.1.0 and
   `SOURCE_DATE_EPOCH`; the sdist is normalised (member mtimes, ownership and
   gzip mtime fixed) before its SHA-256 is compared. Both hashes must match.

`evidence/sbom.cdx.json` is the CycloneDX SBOM emitted by
`pip-audit -r requirements.lock -f cyclonedx-json`; it covers the declared
runtime dependency closure and is regenerated when `requirements.lock`
changes.

After the build, `scripts/artifact_audit.py` inspects both artefacts. It
rejects test, evidence or deploy paths in the sdist (the sdist prunes them via
`MANIFEST.in`), local filesystem path markers, and private-key markers. The
gate prints `ARTEFACT_AUDIT ok` only when both artefacts pass.

The build and scan gate is local only. No artefact is published to PyPI and no
new Bubble version or tag is created. The r12 v1.0.0 release was updated in
place: code `687e762`, tag point `9335a73`, wheel sha256
`631c892c3d20412cedce08fccda2ba92e401096e9fd2cd76c5c76873925df37b`.
