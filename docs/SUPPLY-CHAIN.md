# Supply chain and reproducible packaging (Stage 5)

This package is deliberately small: its wheel declares only
`cryptography==51.0.1`, with `cffi==2.0.0` pinned in `requirements.lock`. The
pinned public Bubble v1.0.1 source that supplies PQC primitives is a separate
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
   gzip mtime fixed) and written in pax tar format before its SHA-256 is
   compared. Both hashes must match.

`evidence/sbom.cdx.json` is the CycloneDX SBOM emitted by
`pip-audit -r requirements.lock -f cyclonedx-json`; it covers the declared
runtime dependency closure and is regenerated when `requirements.lock`
changes.

After the build, `scripts/artifact_audit.py` inspects both artefacts. It
rejects test, evidence or deploy paths in the sdist (the sdist prunes them via
`MANIFEST.in`), local filesystem path markers, and private-key markers. The
gate prints `ARTEFACT_AUDIT ok` only when both artefacts pass.

**No artefact is published for 0.1.2.** The build and scan gate runs locally
before any release. PyPI 0.1.0 remains a yanked release (an exact `==0.1.0` pin
can still resolve it) and the 0.1.2 source release is private; no new package
was published to PyPI or npm. The previously published 0.1.0 sdist contains GNU
tar headers and PyPI accepted it with a deprecation notice; that yanked 0.1.0
artefact remains unchanged. Future builds use pax tar format. The v1.0.0 release
was updated in place to r12 + F4/F5: code `84a9320`, tag point `9c0b1843`,
wheel sha256
`4a8be00c7d7309dad47aa25250caa87419e78fed144e2b9d38dba6a4b3cf9d1a`. The v1.0.1
release pins code commit `da3bfef`, tag point `c6ee5ba` and wheel sha256
`c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147`.
