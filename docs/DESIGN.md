# Design notes and limits

## Where this sits

The frozen public Bubble v1.0.0 release remains at commit `1f92c38` (r11) and is
not modified by this package. The package is a post-v1, private production
strand: its modules add policy and visibility around ERA custody rather than
changing key derivation, the seal format or I9.

## Threat model for the three slices

- **Germline/soma** separates governance from operational use. The germline key
  can approve a rotation or sign a veto over an action digest. It cannot derive
  the soma root or era keys. A soma compromise still exposes every era derived
  from that root until rotation is applied, and old ciphertext needs re-sealing
  before the old root is retired.
- **Amphibious quorum** requires approvals from both configured phases and from
  distinct custody domains. The approval payload is bound to request id, action
  digest, era, nonce, approver id, domain and phase, and the verifier rejects
  self-reported phase mismatches, duplicates, stale eras, tampered payloads and
  a registry that repeats one public key across entries.
- **Foam margin** computes how many distinct domains must be compromised to
  reach the share threshold. A concentrated distribution is refused even if the
  raw count meets the threshold. The calculation is static over supplied
  weights; it is not a live probe and does not reshare anything. Non-finite
  totals and numbers too large to represent as finite floats are refused.
- **Surfacing and burst receipts** make custody activity visible. Missing
  surfacing quarantines a domain and raises a rotation alarm. It never destroys
  a share and never blocks I9. Burst receipts bind the end of an authority to
  the custodian key, era, commitment, counter and a non-empty bounded reason;
  duplicates of a custodian public key across domains are refused at registry
  construction.

## What is explicitly rejected or deferred

- Changing HKDF salt/info or era derivation on an attack event; destroying shares
  on heartbeat silence; multiple active roots; chaotic iteration in key paths;
  and HSM/TEE dependency as a prerequisite.
- Automatic destruction from an observed contradiction (the "cavitation"
  proposal) is not implemented: a bug could burn an era and it conflicts with
  destruction-by-quorum semantics.
- External witness operation, threshold governance ceremonies and an
  out-of-process broker are follow-on production work; the anchor callable and
  single in-memory key pairs here are test seams, not production assurance.
