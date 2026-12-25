# Security policy

## Scope

This repository develops the optional post-v1 production control layer
around the frozen AlgoVoi Bubble v1.0.1 core. It is under development; PyPI
0.1.0 remains yanked and no new package has been published.

In scope:

- a privileged path that fails open rather than closed, including deployment
  profile checks, broker request authentication, audit anchoring, witness
  monotonicity, ceremony approval handling or rotation authorisation
- a defect that lets an unauthorised caller obtain a signature, key, root or
  scoped ceremony result
- audit, witness or rotation evidence that can be forged, replayed, truncated
  or made to misreport a refusal
- a claim in the documentation that is not supported by the committed tree and
  its tests
- secrets committed to the repository or its history

Out of scope:

- the security of the underlying standards or their hardness assumptions
- claims of FIPS 140-3 or CAVP certification, hardware roots of trust, formal
  verification or side-channel resistance: this project makes none of them
- the operational security of a host that runs a copy of this code
- social engineering, denial of service against third-party hosts, and reports
  produced solely by an automated scanner without a demonstrated impact

## Reporting

Use GitHub private vulnerability reporting on this repository (Security tab,
"Report a vulnerability") where available. Please do not open a public issue
for a vulnerability.

Include the affected file and commit SHA, a description of the defect, and the
smallest reproduction you can give: a command, a test or a script. If you have
a suggested fix, send it in the advisory rather than as a pull request.

## What happens next

Acknowledgement within 5 working days, and an assessment with a fix plan or a
reason for closing as out of scope. No paid bounty is offered. Disclosure
follows the advisory once a fix is available.

## Supported versions

Only the current `main` branch is supported while the production line is under
development. The frozen public `algovoi-bubble` v1.0.1 release is supported in
its own repository.
