# Disclosure policy

1. All entries in this repository are under coordinated disclosure. Reproducers
   are for maintainer verification only.
2. Do not publish PoCs, sanitizer logs or wire payloads before the maintainers
   confirm a fix or agree a disclosure date.
3. Do not self-assign CVE identifiers. Identifier requests go through the
   product's CNA or through VulDB after the deduplication check.
4. Keep the repository private until the agreed disclosure date. A tag is used
   to freeze an immutable reference once a CVE/GHSA is assigned.

## Deduplication before submission

For each entry, search cve.org, NVD, VulDB and the upstream security-advisory
list for the product plus the affected function. If a CVE or GHSA already covers
the same root cause, submit only supplementary information and do not request a
new identifier.

## Third-party CNA scope

Entries 7–10 fall under upstream CNA processes (HAProxy, Asterisk, Eclipse
Foundation). Report there first. VulDB will coordinate or transfer the case if
another CNA has priority.
