# VulDB submission form — Druid WallFilter locale deny-list bypass

## Vendor
Alibaba Group (alibaba/druid)

## Product
Druid (JDBC connection pool and SQL firewall / WallFilter), `com.alibaba:druid`

## Affected versions
1.2.20, 1.2.24, 1.2.26, 1.2.28 (current release); earlier 1.x releases share the code path and are expected to be affected. Unfixed as of 1.2.28.

## Vulnerability class
Improper Handling of Case Sensitivity leading to incomplete-blacklist bypass of the SQL firewall.

## Title
Alibaba Druid WallFilter deny-list bypass under Turkish locale via locale-sensitive toLowerCase()

## CVSS v3.1 vector
`CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N`

## CVSS v3.1 base score
5.3 (Medium)

## Scoring rationale
- AV:N — the SQL carrying the payload arrives over the network through the application.
- AC:H — exploitation requires the JVM to run under a `tr-TR`-family default locale and an upstream concatenation-based SQL injection point that relies on WallFilter; these are non-standard, attacker-uncontrollable conditions.
- PR:L — the attacker must reach a business function that reaches the injection point (low-privilege account sufficient).
- UI:N — no victim interaction.
- S:U — scope unchanged.
- C:H — with a reachable injection point, the bypass enables arbitrary file read / metadata dump through LOAD_FILE / INFORMATION_SCHEMA.
- I:N / A:N — the bypass itself does not directly modify data or affect availability.
- If a deployment uses an unauthenticated injection point, PR becomes N and the score rises to 5.9; the authenticated-reachable case is used conservatively.

## CWE
CWE-178 (Improper Handling of Case Sensitivity); secondary CWE-184 (Incomplete Blacklist), CWE-20.

## Summary
Druid's WallFilter normalizes both its deny-list entries and runtime SQL identifiers with the default-locale `String.toLowerCase()`. Under Turkish locale the uppercase `I` folds to dotless `ı` instead of `i`, so uppercase `LOAD_FILE` becomes `load_fıle` and `INFORMATION_SCHEMA` becomes `ınformatıon_schema`; neither matches the lowercase blacklist entries. The firewall therefore allows SQL that MySQL executes identically to the blocked lowercase form, defeating the SQL-injection control. Lowercase forms remain blocked in both locales, isolating the cause to the locale-specific fold. The same codebase already uses `toLowerCase(Locale.ROOT)` elsewhere, confirming an omission.

## Reproduction
See `pocs/LocaleBypassVerify.java` and `pocs/LocaleMatrix.java`. Build and run under JDK 17 with the official Druid jar:

```
javac -cp druid-1.2.28.jar LocaleBypassVerify.java
# Root locale control
java -Duser.language=en -Duser.country=US -cp "druid-1.2.28.jar:." LocaleBypassVerify
# Turkish locale attack
java -Duser.language=tr -Duser.country=TR -cp "druid-1.2.28.jar:." LocaleBypassVerify
```

Key observable result:
- ROOT: `... FROM INFORMATION_SCHEMA.TABLES` -> V=1 BLOCKED (deny schema), `name=LOAD_FILE('/etc/passwd')` -> V=1 BLOCKED (deny function).
- tr-TR: the same two statements -> V=0 ALLOWED; the lowercase equivalents remain V=1 BLOCKED.
- API probe: `checkDenyFunction("LOAD_FILE")` returns false under ROOT but true under tr-TR; `checkDenySchema("INFORMATION_SCHEMA")` likewise.

Version matrix (`pocs/LocaleMatrix.java`) confirms the behaviour on 1.2.20, 1.2.24, 1.2.26 and 1.2.28.

## Root cause
`WallVisitorUtils.readFromInputStream()` loads deny-list entries via `line.toLowerCase()`; `WallVisitorUtils.checkFunction()` computes `methodName = x.getMethodName().toLowerCase()`; `WallProvider.checkDenyFunction()` and `checkDenySchema()` fold again with default-locale `toLowerCase()` and test set membership. All of these use the JVM default locale. Under `tr-TR`, `I` (U+0049) maps to `ı` (U+0131), breaking equality with the stored lowercase ASCII entries. The locale-safe overload `toLowerCase(Locale.ROOT)` already appears in `SQLParserUtils` and `SQLASTOutputVisitor` in the same tree.

## Impact
Bypass of the WallFilter SQL-injection deny lists for dangerous functions and system schemas. Where an application relies on WallFilter as its SQLi mitigation and has a concatenation-based injection point, an attacker can use uppercase `LOAD_FILE` (arbitrary file read with FILE privilege) or `INFORMATION_SCHEMA` (metadata enumeration) to extract data. The firewall records no violation, so alerting is silent. Requires an affected locale and an upstream injection point; no direct integrity or availability impact is asserted.

## Fix
Replace all security-relevant default-locale `toLowerCase()` calls in the `com.alibaba.druid.wall` package with `toLowerCase(Locale.ROOT)` (deny-list loading, checkFunction, checkFunctionInTableSource, checkDenyFunction, checkDenySchema, MySqlWallVisitor variant handling, WallConfig table normalization). Add a regression test that sets `Locale.setDefault(new Locale("tr","TR"))` and asserts violations for uppercase `INFORMATION_SCHEMA` and `LOAD_FILE`. Use parameterized queries rather than relying solely on WallFilter.

## References
- Upstream repository: https://github.com/alibaba/druid
- WallConfig / WallFilter reference: https://github.com/alibaba/druid/wiki/%E9%85%8D%E7%BD%AE-wallfilter
- Java `String.toLowerCase()` locale sensitivity (Oracle JavaDocs): https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/lang/String.html#toLowerCase()

## Deduplication
Distinct from: (1) the already-reported Druid SQL-parser recursion DoS (CNNVD-2026-33604140, CWE-674) — different component and impact; (2) CSNC-2019-022 comment bypass, fixed in 1.1.20; (3) backtick function-name bypass and INTO OUTFILE bypass published in zast-ai/vulnerability-reports; (4) `current_user` without parentheses; (5) StatView stored XSS. No public CVE/CNVD covers locale-dependent case folding in Druid's wall package. No CVE assigned at time of submission.

## Reporter
Xinyu.Su — Information Engineering University, Zhengzhou, China — xinyu.su@zut.edu.cn
