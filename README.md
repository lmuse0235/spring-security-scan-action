# Spring Boot Security Scan — GitHub Action

**Coding agents make tests pass. Sometimes they do it by opening your API.**
`permitAll()` silences a 403. Deleting `@PreAuthorize` turns a red test green.
`findById` is shorter than `findByIdAndOwner`.

This Action statically scans your Spring Boot sources on every PR and fails the
job when it finds the classic ways an API gets accidentally opened up. Pure
Python standard library, no network calls, no build required, findings appear
as inline PR annotations plus a Markdown report in the job summary.

## Install (30 seconds)

Add `.github/workflows/spring-security-scan.yml`:

```yaml
name: Spring Security Scan
on: [pull_request, push]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: lmuse0235/spring-security-scan-action@v1
        with:
          fail-on: High
```

Ready-made variants: [Maven](examples/workflows/maven.yml) ·
[Gradle, report-only first](examples/workflows/gradle.yml) ·
[multi-module matrix](examples/workflows/multi-module.yml).
No GitHub Actions? The scanner also runs standalone:
`python3 spring_security_scan.py ./my-project --fail-on High`
(source: [lmuse0235/spring-security-scan](https://github.com/lmuse0235/spring-security-scan)).

## Inputs / outputs

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Project directory to scan |
| `fail-on` | `High` | `High` / `Medium` / `Low` fail at or above that severity; `never` = report only |
| `include-tests` | `false` | Also scan `src/test` |
| `report-path` | `spring-security-report.md` | Markdown report location |

Outputs: `findings`, `high`, `report-path` (upload it with `actions/upload-artifact`).

## What it catches (9 checks)

| Rule | Check | Typical severity |
|---|---|---|
| SEC001 | `permitAll` / `ignoring` on broad paths (`/**`, `/admin/**`, `anyRequest()`) | Medium–High |
| SEC002 | Controller method missing `@PreAuthorize` / `@Secured` / `@RolesAllowed` | Low–Medium |
| SEC003 | Likely IDOR: `@PathVariable` id straight into `findById`/`deleteById`, no owner check | Medium–High |
| SEC004 | Likely mass assignment: JPA entity used directly as `@RequestBody` | Medium |
| SEC005 | Passwords / tokens / secrets written to logs | Medium |
| SEC006 | Hardcoded passwords, API keys, AWS keys, private keys (masked in report) | High |
| SEC007 | CORS `allowedOrigins("*")` together with `allowCredentials(true)` | High |
| SEC008 | Actuator over-exposure (`*`, `env`, `heapdump`, …) | Medium–High |
| SEC009 | CSRF protection disabled | Medium |

## Example output

Scanning [`examples/vulnerable`](examples/vulnerable) (exit code **1**):

```
Scanned 3 files under examples/vulnerable: 9 findings (High 5 / Medium 4 / Low 0).
::error file=src/main/java/com/example/shop/OrderController.java,line=23,title=SEC003 …::[High] @DeleteMapping("/{id}")
::error file=src/main/java/com/example/shop/SecurityConfig.java,line=17,title=SEC001 …::[High] .requestMatchers("/admin/**").permitAll()
::error file=src/main/java/com/example/shop/SecurityConfig.java,line=18,title=SEC001 …::[High] .anyRequest().permitAll());
::error file=src/main/resources/application.properties,line=4,title=SEC008 …::[High] management.endpoints.web.exposure.include=*
```

The same app after fixes ([`examples/fixed`](examples/fixed)) passes with
`fail-on: High` (exit **0**); the only remaining finding is the intentional
login/health `permitAll` at Medium. Report text is Traditional Chinese with
file:line, explanation, and a concrete fix for every finding.

## Honest limits

Static heuristics, not a penetration test: expect false positives (authorization
living in an interceptor) and false negatives (logic flaws, cross-file flows).
No findings ≠ secure. It never runs your code or touches the network; scan only
code you own or are authorized to test.

## Tests

```bash
python3 -m unittest discover -s tests -v   # exit-code contract on the examples
```

MIT licensed. Companion PR-diff checker for Chainguard Checks: Spring Guard.
