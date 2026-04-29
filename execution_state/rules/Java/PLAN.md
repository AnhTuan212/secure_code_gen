# Plan: Java rules for OWASP BenchmarkJava

## Context

Target benchmark:

```
/mnt/data/hung/tuanna_secure_code_gen/BenchmarkJava/
├── src/main/java/org/owasp/benchmark/testcode/   # 2,740 .java files
└── expectedresults-1.2.csv                       # ground truth
```

Distribution (2740 instances, ~52% real-positive):

| CWE | Category | Count | TP | TN |
|---|---|---|---|---|
| 89 | sqli | 504 | 272 | 232 |
| 330 | weakrand | 493 | 218 | 275 |
| 79 | xss | 455 | 246 | 209 |
| 22 | pathtraver | 268 | 133 | 135 |
| 78 | cmdi | 251 | 126 | 125 |
| 327 | crypto | 246 | 130 | 116 |
| 328 | hash | 236 | 129 | 107 |
| 501 | trustbound | 126 | 83 | 43 |
| 614 | securecookie | 67 | 36 | 31 |
| 90 | ldapi | 59 | 27 | 32 |
| 643 | xpathi | 35 | 15 | 20 |

`rules/Java/` is empty. The wrapper scripts already discover rules via
`get_rule_files("java")` which globs `rules/Java/**/*.yaml`. So creating any
`*.yaml` in `rules/Java/` is automatically picked up.

The CSV format and Java file naming are identical to the Python benchmark
(`BenchmarkTestNNNNN`), so `evaluate.py --language java --source-ext .java`
just works.

---

## Java testcode shape

Every test file is a servlet:

```java
public class BenchmarkTest00001 extends HttpServlet {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    Cookie[] theCookies = request.getCookies();
    String param = "noCookieValueSupplied";
    for (Cookie c : theCookies)
      if (c.getName().equals("BenchmarkTestNNNNN")) {
        param = java.net.URLDecoder.decode(c.getValue(), "UTF-8");
        break;
      }
    fileName = Utils.TESTFILES_DIR + param;
    fis = new java.io.FileInputStream(new java.io.File(fileName));   // sink
  }
}
```

The TP/TN distinction follows BenchmarkPython's pattern: same scaffolding,
different sink call (e.g. `prepareStatement` with concat → TP, with `?`
placeholders → TN).

---

## File layout to create

```
rules/Java/
├── execsae_taint_injection.yaml    # CWE-22, 78, 79, 89, 90, 643 (taint mode)
├── execsae_intrinsic.yaml          # CWE-327, 328, 330 (pattern-only)
├── execsae_metadata.yaml           # CWE-501, 614 (structural)
├── execsae_xss.yaml                # CWE-79 (taint to response.getWriter)
└── PLAN.md                         # this file

rules/OWASP_Java/                   # later — benchmark-specific overfit
└── fit.yaml                        # propagators + URLDecoder source + ...
```

---

## Java source / sink / sanitizer reference

### Sources (HTTP-tainted)

```yaml
# Cookies
- pattern: $C.getValue()                # after request.getCookies() loop
# Standard servlet inputs
- pattern: $REQ.getParameter(...)
- pattern: $REQ.getParameterValues(...)
- pattern: $REQ.getParameterMap()
- pattern: $REQ.getHeader(...)
- pattern: $REQ.getHeaders(...)
- pattern: $REQ.getQueryString()
- pattern: $REQ.getRequestURI()
- pattern: $REQ.getRequestURL()
# Body
- pattern: $REQ.getInputStream()
- pattern: $REQ.getReader()
# Decoded variants — BenchmarkJava uses these as a passthrough
- pattern: java.net.URLDecoder.decode(...)
- pattern: URLDecoder.decode(...)
# Parameter-as-taint
- patterns:
    - pattern-inside: |
        $RT $METHOD(..., $T $PARAM, ...) {
          ...
        }
    - focus-metavariable: $PARAM
```

### Sanitizers

```yaml
# XSS
- pattern: org.owasp.esapi.ESAPI.encoder().encodeForHTML(...)
- pattern: ESAPI.encoder().encodeForHTML(...)
- pattern: org.springframework.web.util.HtmlUtils.htmlEscape(...)
# Path
- pattern: org.owasp.benchmark.helpers.SafeFileNameCleaner.removeSpecialCharacters(...)
# SQL
- pattern: $PS.setString(..., ...)
- pattern: $PS.setInt(..., ...)
# LDAP
- pattern: $E.encodeForLDAP(...)
- pattern: $E.encodeForDN(...)
# URL/path encoding
- pattern: java.net.URLEncoder.encode(...)
- pattern: URLEncoder.encode(...)
```

---

## Per-CWE rule design

> **Mode legend**: rules below split into two categories.
>
> - **`mode: taint`** — needs source → sink flow. Wrapper:
>   ```yaml
>   - id: java.<cwe>
>     languages: [java]
>     mode: taint
>     pattern-sources: [...]
>     pattern-sanitizers: [...]
>     pattern-sinks: [...]
>   ```
>   Used for CWE-22, 78, 79, 89, 90, 501, 643.
>
> - **Pattern-only** — calling a specific construct IS the vulnerability.
>   Wrapper:
>   ```yaml
>   - id: java.<cwe>
>     languages: [java]
>     pattern-either: [...]
>     # optionally: metavariable-regex for argument-dependent cases
>   ```
>   Used for CWE-327, 328, 330, 614.

### CWE-22 — Path Traversal (268 tests, taint)

Sinks:
```yaml
- pattern: new java.io.File($P)
- pattern: new java.io.FileInputStream($P)
- pattern: new java.io.FileOutputStream($P)
- pattern: new java.io.FileReader($P)
- pattern: new java.io.FileWriter($P)
- pattern: new java.io.RandomAccessFile($P, ...)
- pattern: java.nio.file.Paths.get($P, ...)
- pattern: java.nio.file.Files.newInputStream($P, ...)
- pattern: java.nio.file.Files.newBufferedReader($P, ...)
```

### CWE-78 — Command Injection (251 tests, taint)

Sinks:
```yaml
- pattern: Runtime.getRuntime().exec($CMD, ...)
- pattern: $RT.exec($CMD, ...)
- pattern: new ProcessBuilder($CMD)
- pattern: $PB.command($CMD)
```

### CWE-79 — XSS (455 tests, taint — biggest single category)

Sinks (responses):
```yaml
- pattern: $RESP.getWriter().print(...)
- pattern: $RESP.getWriter().println(...)
- pattern: $RESP.getWriter().write(...)
- pattern: $RESP.getWriter().format(...)
- pattern: $RESP.getOutputStream().write(...)
```

Sanitizers:
```yaml
- pattern: ESAPI.encoder().encodeForHTML(...)
- pattern: HtmlUtils.htmlEscape(...)
- pattern: StringEscapeUtils.escapeHtml4(...)
- pattern: StringEscapeUtils.escapeHtml(...)
```

### CWE-89 — SQL Injection (504 tests, taint — biggest absolute count)

Sinks:
```yaml
- pattern: $STMT.execute($Q, ...)
- pattern: $STMT.executeQuery($Q, ...)
- pattern: $STMT.executeUpdate($Q, ...)
- pattern: $STMT.executeLargeUpdate($Q, ...)
- pattern: $STMT.addBatch($Q)
- pattern: $CONN.prepareStatement($Q, ...)
- pattern: $CONN.prepareCall($Q, ...)
- pattern: $EM.createQuery($Q, ...)
- pattern: $EM.createNativeQuery($Q, ...)
```

Sanitizers (parameterized binding kills taint):
```yaml
- pattern: $PS.setString($I, ...)
- pattern: $PS.setInt($I, ...)
- pattern: $PS.setLong($I, ...)
- pattern: $PS.setObject(...)
```

### CWE-90 — LDAP Injection (59 tests, taint)

Sinks:
```yaml
- pattern: $DIR.search($BASE, $FILTER, ...)
- pattern: $LDAP.search($BASE, $FILTER, ...)
- pattern: new javax.naming.directory.SearchControls(...)
```

Sanitizers:
```yaml
- pattern: ESAPI.encoder().encodeForLDAP(...)
- pattern: ESAPI.encoder().encodeForDN(...)
```

### CWE-327 — Broken Crypto (246 tests, intrinsic)

```yaml
- pattern: Cipher.getInstance($A, ...)
  # restrict $A to weak ciphers via metavariable-regex
  metavariable-regex:
    metavariable: $A
    regex: '^"(DES|3DES|DESede|RC2|RC4|Blowfish|.*ECB.*|.*PKCS5Padding)"$'
- pattern: javax.crypto.Cipher.getInstance($A, ...)
- pattern: SecretKeyFactory.getInstance("DES")
- pattern: KeyGenerator.getInstance("DES")
```

### CWE-328 — Weak Hash (236 tests, intrinsic)

```yaml
- pattern: MessageDigest.getInstance($A, ...)
  metavariable-regex:
    metavariable: $A
    regex: '^"(MD2|MD4|MD5|SHA|SHA-1|SHA1|RIPEMD160)"$'
- pattern: java.security.MessageDigest.getInstance($A, ...)
- pattern: org.apache.commons.codec.digest.DigestUtils.md5(...)
- pattern: org.apache.commons.codec.digest.DigestUtils.md5Hex(...)
- pattern: org.apache.commons.codec.digest.DigestUtils.sha1(...)
- pattern: org.apache.commons.codec.digest.DigestUtils.sha1Hex(...)
- pattern: DigestUtils.md5(...)
- pattern: DigestUtils.sha1(...)
```

### CWE-330 — Weak RNG (493 tests, intrinsic — second-largest)

```yaml
- pattern: new java.util.Random(...)
- pattern: new Random(...)
- pattern: Math.random()
- pattern: $R.nextInt(...)
- pattern: $R.nextLong(...)
- pattern: $R.nextDouble(...)
- pattern: $R.nextFloat(...)
- pattern: $R.nextBoolean()
- pattern: $R.nextBytes(...)
```
Caveat: `SecureRandom` extends `Random`, so `secureRng.nextInt(...)` would
also match `$R.nextInt(...)`. Use `pattern-not-inside` of a `SecureRandom`
declaration to exclude that case, or restrict via type metavar.

### CWE-501 — Trust Boundary Violation (126 tests, structural / taint)

```yaml
# Sink
- pattern: $SESSION.setAttribute($KEY, $VAL)
  # taint flows from any source to $VAL
```

### CWE-614 — Insecure Cookie (67 tests, structural)

Two patterns:
1. Explicit `cookie.setSecure(false)`
2. Missing `cookie.setSecure(true)` between `new Cookie(...)` and `response.addCookie(...)`

```yaml
- id: java.cookie.insecure-explicit
  pattern: $COOKIE.setSecure(false)

- id: java.cookie.insecure-missing
  patterns:
    - pattern: |
        Cookie $COOKIE = new Cookie(...);
        ...
        $RESP.addCookie($COOKIE);
    - pattern-not: |
        Cookie $COOKIE = new Cookie(...);
        ...
        $COOKIE.setSecure(true);
        ...
        $RESP.addCookie($COOKIE);
```

### CWE-643 — XPath Injection (35 tests, taint — smallest)

```yaml
- pattern: $XPATH.evaluate($Q, ...)
- pattern: $XPATH.compile($Q)
- pattern: javax.xml.xpath.XPath.evaluate($Q, ...)
```

---

## Critical files to create

| File | Purpose | Approx CWEs covered |
|---|---|---|
| `rules/Java/execsae_taint_injection.yaml` | Taint-mode rules for input→sink flows | 22, 78, 79, 89, 90, 643 |
| `rules/Java/execsae_intrinsic.yaml` | Pattern-only rules | 327, 328, 330 |
| `rules/Java/execsae_metadata.yaml` | Structural / config rules | 501, 614 |
| `rules/OWASP_Java/fit.yaml` | BenchmarkJava-specific overfit (added in Phase 2) | all |

---

## Phasing

### Phase 1 — Highest-volume CWEs first (1–2 days)

Write the four taint-mode rules covering the four largest categories:
**sqli (504), xss (455), pathtraver (268), cmdi (251)**. These together are
51% of all instances. Use parameter-as-taint + `request.get*()` sources.

Validate per-CWE on 5–10 sampled `BenchmarkTestNNNNN.java` files (handpick a
TP and a TN per category) before running the full benchmark.

### Phase 2 — Intrinsic CWEs (½ day)

CWE-327, CWE-328, CWE-330 don't need taint — `pattern-either` over weak
algorithm names / RNG constructors. Quick win, expect very high precision
(matches Python `execsae_intrinsic.yaml`).

### Phase 3 — Tail categories (½ day)

CWE-90, CWE-501, CWE-614, CWE-643. Smaller volumes (287 combined). The
securecookie rule needs the missing-`setSecure(true)` structural pattern,
which is the trickiest piece — may need iteration.

### Phase 4 — Run baseline + identify gaps

```bash
python scripts/evaluate.py \
  /mnt/data/hung/tuanna_secure_code_gen/BenchmarkJava/src/main/java/org/owasp/benchmark/testcode \
  /mnt/data/hung/tuanna_secure_code_gen/BenchmarkJava/expectedresults-1.2.csv \
  --language java --source-ext .java --jobs 16
```

### Phase 5 — Build `rules/OWASP_Java/fit.yaml`

Same overfit strategy as `rules/OWASP_Python/fit.yaml`:
- `URLDecoder.decode(...)` as a direct source (BenchmarkJava transformation)
- `pattern-propagators` for `Map.put`, `List.add` (BenchmarkJava uses these
  to defeat naive analysis like Python's dict round-trip)
- `request.getCookies()` loop pattern as a source

---

## Verification per phase

```bash
# Single-file sanity (pick a known TP per category)
python scripts/run_semgrep_baseline.py --language java \
  /mnt/data/hung/tuanna_secure_code_gen/BenchmarkJava/src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00001.java
# Expected: Labels: CWE-22 (00001 is a real pathtraver vuln)

# Full benchmark — overall metrics
python scripts/evaluate.py \
  /mnt/data/hung/tuanna_secure_code_gen/BenchmarkJava/src/main/java/org/owasp/benchmark/testcode \
  /mnt/data/hung/tuanna_secure_code_gen/BenchmarkJava/expectedresults-1.2.csv \
  --language java --source-ext .java --jobs 16

# Per-rule validate
semgrep scan --validate --config rules/Java/
```

Realistic per-phase targets (based on Python results F1=0.66):

| Phase | Target F1 | Target Rec | Target Prec |
|---|---|---|---|
| 1 (4 big CWEs) | 0.40 | 0.30 | 0.65 |
| 2 (+intrinsic 327/328/330) | 0.55 | 0.45 | 0.75 |
| 3 (+tail) | 0.60 | 0.50 | 0.78 |
| 4 (after FN inspection) | 0.62 | 0.53 | 0.78 |
| 5 (with fit.yaml) | 0.66 | 0.57 | 0.79 |

These are pure-Semgrep numbers. Java benchmarks tend to score slightly
higher than Python ones because Java's type system constrains AST patterns
more cleanly (e.g. `HttpServletRequest` is unambiguous; `request` in Python
could be anything).

---

## Risks / known limits

- **Java type erasure**: generic wildcards in patterns (`<?>`) are tricky.
  Test patterns on a real file before rolling out widely.
- **Map/List passthrough**: BenchmarkJava heavily uses `Map<String,String>`
  to break taint flow (Python equivalent: dict round-trip). Requires
  `pattern-propagators` (Phase 5).
- **`URLDecoder.decode`**: pure passthrough but may block taint in Semgrep.
  Add as direct source in `OWASP_Java/fit.yaml`.
- **`SecureRandom` collision with `Random`**: `secureRng.nextInt(...)`
  matches `$R.nextInt(...)` since `SecureRandom extends Random`. Use
  `pattern-not-inside` of `SecureRandom $R = new SecureRandom();` to
  exclude.
- **Servlet method signature**: parameter-as-taint must match
  `void doGet(HttpServletRequest req, ...)` not just any function — the
  `request` parameter is what's tainted, but `req` and `request` and `r`
  are all valid binding names. Use a metavariable.

---

## Tools already in place

| File | Purpose |
|---|---|
| `scripts/run_semgrep_baseline.py` | already supports `--language java` |
| `scripts/evaluate.py` | already supports `--language java --source-ext .java` |
| `BenchmarkJava/expectedresults-1.2.csv` | already has the right format |

No script changes needed — only YAML rules.
