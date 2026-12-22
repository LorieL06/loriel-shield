<div align="center">
  <h1> 𝓖𝓪𝔃𝓲 𝓜. 𝓚𝓮𝓶𝓪𝓵 </h1>
</div>

# loriel-shield

[![ci](https://github.com/LorieL06/loriel-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/LorieL06/loriel-shield/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

A small web application firewall written in Go. It sits in front of one or more HTTP services as a reverse proxy, checks every request and either forwards it, logs it or blocks it.

I built it to understand what actually happens between "a request arrives" and "the app sees it": parsing, normalization, client IP trust, rate limiting, upstream health and observability. Only one third party module is used (`go.yaml.in/yaml/v3`), everything else is the standard library.

## Features

- Reverse proxy on `net/http/httputil` with round robin over healthy upstreams and active health checks (fall and rise thresholds)
- Rule engine with 21 built-in rules (SQLi, XSS, path traversal, command injection, Log4Shell style JNDI, SSRF, scanner user agents, sensitive file probes) plus custom regex rules from YAML
- Normalization before matching: repeated URL decoding (double and triple encoding), `%uXXXX`, HTML entities, fullwidth characters, null bytes, backslashes, case folding, whitespace runs, SQL comment stripping
- Inspects path, query, headers, user agent and bodies (urlencoded, JSON walked value by value, multipart field values and raw filenames, text and XML)
- `block` and `detect` modes, plus per-rule `log_only` for tuning false positives
- Per-IP token bucket rate limiting with a hard cap on tracked clients (LRU eviction) and idle sweeping. IPv6 clients are grouped by /64
- Client IP extraction that only trusts `X-Forwarded-For` when the TCP peer is a configured proxy CIDR
- IP/CIDR allow and block lists, method allowlist, URL length, header count, header size and body size limits
- Path rules: deny a prefix (with optional `allow_from`) or skip inspection for binary upload endpoints
- Security headers on every response: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, optional HSTS, default CSP only when the upstream did not send one. `Server` and `X-Powered-By` are removed
- Structured JSON logs (`log/slog`) with request id, decision and rule id
- Admin listener with Prometheus `/metrics` (text format written by hand), `/healthz`, `/readyz` and `/rules`
- Config validated at startup (all errors reported at once, unknown keys rejected), graceful shutdown on SIGTERM, server and upstream timeouts

## Architecture

```mermaid
flowchart LR
    C[Client] -->|HTTP| S

    subgraph S[loriel-shield :8080]
        direction TB
        IP[client ip resolver<br/>trusted proxy CIDRs] --> L[block list / allow list]
        L --> RL[token bucket<br/>rate limiter]
        RL --> LIM[method, uri, header<br/>and body limits]
        LIM --> PR[path rules]
        PR --> N[normalizer]
        N --> RE[rule engine]
        RE --> D{decision}
    end

    D -->|allow or detect| P[reverse proxy<br/>round robin]
    D -->|block| X[403 JSON + request id]
    P --> U1[upstream 1]
    P --> U2[upstream 2]
    HC[health checker] -.->|GET /healthz| U1
    HC -.-> U2

    S -.-> LOG[JSON logs]
    S -.-> A[admin :9090<br/>/metrics /healthz /readyz /rules]
```

Code layout:

```
cmd/shield         entrypoint, flags, signal handling
cmd/echo           tiny demo upstream that echoes what it received
internal/config    YAML loading, defaults, validation
internal/clientip  peer and X-Forwarded-For handling
internal/iplist    CIDR lists
internal/normalize decoding and canonical form used before matching
internal/rules     built-in rules, custom rules, engine
internal/ratelimit token bucket with bounded memory
internal/upstream  pool, round robin, health checks
internal/metrics   Prometheus text exposition
internal/waf       the HTTP handler, request inspection, proxy, headers
internal/app       wires config into components, runs both listeners
```

## Rules

| ID | What it catches | Targets | OWASP 2021 | OWASP 2025 |
|----|-----------------|---------|-----------|-----------|
| SQLI-001 | `UNION SELECT`, also with `/**/` and `/*!50000*/` comments | query, body | A03 Injection | A05 Injection |
| SQLI-002 | tautologies like `' OR '1'='1`, `1 or 1=1` | query, body | A03 | A05 |
| SQLI-003 | time based blind: `SLEEP(`, `pg_sleep(`, `WAITFOR DELAY` | query, body, headers | A03 | A05 |
| SQLI-004 | stacked queries (`; DROP`), quote followed by `--` or `#` | query, body | A03 | A05 |
| SQLI-005 | `information_schema`, `load_file(`, `INTO OUTFILE`, `@@version` | query, body | A03 | A05 |
| XSS-001 | `<script>` tags | path, query, body | A03 | A05 |
| XSS-002 | event handlers inside tags (`<img onerror=`, `<svg/onload=`) | path, query, body | A03 | A05 |
| XSS-003 | `javascript:` / `vbscript:` / `data:text/html` URIs | query, body | A03 | A05 |
| XSS-004 | `document.cookie`, `alert(`, `` alert`1` ``, `String.fromCharCode(` | query, body | A03 | A05 |
| XSS-005 | `<iframe>`, `<object>`, `<embed>`, `<svg>`, `<base>` | query, body | A03 | A05 |
| TRAV-001 | `../`, `..\`, `..;/`, also double encoded | path, query, body | A01 Broken Access Control | A01 |
| TRAV-002 | `/etc/passwd`, `/proc/self/`, `C:\Windows`, `win.ini` | path, query, body | A01 | A01 |
| CMDI-001 | `;`, `&`, `\|`, backtick or `$(` followed by a shell command | query, body | A03 | A05 |
| CMDI-002 | newline (`%0a`) followed by a command in a query parameter | query | A03 | A05 |
| CMDI-003 | `${IFS}`, `/bin/sh`, `nc -e`, `/dev/tcp/` | query, body | A03 | A05 |
| JNDI-001 | `${jndi:`, `${lower:j}`, `${::-j}` (Log4Shell) | everything | A06 Vulnerable Components | A03 Supply Chain |
| SSRF-001 | cloud metadata IPs (also decimal and hex), `gopher://`, `file://` | query, body | A10 SSRF | A01 |
| SCAN-001 | sqlmap, nikto, nuclei, ffuf, gobuster and similar user agents | user agent | A05 Misconfiguration (recon) | A02 |
| FILE-001 | `/.env`, `/.git/`, `/.htpasswd`, `/.aws` and other dotfiles | path | A05 | A02 |
| FILE-002 | `.bak`, `.sql`, `.swp`, `wp-config.php`, `server-status`, `id_rsa` | path | A05 | A02 |
| FILE-003 | `wp-admin`, `wp-login.php`, `xmlrpc.php` (off when `rules.wordpress: true`) | path | A05 | A02 |

`GET /rules` on the admin listener returns the active list as JSON.

## Quick start

Needs Go 1.27.

```bash
git clone https://github.com/LorieL06/loriel-shield.git
cd loriel-shield
make build

./bin/echo -addr 127.0.0.1:3000 &
./bin/shield -config configs/shield.example.yaml
```

In another terminal:

```bash
curl -i 'http://127.0.0.1:8080/products?id=42'
curl -i 'http://127.0.0.1:8080/products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--'
curl -i --path-as-is 'http://127.0.0.1:8080/static/%252e%252e/%252e%252e/etc/passwd'
curl -i -A 'sqlmap/1.8.2' http://127.0.0.1:8080/
curl -i -H 'X-Forwarded-For: 10.0.0.1' http://127.0.0.1:8080/admin
curl -s http://127.0.0.1:9090/metrics | grep shield_requests_total
```

The first one reaches the echo upstream (note that `Server` and `X-Powered-By` from the upstream are gone), the others get a 403. The last curl shows why `X-Forwarded-For` is only trusted from proxies: the header says 10.0.0.1, but the real peer is 127.0.0.1, so the admin path stays denied.

Validate a config without starting anything:

```bash
./bin/shield -check -config configs/shield.example.yaml
```

With Docker (two echo upstreams behind the shield):

```bash
docker compose up --build
```

The image is a static binary on `gcr.io/distroless/static-debian12:nonroot`, runs as a non-root user and the compose file adds `read_only`, `cap_drop: [ALL]` and `no-new-privileges`.

## What a blocked request looks like

Real line from a local run of the commands above:

```json
{"time":"2026-12-22T18:21:11.312518635Z","level":"WARN","msg":"request","request_id":"904fecda72beff765390bb9a","client_ip":"127.0.0.1","method":"GET","host":"127.0.0.1:8080","path":"/products","status":403,"decision":"block","duration_ms":0.174,"bytes":75,"rule_id":"SQLI-001","query":"id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--","user_agent":"curl/8.5.0"}
```

The client only gets `{"status":403,"error":"Forbidden","request_id":"904fecda72beff765390bb9a"}`. The rule id stays in the log, the request id connects the two.

Decisions you will see in logs and in `shield_requests_total{decision=...}`: `allow`, `allow_listed`, `detect`, `block`, `rate_limited`, `ip_blocked`, `path_denied`, `method_not_allowed`, `body_too_large`, `header_limit`, `uri_too_long`, `bad_request`, `no_upstream`, `upstream_error`.

## Configuration

Everything is in [`configs/shield.example.yaml`](configs/shield.example.yaml). Missing keys fall back to safe defaults, unknown keys are an error. The parts that matter most:

```yaml
mode: block
upstreams: [http://127.0.0.1:3000]
trusted_proxies: [10.0.0.0/8]
rate_limit: {enabled: true, requests_per_second: 10, burst: 20, max_clients: 100000, idle_ttl: 10m}
rules:
  log_only: [SQLI-002]
  custom:
    - id: CUSTOM-001
      targets: [path]
      pattern: ^/(debug|_internal)(/|$)
path_rules:
  - id: admin-private
    prefix: /admin
    action: deny
    allow_from: [10.0.0.0/8]
```

A good way to roll it out is `mode: detect` first, watch `shield_rule_matches_total` and the logs for a few days, move noisy rules to `log_only`, then switch to `block`.

## Tests and benchmarks

```bash
make all     # gofmt check, go vet, go test -race, build
make cover
make bench
```

Table driven tests cover normalization, every rule (positive and clean traffic cases), the rate limiter with a fake clock, IP extraction (including spoofed `X-Forwarded-For` from an untrusted peer), config validation and the metrics format. Integration tests run real `httptest` upstreams behind the shield: blocking, detect mode, round robin and failover, rate limiting, path rules, admin endpoints and graceful shutdown. Total coverage is about 92%.

Benchmarks from one run on a 4 vCPU Intel Xeon @ 2.10GHz VM, Go 1.27.5 (numbers move around 20 to 30% between runs on this machine):

| Benchmark | ns/op | allocs/op |
|-----------|------:|----------:|
| rule engine, clean request (path, 3 params, body, UA, 4 headers) | 7556 | 0 |
| rule engine, same clean request, 4 goroutines | 1844 | 0 |
| rule engine, SQLi + scanner request | 8955 | 11 |
| normalize clean path | 75 | 0 |
| normalize triple encoded XSS payload | 585 | 2 |
| rate limiter, one key | 130 | 0 |
| rate limiter, 4096 keys, parallel | 338 | 0 |

Every rule has a list of cheap substring hints. If none of them is in the value, the regex is skipped, so clean traffic almost never touches the regex engine. Go's `regexp` is RE2 based and runs in linear time, so a crafted input cannot cause catastrophic backtracking.

## Limitations

This is a learning project and a decent first line of defense for small services. It is not a replacement for a full WAF like ModSecurity with the OWASP Core Rule Set or Coraza.

- Signature based. There is no anomaly scoring, no learning, no protection against business logic abuse.
- Rules will have false positives on some apps (for example free text fields that contain `; cat`). Use `detect` and `log_only` to tune.
- Responses are not inspected (no data leak detection), and websocket frames are not inspected after the upgrade.
- Bodies are buffered up to `max_body_bytes` for inspection. Large uploads need a `skip_inspection` path rule.
- Rate limit state is per instance and in memory. Several replicas need a shared store, which is out of scope here.
- Under heavy IP churn the LRU cap can evict a real client, which resets its bucket. That is the price for bounded memory.
- The normalizer and the upstream may still disagree on how to parse some exotic inputs (parser differentials). That is a known weak point of every proxy based WAF.

## TR

loriel-shield, Go ile yazdığım küçük bir web uygulama güvenlik duvarı (WAF). Uygulamanın önüne reverse proxy olarak konuyor, her isteği kontrol ediyor ve ya upstream'e iletiyor, ya sadece logluyor ya da 403 ile engelliyor.

- SQL injection, XSS, path traversal, command injection, Log4Shell (JNDI), SSRF, tarayıcı user agent'ları ve `.env`, `.git` gibi hassas dosya denemeleri için 21 hazır kural, YAML ile özel kural ekleme
- Eşleştirmeden önce normalizasyon: çift ve üçlü URL encoding çözme, null byte temizleme, büyük küçük harf eşitleme, HTML entity ve SQL yorum temizliği
- IP başına token bucket rate limit, bellek sınırı ve LRU ile eski istemcileri silme
- `X-Forwarded-For` sadece güvenilen proxy CIDR'larından gelirse dikkate alınıyor, böylece sahte başlıkla IP gizlemek işe yaramıyor
- Upstream sağlık kontrolü ve round robin, Prometheus metrikleri, JSON loglar, düzgün kapanma
- Testler `-race` ile çalışıyor, kapsam yaklaşık yüzde 92

Hızlı deneme için `make build`, sonra `./bin/echo -addr 127.0.0.1:3000 &` ve `./bin/shield -config configs/shield.example.yaml` yeterli. Tam bir WAF'ın (ModSecurity, Coraza) yerine geçmez, öğrenmek ve küçük servisleri korumak için yazıldı.

## License

MIT, see [LICENSE](LICENSE).
