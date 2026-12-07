# Edge API Security Policy Engine (Java)

A policy engine for the edge of an API. It decides, for each incoming request, whether to let it through, and if not, which defense stopped it. Requests pass through four checks in order, and the first failure wins:

1. **Rate limiting:** a token bucket per client IP → `429 RATE_LIMIT`
2. **Authentication:** an unknown or missing token → `401 UNAUTHENTICATED`
3. **Authorization (BOLA):** you may only touch `/users/<you>/…` or `/orders/<you>/…`, unless you're an admin; unknown routes are refused → `403 BOLA_FORBIDDEN` / `403 UNKNOWN_ROUTE`
4. **Schema allowlist:** order bodies may contain only `item` and `amount`, with strict formats → `400 SCHEMA_INVALID`

The engine fails **closed**: anything not explicitly allowed is denied.

Case study: **https://ssimran2053.github.io/projects/edge-policy-engine.html**

## What I built vs. what was provided

This was Project 4 in CSC 138 (Computer Networks).

| Part | Author |
|---|---|
| `EdgePolicy.allowRateLimit`: per-IP token bucket with continuous refill | **Me** |
| `EdgePolicy.checkAuthAndBola`: token lookup, route parsing, ownership check | **Me** |
| `EdgePolicy.validateSchema` + `isValidItem` / `isValidAmount`: allowlist body validation | **Me** |
| `EdgePolicy.evaluate`: the four-stage pipeline | **Me** |
| `edge.trace`: extra edge-case trace (empty owners, trailing `;`, duplicate keys, boundary amounts, integer overflow) | **Me** |
| `Main.java` (trace runner), the `EdgePolicy` class skeleton (fields, `configureBucket`, `registerToken`), `Makefile`, `test_tr/*.trace`, and the stage-by-stage spec in the method comments | Provided starter |

## Build and run

Requires Java 21 (what I built and tested with) and `make`.

```bash
git clone https://github.com/ssimran2053/edge-api-policy-engine.git
cd edge-api-policy-engine

make            # compiles with -Xlint:all -Werror
make test       # runs all five provided traces
java Main edge.trace   # extra edge cases
```

## Trace format

```
BUCKET <capacity> <refill_per_sec>
TOKEN  <token> <user_id> <role>
REQ    <timestamp_ms> <ip> <token|-> <METHOD> <path> [body|-]
```

## Sample output

`make test` (excerpt, full output in [`sample-output/make-test.txt`](sample-output/make-test.txt)):

```
java Main test_tr/ratelimit.trace
ALLOW req=0 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
ALLOW req=1 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
ALLOW req=2 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
DENY req=3 ip=10.0.0.1 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
DENY req=4 ip=10.0.0.1 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
ALLOW req=5 ip=10.0.0.2 user=bob method=GET path=/users/bob/profile status=200
ALLOW req=6 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
STATS total=7 allowed=5 denied=2 rate_limited=2 auth_denied=0 schema_denied=0

java Main test_tr/bola.trace
DENY req=2 ip=10.0.0.1 method=GET path=/users/bob/profile status=403 reason=BOLA_FORBIDDEN
DENY req=4 ip=10.0.0.1 method=GET path=/internal/metrics status=403 reason=UNKNOWN_ROUTE
ALLOW req=5 ip=10.0.0.3 user=admin method=GET path=/users/bob/profile status=200
```

`java Main edge.trace`:

```
DENY req=0 ip=1.1.1.1 method=GET path=/users/ status=403 reason=UNKNOWN_ROUTE
DENY req=1 ip=1.1.1.1 method=GET path=/users//profile status=403 reason=UNKNOWN_ROUTE
DENY req=2 ip=1.1.1.1 method=GET path=/users status=403 reason=UNKNOWN_ROUTE
DENY req=3 ip=1.1.1.1 method=POST path=/orders/alice status=400 reason=SCHEMA_INVALID
...
ALLOW req=9 ip=1.1.1.1 user=alice method=POST path=/orders/alice status=200
STATS total=10 allowed=1 denied=9 rate_limited=0 auth_denied=3 schema_denied=6
```

| Trace | What it checks | Result |
|---|---|---|
| `clean` | normal traffic, admin access | 5/5 allowed |
| `ratelimit` | 5-request burst, separate IPs, refill after 1.1 s | 3 allowed, 2 × 429, then refilled |
| `bola` | missing/unknown tokens, cross-user access, unknown route | 2 × 401, 3 × 403, admin + self allowed |
| `schema` | injection characters, bad amounts, extra key, wrong method, GET body | 6 × 400, 1 allowed |
| `mixed` | attacker's failed requests still drain their bucket | 403, 400, then 429 |
| `edge` | empty owner segments, trailing `;`, duplicate key, amount 0 / 10001 / overflow, empty item | 9 denied, 1 allowed |

## Known limitations

I found these by probing my own implementation after submission:

- `POST /orders/alice/../bob` with alice's token is **allowed**, because the ownership check reads only the second path segment. Rejecting `.`/`..`/empty segments, or normalizing the path before the check, would close this.
- `amount=+5` and `amount=007` are accepted, because `Integer.parseInt` allows them. A format check, and not only a range check, would be stricter.
- Buckets are per IP only, and the map never evicts entries. Rotating IPs bypasses the limit, and many distinct IPs grow memory without bound.
