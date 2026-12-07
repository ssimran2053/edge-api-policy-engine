import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

public class EdgePolicy {

    private static final class TokenInfo {
        final String userId;
        final String role;

        TokenInfo(String userId, String role) {
            this.userId = userId;
            this.role = role;
        }
    }

    private static final class TokenBucket {
        double tokens;
        long lastMs;

        TokenBucket(double tokens, long lastMs) {
            this.tokens = tokens;
            this.lastMs = lastMs;
        }
    }

    private int bucketCapacity = 5;
    private double refillPerSec = 1.0;
    private final Map<String, TokenInfo> tokens = new HashMap<>();
    private final Map<String, TokenBucket> buckets = new HashMap<>();

    public void configureBucket(int capacity, double refillPerSec) {
        this.bucketCapacity = capacity;
        this.refillPerSec = refillPerSec;
    }

    public void registerToken(String token, String userId, String role) {
        tokens.put(token, new TokenInfo(userId, role));
    }

    /*
     * (Stage 1): Per-IP token-bucket rate limiter.
     * - Look up 'ip' in 'buckets'. If absent, create a new TokenBucket starting
     *   full (tokens = bucketCapacity, lastMs = nowMs).
     * - Otherwise, compute elapsedSec = Math.max(0.0, (nowMs - lastMs) / 1000.0),
     *   refill tokens up to bucketCapacity, and update lastMs = nowMs.
     * - If tokens >= 1.0, consume 1.0 token and return true; else return false.
     */
    public boolean allowRateLimit(String ip, long nowMs) {
        TokenBucket b = buckets.get(ip);
        if (b == null) {
            b = new TokenBucket(bucketCapacity, nowMs);
            buckets.put(ip, b);
        } else {
            double elapsedSec = Math.max(0.0, (nowMs - b.lastMs) / 1000.0);
            b.tokens = Math.min(bucketCapacity, b.tokens + elapsedSec * refillPerSec);
            b.lastMs = nowMs;
        }

        if (b.tokens >= 1.0) {
            b.tokens -= 1.0;
            return true;
        }
        return false;
    }

    /*
     * (Stage 2): Authentication and BOLA ownership check.
     * - Return "UNAUTHENTICATED" if token is null, "-", or not in 'tokens'.
     * - Parse path segments after leading '/'. Valid routes start with "users"
     *   or "orders" and have a non-empty second segment (<owner>). Otherwise
     *   return "UNKNOWN_ROUTE".
     * - Fail closed: return "BOLA_FORBIDDEN" unless info.role.equals("admin")
     *   or info.userId.equals(owner).
     * - Return "OK" when authorized.
     */
    public String checkAuthAndBola(String token, String path) {
        // 1. Identity
        if (token == null || token.equals("-")) {
            return "UNAUTHENTICATED";
        }
        TokenInfo info = tokens.get(token);
        if (info == null) {
            return "UNAUTHENTICATED";
        }

        // 2. Route shape: /users/<owner>/... or /orders/<owner>/...
        if (path == null || !path.startsWith("/")) {
            return "UNKNOWN_ROUTE";
        }
        // limit -1 keeps trailing empty strings, so "/users/" -> ["users", ""]
        // and is rejected instead of silently collapsing to ["users"].
        String[] segs = path.substring(1).split("/", -1);
        if (segs.length < 2) {
            return "UNKNOWN_ROUTE";
        }
        String resource = segs[0];
        String owner = segs[1];
        if (!(resource.equals("users") || resource.equals("orders")) || owner.isEmpty()) {
            return "UNKNOWN_ROUTE";
        }

        // 3. Ownership (authorization, not just authentication)
        if (info.role.equals("admin") || info.userId.equals(owner)) {
            return "OK";
        }
        return "BOLA_FORBIDDEN";
    }

    /*
     * (Stage 3): Positive-allowlist schema validation.
     * - For GET: return true only if body is null, empty, or "-".
     * - For POST to "/orders/...": body must contain semicolon-separated
     *   key=value pairs with no duplicate keys and ONLY the keys "item" and
     *   "amount" (both required).
     *   - "item": 1..32 characters, only [A-Za-z0-9_-].
     *   - "amount": integer in [1, 10000].
     * - Any other method, route, or malformed body returns false.
     */
    public boolean validateSchema(String method, String path, String body) {
        if (method == null) {
            return false;
        }

        if (method.equals("GET")) {
            return body == null || body.isEmpty() || body.equals("-");
        }

        if (method.equals("POST") && path != null && path.startsWith("/orders/")) {
            if (body == null || body.isEmpty() || body.equals("-")) {
                return false;
            }

            Set<String> seen = new HashSet<>();
            String item = null;
            String amount = null;

            for (String pair : body.split(";", -1)) {
                int eq = pair.indexOf('=');
                // need a non-empty key and a non-empty value
                if (eq <= 0 || eq >= pair.length() - 1) {
                    return false;
                }
                String key = pair.substring(0, eq);
                String value = pair.substring(eq + 1);

                if (!seen.add(key)) {
                    return false;               // duplicate key
                }
                if (key.equals("item")) {
                    item = value;
                } else if (key.equals("amount")) {
                    amount = value;
                } else {
                    return false;               // extra / unknown key
                }
            }

            return item != null && amount != null
                    && isValidItem(item) && isValidAmount(amount);
        }

        // DELETE, PUT, POST to non-order routes, etc.
        return false;
    }

    private static boolean isValidItem(String item) {
        if (item.length() < 1 || item.length() > 32) {
            return false;
        }
        for (int i = 0; i < item.length(); i++) {
            char c = item.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '_' || c == '-';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static boolean isValidAmount(String amount) {
        try {
            int amt = Integer.parseInt(amount);
            return amt >= 1 && amt <= 10000;
        } catch (NumberFormatException e) {
            return false;                       // text, overflow, empty
        }
    }

    /*
     * (Stage 4): Evaluate the full defense-in-depth pipeline in order:
     * 1. allowRateLimit(req.ip, req.timestampMs) -> false => DENY 429 "RATE_LIMIT"
     * 2. checkAuthAndBola(req.token, req.path):
     *      "UNAUTHENTICATED" => DENY 401 "UNAUTHENTICATED"
     *      any non-"OK"      => DENY 403 <reason>
     * 3. validateSchema(req.method, req.path, req.body) -> false => DENY 400 "SCHEMA_INVALID"
     * 4. Otherwise => ALLOW 200 "OK" with the authenticated user's userId.
     */
    public Main.Decision evaluate(Main.Request req) {
        if (!allowRateLimit(req.ip, req.timestampMs)) {
            return new Main.Decision(false, 429, "RATE_LIMIT", "-");
        }

        String auth = checkAuthAndBola(req.token, req.path);
        if (auth.equals("UNAUTHENTICATED")) {
            return new Main.Decision(false, 401, "UNAUTHENTICATED", "-");
        }
        if (!auth.equals("OK")) {
            return new Main.Decision(false, 403, auth, "-");
        }

        if (!validateSchema(req.method, req.path, req.body)) {
            return new Main.Decision(false, 400, "SCHEMA_INVALID", "-");
        }

        String userId = tokens.get(req.token).userId;
        return new Main.Decision(true, 200, "OK", userId);
    }
}
