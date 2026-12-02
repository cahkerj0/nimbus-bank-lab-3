// Stand-in WAF for rehearsing the lab BEFORE the real BIG-IP/XC is in place.
// NOT a security control. It blocks by naive substring match, exactly like a
// signature engine with poor normalisation — which is the point: the evasion
// panel should slip past this and get caught by a real appliance.
//
//   node waf-stub.js            # :3092  -> forwards to :3091
//   POLICY=on node waf-stub.js  # also refuses negative transfers, mirroring
//                               # the nimbus-bizlogic-policy beat
import { createServer, request } from "node:http";

const LISTEN = Number(process.env.WAF_PORT || 3092);
const UPSTREAM_HOST = process.env.UPSTREAM_HOST || "127.0.0.1";
const UPSTREAM_PORT = Number(process.env.UPSTREAM_PORT || 3091);
// The "service policy" half of the demo: a field-level rule, not a signature.
const POLICY = process.env.POLICY === "on";

// Naive signatures: uppercase substring, no normalisation, no decode.
// Order matters — the first match wins, so put the most specific rule first.
// (Learned the hard way: every multipart boundary starts with "--", so a bare
// "--" rule claims credit for blocks that a precise rule should own.)
const SIGNATURES = [
  // CVE-2026-109618/109619 (PHP2Shell). This is the documented edge mitigation:
  // the field has near-zero legitimate use, so blocking it at the edge breaks
  // every request of the chain regardless of PHP patch level.
  { id: "200002901", name: "PHP2Shell upload_progress", test: (u) => u.includes("PHP_SESSION_UPLOAD_PROGRESS") },
  { id: "200002001", name: "SQL-INJ tautology", test: (u) => /OR\s+'?1'?\s*=\s*'?1/.test(u.toUpperCase()) },
  { id: "200002002", name: "SQL-INJ UNION SELECT", test: (u) => u.toUpperCase().includes("UNION SELECT") },
  // Require a quote or a space before the comment marker so MIME boundaries
  // (always "--…") do not trip it.
  { id: "200002003", name: "SQL-INJ comment", test: (u) => /['")\s]--/.test(u) },
];

let n = 0;
function log(line) {
  n++;
  console.log(`[${String(n).padStart(3, "0")}] ${line}`);
}

const server = createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const bodyRaw = Buffer.concat(chunks).toString("utf8");
    const url = new URL(req.url, "http://waf.local");
    // `decodeURIComponent` leaves "+" alone, so a form-encoded query arrives as
    // "UNION+SELECT" and a space-based signature never matches. searchParams
    // does the full application/x-www-form-urlencoded decode.
    const q = [...url.searchParams.entries()].map(([k, v]) => `${k}=${v}`).join("&");
    const haystack = `?${q} ${bodyRaw}`;

    const hit = SIGNATURES.find((s) => s.test(haystack));
    if (hit) {
      log(`BLOCK ${req.method} ${url.pathname} <- ${hit.id} ${hit.name}`);
      res.writeHead(403, {
        "content-type": "text/html; charset=utf-8",
        "x-waf-stub": hit.id,
        "cache-control": "no-store",
      });
      res.end(`<!doctype html><title>Request Rejected</title>
<pre style="font:14px ui-monospace,monospace;padding:24px">
The requested URL was rejected. Please consult with your administrator.

Your support ID is: ${hit.id}-${Date.now().toString(36)}</pre>`);
      return;
    }

    // Service-policy beat: inspect the FIELD, not the syntax.
    if (POLICY && req.method === "POST" && url.pathname === "/api/pay") {
      let amount = null;
      try {
        const parsed = JSON.parse(bodyRaw);
        amount = Number(parsed.amount);
      } catch {}
      if (Number.isFinite(amount) && amount <= 0) {
        log(`DENY  ${req.method} ${url.pathname} <- policy: amount <= 0`);
        res.writeHead(403, {
          "content-type": "text/html; charset=utf-8",
          "x-waf-stub": "policy-negative-amount",
          "cache-control": "no-store",
        });
        res.end(`<!doctype html><title>Blocked by policy</title>
<pre style="font:14px ui-monospace,monospace;padding:24px">
Blocked by F5 Distributed Cloud service policy.

Request: POST /api/pay
Rule: transfer amount must be greater than zero

Your support ID is: bz-${Date.now().toString(36)}</pre>`);
        return;
      }
    }

    log(`ALLOW ${req.method} ${url.pathname}`);
    const headers = { ...req.headers, host: `${UPSTREAM_HOST}:${UPSTREAM_PORT}` };
    delete headers["content-length"];
    if (bodyRaw) headers["content-length"] = Buffer.byteLength(bodyRaw);

    const up = request(
      { host: UPSTREAM_HOST, port: UPSTREAM_PORT, path: req.url, method: req.method, headers },
      (upRes) => {
        res.writeHead(upRes.statusCode, { ...upRes.headers, "x-waf-stub": "pass" });
        upRes.pipe(res);
      },
    );
    up.on("error", (e) => {
      res.writeHead(502, { "content-type": "text/plain" });
      res.end(`upstream error: ${e.message}`);
    });
    if (bodyRaw) up.write(bodyRaw);
    up.end();
  });
});

server.listen(LISTEN, "0.0.0.0", () => {
  console.log(`WAF stub on :${LISTEN} -> ${UPSTREAM_HOST}:${UPSTREAM_PORT}`);
  console.log(`  signatures: ${SIGNATURES.map((s) => s.id).join(", ")}`);
  console.log(`  naive matching: case-insensitive substring, no URL-normalisation`);
  console.log(`  service policy: ${POLICY ? "ON (rejects amount <= 0 on POST /api/pay)" : "off"}`);
});
