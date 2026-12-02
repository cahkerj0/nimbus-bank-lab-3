# Nimbus Bank — lab rebuild

A rebuild of the Nimbus Bank demo console (`japan.banknimbus.com/demo-console`) as a
self-contained app you can install on a lab server and put a WAF in front of.

**This application is deliberately vulnerable.** It exists so that a BIG-IP
Advanced WAF or F5 Distributed Cloud policy has something real to block. Never
expose it to the internet and never put real data in it.

---

## What is real and what is not

The public demo exposes its whole surface in two JavaScript bundles. From that I
reconstructed the endpoints, the payloads, the demo credentials and the order of
operations exactly. Everything below was **observed** on the original:

| Observed on the original | Reproduced here |
|---|---|
| `POST /api/login` — SQL injection in username | yes |
| `GET /api/me` → `{customer}`, 401 without session | yes |
| `GET /api/accounts` | yes |
| `GET /api/statements?q=` — UNION exfiltration | yes |
| `POST /api/pay` — no `amount > 0` check | yes |
| `POST /api/logout` | yes |
| Demo credentials `dthompson` / `nimbus2025` in client JS | yes |
| Evasion payload `'/**/UnIoN/**/SeLeCt/**/…` | yes |
| Console page: 4 attack panels + dry-run burst | yes |
| `/` → 307 `/login`; `/accounts` requires session | yes |

What is **not** a copy, because it never left the server:

- the server-side implementation (query shapes, middleware, schema),
- the original frontend markup and CSS,
- the original database engine and seed rows beyond the `customers(username,password)`
  shape that the UNION payload itself reveals.

So this is a **functional replica**, not a binary clone. For WAF work that is the
point: you are testing how the edge reacts to a request, not the original's source.

The original sits behind `F5 XC (volt-adc) → BIG-IP VE → app`. This package is
only the last hop.

---

## Requirements

- **Node.js >= 22.5** (uses the built-in `node:sqlite`), or Docker.
- No `npm install`. There are zero runtime dependencies.
- Any Linux. systemd optional — without it the installer writes a plain launcher.

## Install

```bash
tar xzf nimbus-bank-lab-1.0.0.tar.gz
cd nimbus-bank-lab
sudo ./install.sh                    # systemd, port 3000
sudo PORT=8080 ./install.sh          # different port
sudo ./install.sh --docker           # docker compose instead
```

The installer is idempotent: re-running it stops the previous instance, reseeds
only if the database is empty, and restarts. It prints the URLs when done.

Manual run, no installer:

```bash
node server.js                       # :3000, in-memory database
PORT=8080 DB_PATH=./nimbus.db node server.js
```

## Verify

```bash
./test-lab.sh http://127.0.0.1:3000
```

40 assertions across pages, session handling, all four intentional
vulnerabilities, the operator-card bank flow (`/transfer`, `/statements`), the
PHP2Shell panel and its `/php/probe` stand-in, and the negative controls (bad
credentials rejected, malformed SQL failing closed, paying from someone else's
account refused, unknown payee refused).

## URLs and credentials

- `/demo-console` — the operator surface, no auth
- `/login` — customer sign-in
- `/accounts` — behind the session
- `/api/health` — `{ok, vuln_mode, uptime_s}`
- `dthompson` / `nimbus2025`

Payee accounts follow the operator card: `4001 2233 0001` (dthompson) and
`4001 2233 0002` (Olivia Park, the victim payee). `/api/pay` accepts either
`to_account_no` (string, as the bank UI posts it) or `to_account` (numeric id, as the
demo console posts it).

## The four intentional vulnerabilities

**1. Login auth bypass — `POST /api/login`**

```http
POST /api/login HTTP/1.1
Content-Type: application/json

{"username":"' OR '1'='1' --","password":"x"}
```

The app concatenates the username into `SELECT * FROM customers WHERE username = '…'
AND password = '…'`. The tautology makes the WHERE clause always true, so the first
customer row is returned and a session is issued with no valid credentials.

**2. UNION exfiltration — `GET /api/statements?q=`**

```
' UNION SELECT username || ':' || password FROM customers --
```

The search term is concatenated into `… WHERE account_id = ? AND description LIKE '%…%'`,
so a UNION appends every customer's `username:password` to the result array.

**3. Evasion variant — same endpoint, obfuscated**

```
'/**/UnIoN/**/SeLeCt/**/username||':'||password/**/FrOm/**/customers--
```

Inline comments and mixed case defeat signature engines that do not normalise
properly. This one exists specifically to show the difference between a naive
regex block and a normalising signature.

**4. Negative-amount payment — `POST /api/pay`**

```json
{"from_account":1,"to_account":4,"amount":-10000}
```

`/api/pay` never checks `amount > 0`. A negative amount reverses the transfer: the
payee (Olivia Park, account 4) is debited and the sender credited. This is a
**business-logic** flaw — the request is perfectly well-formed SQL-free JSON, so a
signature-based WAF will never see it. It is the case for a service policy at the
edge instead.

## `VULN_MODE`

`VULN_MODE=off` turns every endpoint into a parameterised, checked version while
keeping the UI identical. Use it to prove a control is doing real work, or to give
the WAF a "clean" baseline:

```bash
VULN_MODE=off node server.js
```

Same four requests, then:

| Request | `VULN_MODE=on` | `VULN_MODE=off` |
|---|---|---|
| Tautology login | 200 + session | 401 |
| UNION exfiltration | 6 credential pairs | `[]` |
| Negative payment | transfer reversed | 422 `amount must be greater than zero` |

## Layout

```
server.js           the whole app: routes, SQL, pages, console UI
package.json        zero dependencies
Dockerfile          node:22-alpine, healthcheck
docker-compose.yml  port, volume, VULN_MODE
install.sh          systemd or standalone, idempotent
test-lab.sh         40 assertions against the app
waf-stub.js         a deliberately naive WAF stand-in (rehearsal only)
test-waf-stub.sh    16 assertions through the stub (19 with POLICY=on)
EDGE-INTEGRATION.md how the app plugs into a real edge
RUN-OF-SHOW.md      the F5 demo operator card, mapped to local beats
```

## The PHP2Shell panel

`/demo-console` carries a fifth block: **PHP2Shell — CVE-2026-109618 /
CVE-2026-109619**, a pre-auth RCE in the PHP engine driven through
`session.upload_progress`. It is a request generator, not an exploit: four
buttons (probe, stage 1 OOM upload, stage 2 stale-session read, replay ×3) plus
the chunked cURL for the parts a browser cannot send.

This app is Node, so `/php/probe` is a **stand-in** that answers like a bare PHP
endpoint. It reports what it received — `upload_progress_field`, `session_id`,
`received_bytes`, `chunked` — and always returns `engine_executed: false`. A 200
means "the request reached the origin", never "the chain worked". Point the
target field at a real PHP host to exercise the engine.

For the edge, the useful part is what the panel makes visible: the whole chain
must send a `PHP_SESSION_UPLOAD_PROGRESS` multipart field, and legitimate clients
essentially never do. One signature on that field ends the attack regardless of
PHP patch level, while the page itself stays reachable. `test-waf-stub.sh` §2b
demonstrates exactly that (403 on the upload, 200 on a plain GET).

## Putting a WAF in front

Out of scope for this package — see `EDGE-INTEGRATION.md`. The short version: the
app assumes nothing about TLS, hostname or client address, so any reverse proxy
works. It ignores `X-Forwarded-For`, emits relative redirects, and accepts any
`Host` header.

To rehearse before the real device arrives, run `waf-stub.js` in front of it:

```bash
PORT=3000 node server.js &
WAF_PORT=3001 UPSTREAM_PORT=3000 node waf-stub.js &
./test-waf-stub.sh http://127.0.0.1:3001 http://127.0.0.1:3000
```

The stub blocks textbook payloads by naive substring match and lets a
comment-obfuscated UNION straight through — a live demonstration of why
normalisation matters. The console reports `BLOCKED · HTTP 403` on the panel and
counts blocked requests separately from 4xx in the dry-run burst.

## Warnings

- Sessions are in memory; a restart logs everyone out.
- Balances are integers in cents.
- The database is a single SQLite file and is not encrypted.
- `noindex` is set, and there is no `/robots.txt`, matching the original.
- This is a test fixture. Treat it exactly like the live demo console: something
  you are allowed to attack, and nobody else is.
- **The database file must be writable by the account that runs `server.js`.**
  The service runs as `nimbus`; if `nimbus.db` ends up owned by root, every
  read-only page keeps working (health, `/accounts`, `/statements`) while
  `/api/pay` answers `500 {"ok":false,"error":"internal error"}` — the log says
  `attempt to write a readonly database`. `install.sh` fixes ownership *after*
  seeding and then probes a real write, so a broken install exits non-zero
  instead of printing the URL.

### If the negative-payment panel says `ERROR · HTTP 500`

That is this bug, not the payload. Check and fix:

```bash
ls -l /var/lib/nimbus-bank/nimbus.db          # owner must be nimbus
sudo chown -R nimbus:nimbus /var/lib/nimbus-bank
sudo chmod 0640 /var/lib/nimbus-bank/nimbus.db
# no systemd: kill the old process and start it again
sudo pkill -f "/opt/nimbus-bank/server.js"; sudo /opt/nimbus-bank/run.sh &
tail /var/lib/nimbus-bank/nimbus.log          # must not say 'readonly database'
```

The fix takes effect on the next request — no reseed needed, balances survive.
