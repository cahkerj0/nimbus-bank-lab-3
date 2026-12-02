# Rehearsing the operator card against this build

The card's run-of-show, mapped to what this app can actually do locally. Use it to
dry-run the beats before you stand in front of an audience — the words stay the
same, only the URL changes.

## Pre-flight, local equivalent

| Card says | Locally |
|---|---|
| `curl -sI https://japan.banknimbus.com` returns 200/307 | `curl -sI http://127.0.0.1:3000/` → 307 |
| WAF `nimbus-waf` → Monitoring (the "before" state) | stub with **no** `POLICY`, signatures still active: `WAF_PORT=3001 UPSTREAM_PORT=3000 node waf-stub.js` |
| Service policy `nimbus-bizlogic-policy` **detached** | same stub, `POLICY` unset |
| Balances fresh | delete the DB and restart (`rm /data/nimbus.db`), or `DB_PATH=:memory:` |
| Load generators Tokyo + Singapore | not simulated. The dashboard beat has no local counterpart. |

## Run of show, local equivalent

**1 · A normal bank.** Open `/login`, sign in, show `/accounts`, do a transfer at
`/transfer`, search at `/statements?q=Amazon`. Same UI beats as the card.

**2 · Show the data path.** Locally there is no `x-volterra-location` or
`x-served-via` — the app emits none. Add `-H "x-served-via: F5 BIG-IP VE"` at the stub
if you want the header beat to still land while rehearsing the narration.

**3 · AI finds the flaws.** Narration only.

**4 · Before — exploit it.** `/demo-console` → Fire login bypass → Fire data
exfiltration. Then the bank UI: **Transfer → "Send to another Nimbus customer" →
payee `4001 2233 0002` (Olivia Park), amount `-10000` → Send.** dthompson goes up,
Olivia goes down. Same two clicks, same numbers as the card.

**5 · The virtual patch.** Restart the stub with `POLICY=on` and keep the signatures
on. That is the combined "WAF → Blocking" + "policy attached" state in one process.

**6 · After — blocked.** Re-run the same attacks:
- login bypass → `403`, block page with a support ID
- data exfiltration → `403`
- negative transfer in the bank UI → **"Blocked by F5 Distributed Cloud service policy"**
- then a *positive* transfer and a normal search → both still work

**7 · Fill the dashboard.** No local equivalent — the card's XC dashboard needs the
real load generators.

**8 · Close.** Narration only.

## Reset

| Card says | Locally |
|---|---|
| WAF back to Blocking (public resting state) | keep `POLICY=on`, null the signatures — or just stop the stub |
| Detach `nimbus-bizlogic-policy` | restart the stub without `POLICY` |
| Reseeding is an AMER dev-box action | locally it is yours: stop the app, `rm` the SQLite file, start again. `install.sh` reseeds an empty DB. |

## Payee numbers in this build

| Account | Holder | Card reference |
|---|---|---|
| `4001 2233 0001` | Dave Thompson (`dthompson`) | sender |
| `4001 2233 0002` | Olivia Park (`opark`) | victim payee |
| `4001 2233 0003`–`0006` | other customers | exfiltration targets |

`/api/pay` accepts either `to_account_no` (what the bank UI posts, spaces or dashes)
or `to_account` (the numeric id the demo console posts). Both resolve to the same
account, so the console and the form stay interchangeable — which is what lets the
card's beat 4 and this build's beat 4 be the same two clicks.

## What the local run cannot show

- the XC security dashboard, allowed-vs-blocked volume, source geography
- `x-volterra-location` / `x-served-via` provenance headers
- block pages authored by the real WAF (the stub imitates the shape, not the product)
- signature IDs that mean anything in a real tenant

Everything else — the four attack outcomes, the before/after flip, the collateral
check on legitimate traffic — reproduces faithfully.
