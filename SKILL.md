---
name: doctolib-cli
description: Read a Doctolib patient account and search practitioners' open slots from the terminal with the `doctolib` command — the account's patients (holder and relatives), upcoming and past appointments, documents shared by practitioners (prescriptions, invoices, certificates, referrals) and their download; plus, with no login, practitioner search in a city, a practitioner's places and visit motives, open slots for a motive, and a ranking of practitioners by earliest slot. Read-only, never books or cancels; borrows the signed-in browser's session and saves it to the vault so machines without a browser can use it. Works on doctolib.fr, .de and .it. Use when the user asks about their Doctolib appointments, wants a prescription or invoice from Doctolib, or wants to find a doctor/dentist/specialist with an early slot. Triggers - "doctolib", "mes rendez-vous doctolib", "trouve un dentiste dispo", "premier créneau", "ordonnance doctolib", "facture doctolib", "quand est mon prochain rdv".
---

# doctolib-cli

Read-only access to Doctolib through the JSON API its patient website uses.

## How to invoke

`doctolib` is on `$PATH` via `uv run claudine/scripts/link_clis.py`, which links
`bin/doctolib` into `~/.local/bin`. If it is missing, run
`<skill-dir>/bin/doctolib` directly: it is a PEP 723 script and `uv` resolves
its pinned dependencies.

## Authentication

`search`, `profile`, `slots` and `earliest` need none.

The account commands (`whoami`, `connect`, `patients`, `appointments`,
`documents`, `download`) use `DOCTOLIB_COOKIE` (a full Cookie header) when set,
else the CLI's own web session, never the browser's:

1. Doctolib sign-in is a Keycloak single sign-on. From a signed-in Chromium
   browser on the Mac (Chrome, Arc, Brave, Edge, Dia; cookie store decrypted
   with its "Safe Storage" keychain key) the CLI reads only the SSO cookies
   (`KEYCLOAK_IDENTITY`, `KEYCLOAK_SESSION`) and follows the website's sign-in
   redirects with them to get its own `_doctolib_session`. The browser's web
   session is never read or sent, so using the CLI leaves the browser signed in.
2. What authenticates the account API is `_doctolib_idp_access_token`, a
   Keycloak token valid 10 minutes (measured: 200 until 10 min after sign-in,
   then 401); the browser renews it while a tab is open. Every answer also
   rotates `_doctolib_session`, harmlessly: superseded values keep working. The
   CLI keeps the newest cookies in the working copy
   `~/.config/doctolib-cli/config.json` (chmod 600, one session per country).
3. When the web session is refused, the CLI mints a new one once per run, from
   the browser's SSO cookies, else the saved ones. A new mint marks the working
   copy pending (`config.pending`); only `doctolib auth-sync` writes the vault
   (`claudine-secret auth … doctolib`, 1Password Document "doctolib-cli
   config.json"), so ordinary runs never ask for 1Password approval.
4. Without a working copy, the session and SSO cookies come from the vault.

This is how a Linux box without a browser reads the account.

- Start with `doctolib whoami --json`: it names the account holder and the
  source (`chrome:Default`, `saved`, `env`).
- `doctolib auth-status [--json]` says where the saved session lives (vault,
  pending, local) and for which countries, without secrets.
- `doctolib auth-sync` (Mac) mints a session from the browser's sign-in, checks
  Doctolib accepts it, saves it and pushes it to the vault; it exits 3 while the vault write is
  pending (1Password approval). Without a browser session it retries the
  pending push of the working copy.
- On `No Doctolib session` or `401` on the Mac, ask the user to sign in at
  https://www.doctolib.fr in their browser, then retry once. On a box (source
  `saved`), the saved sign-in (SSO) expired: the user signs in on the Mac's browser,
  then runs `doctolib auth-sync` there. Do not loop.
- `DOCTOLIB_VAULT=off` keeps the session in the working copy only (no broker
  call).
- macOS may ask to let `security` read the browser's Safe Storage key; a denied
  prompt looks exactly like being signed out.
- `DOCTOLIB_COOKIE` (a full Cookie header) overrides the browser lookup.
- `--country de|it` (or `DOCTOLIB_COUNTRY`) switches site; the session must be
  for that site.

## Output conventions

- Default: one line per record, tab-separated, the id or slug the next command
  takes at the end.
- `--json`: normalized records on stdout, nothing else. `--raw` (on `patients`,
  `search`, `profile`) prints Doctolib's answer untouched.
- Logs and counts go to stderr (`--debug` for HTTP details).
- Times are the practice's local time with the offset written out
  (`2026-11-08 09:30+01:00`), because that is when the patient must show up.

## Commands

```bash
# Read, no login
doctolib search dentiste --city Paris                    # 20 per page, slug last
doctolib search 'médecin généraliste' --city Lyon --telehealth --json
doctolib profile <slug-or-url>                           # places + bookable motives (ids)
doctolib slots <slug-or-url> --motive urgence            # name fragment or motive id
doctolib slots <slug-or-url> --motive 6089080 --days 30 --practice 299047 --json
doctolib earliest dentiste --city Paris --days 14         # ranked by first open slot
doctolib earliest dermatologue --city Lyon --days 60 --pages 2

# Read, account (browser session, else saved session)
doctolib whoami --json                                  # holder, patient count, session source
doctolib auth-status --json                             # vault / pending / local, no secrets
doctolib patients                                       # holder ("main") and relatives
doctolib appointments                                   # upcoming
doctolib appointments --past --since 2025-01-01         # history, newest first
doctolib appointments --past --patient Alice --json
doctolib documents --limit 20                           # newest first
doctolib documents --unread
doctolib documents --patient Alice --kind medicine_prescription --json

# Write: session to the vault (Mac; may ask for 1Password approval, exit 3 while pending)
doctolib auth-sync

# Local write (download; marks the document as read on Doctolib)
doctolib download <doc-id> [<doc-id> …] --target-dir ~/Downloads/doctolib
doctolib download <doc-id> -o ordonnance.pdf --json     # [{"id", "path", "bytes"}]
```

## Recipes

- **Next appointment:** `doctolib appointments --limit 1`.
- **Find a dentist with an early slot nearby:**
  `doctolib earliest dentiste --city 'Paris 18' --days 14`, then
  `doctolib slots <slug> --motive <motive>` for the full list. Booking is done by
  the user on the practitioner's page (`url` in `--json`).
- **Latest prescription as PDF:**
  `doctolib documents --kind medicine_prescription --limit 1 --json`, then
  `doctolib download <id>`.
- **All invoices of a year:**
  `doctolib documents --kind invoice --since 2025-01-01 --json | jq -r '.[] | select(.created_at < "2026") | .id' | xargs doctolib download --target-dir DIR`.
- **When did we last see a given doctor:**
  `doctolib appointments --past --json > appts.json`, then filter with `jq`.

## Gotchas

- Read-only by design. Booking is a four-step server-side funnel with a CSRF
  token that rotates per request; cancelling needs the same token. Neither works
  with a cookie replay, so the CLI does not try.
- `download` marks the document as read on Doctolib (measured: `viewed_at` set
  after one download), like opening it on the website. `documents --unread`
  is therefore only meaningful before downloading.
- Search needs a city: `--city` is geocoded with OpenStreetMap (Nominatim,
  cached in `~/.cache/doctolib-cli/places.json`) into the bounding box Doctolib
  filters on. Without a box Doctolib silently returns nationwide results.
- Search answers HTTP 206 on success (paged results).
- `availabilities.json` covers about two weeks per call; `slots` walks
  15-day windows. A practice that has not opened its calendar that far answers
  `reason: not_opened_availability`, shown instead of slots; that is not
  "fully booked".
- The same motive name (e.g. "Urgence dentaire") has one id per practice;
  `--motive <name>` queries all of them, `--practice` narrows to one.
- Motives flagged `existing-patients-only` in `profile` show slots that a new
  patient cannot book.
- Measured (2026-11, doctolib.fr): `earliest` over 20 practitioners and 7 days
  takes about 5 s; an account with 22 past appointments and 16 documents lists
  each in under 2 s.
- Doctolib's bot shield (DataDome) lets JSON calls through with a browser
  User-Agent and answers 403 to others; the HTML pages are blocked much harder.
  Do not scrape pages.
- Measured (2026-12, Scaleway datacenter IP, no cookie): `search` succeeds and
  `/account/master_patients.json` answers 401 (served by Cloudflare), not 403,
  so the account API is not shield-blocked from a server before the session is
  checked. With a saved session the box reads the account, and renews an
  expired one through the saved SSO cookies, from that IP too (measured
  2026-12-01).
- `--debug` logs every request line; OAuth `code`, `state`, `session_state`
  and `nonce` values are masked.
