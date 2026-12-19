# CTF TEKNOFEST 4.0 × AIRICE — Writeup & Recap

Post-event technical recap from **CTF TEKNOFEST 4.0 × AIRICE** (Air University Karachi Campus — December 15–17, 2026).

## Event Summary
- **Event:** CTF TEKNOFEST 4.0 × AIRICE
- **Dates:** December 15–17, 2026 (Air University Karachi Campus)
- **Result:** **13th Place** · **230 points**
- **Team:** `BLACKSTROKE` — Ali Mohammad Rajput *(Team Lead · 160 pts)* · Muhammad Subhan *(70 pts)*
- **Forensics:** All 6 Forensics flags accepted on the scoreboard (discovered via SSRF lateral pivot)
- **Redaction Note:** Event LAN IP is replaced with `<TARGET_IP>`, and captured flags are kept as `FLAG{REDACTED}`

---

## Unintended Lateral Pivot via SSRF (`[26]` SSRF Internal Fetch)

- **Origin Challenge:** `[26]` SSRF Internal Fetch — *Web / Hard (30 pts · 0 solves)*
- **Official Hint:** *"The URL fetcher can request loopback and internal addresses on behalf of the server."*
- **Impact:** Enumerated the shared internal Docker subnet (`172.19.0.0/24`) and retrieved 6 valid sibling-container flags (`chall_20`, `chall_09`, `chall_08`, `chall_28`, `chall_10`, `chall_19`)
- **Flag Status:** `FLAG{REDACTED}` *(accepted on scoreboard as Forensics flags; `[26]`'s own intended flag stayed unsolved)*

### Summary
While exploiting `[26]` (**Apex External Webhook Dispatcher**), the `url` GET parameter fetched arbitrary internal addresses without validation, reaching both `127.0.0.1` and the flat internal Docker bridge (`172.19.0.0/24`). Because challenges were hosted locally by IP without container isolation or authentication on `/`, sweeping port `80` across the subnet returned six sibling-container flags directly in HTTP response bodies.

### Enumeration & Analysis
1. Confirmed `<TARGET_IP>:10026/?url=` could fetch internal loopback and `172.19.0.0/24` addresses.
2. Swept ~30 hosts on `172.19.0.0/24` (port `80`) through the SSRF endpoint using PowerShell:

```powershell
$base = "http://<TARGET_IP>:10026/?url="
$target = [uri]::EscapeDataString("[http://172.19.0.6:80/](http://172.19.0.6:80/)")
Invoke-WebRequest -Uri ($base + $target) -UseBasicParsing
```

3. Discovered multiple internal challenge portals during the sweep (*Apex Enterprise SSO*, *Apex Staff Portal*, *Apex Corporate Knowledgebase*, *Apex Document Repository*, *Apex Network Diagnostic Gateway*, *Apex Account Verification Gateway*, *Apex Cloud Infrastructure - Diagnostic System*, *Apex Enterprise Vault - Authentication*, *Apex Microservice Identity Gateway*, and *Apex Public Asset Catalog*).

### Accepted Flags Captured via Pivot

| # | Container ID | Internal Address | Method | Status | Flag |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `chall_20` | `172.19.0.6:80/` | SSRF GET via `[26]` | Accepted | `FLAG{REDACTED}` |
| 2 | `chall_09` | `172.19.0.13:80/` | SSRF GET via `[26]` | Accepted | `FLAG{REDACTED}` |
| 3 | `chall_08` | `172.19.0.17:80/` | SSRF GET via `[26]` | Accepted | `FLAG{REDACTED}` |
| 4 | `chall_28` | `172.19.0.18:80/` | SSRF GET via `[26]` | Accepted | `FLAG{REDACTED}` |
| 5 | `chall_10` | `172.19.0.19:80/` | SSRF GET via `[26]` | Accepted | `FLAG{REDACTED}` |
| 6 | `chall_19` | `172.19.0.31:80/` | SSRF GET via `[26]` | Accepted | `FLAG{REDACTED}` |

### Key Takeaways & Remediation
- **Isolate containers:** Sharing one flat Docker bridge network lets a single SSRF bug turn into lateral reconnaissance across sibling services.
- **Authenticate internal services:** Treating "not internet-facing" as a security control fails the moment any service in the same subnet allows arbitrary outbound fetches.
- **Lock down fetch endpoints:** Enforce strict scheme/host allowlists and block private/link-local IP ranges on URL-fetching features.

---

## Unsolved / Pending Upsolves

### `[03]` Cookie Role Flip *(Web · Easy · 10 pts · 4 solves)*
- **Target:** `http://<TARGET_IP>:10003`
- **Official Hint:** *"Inspect the `session_role` HTTP cookie; it contains Base64-encoded JSON role claims."*
- **Observation:** Cookie held unsigned Base64 JSON (`{"role": "guest", "user": "guest_user"}`). Forging `{"role": "admin", "user": "admin"}` was identified, but no captured flag was saved in session notes.

### `[26]` SSRF Internal Fetch — Intended Flag *(Web · Hard · 30 pts · 0 solves)*
- **Target:** `http://<TARGET_IP>:10026`
- **Status:** Confirmed internal SSRF and swept ~30 hosts on `172.19.0.0/24`, but the challenge's own flag was not located (finished the event with 0 solves).

### `[23]` Reverse Transformation *(Web/Crypto · Medium · 20 pts)*
- **Target:** `http://<TARGET_IP>:10023` (*Apex Firmware Checksum Validator*)
- **Hint captured:** `(c * 11 + 29) ^ 0x6C` (reversible affine transformation; submit via `POST /submit` with `flag=<FLAG_STRING>`)
- **Output captured:** `[115, 13, 132, 70, 10, 50, 249, 36, 173, 173, 94, 47, 34, 94, 111, 24, 67, 94, 117, 111, 36, 187, 98, 19, 142, 111, 160, 94, 36, 63, 65, 22, 3, 3, 34, 3, 16]`
- **Status:** Not attempted during the event — queued as a post-event Python upsolve.
