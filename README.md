# apex-recon

A single-command, deep attack-surface mapper for bug-bounty recon. It chains every
good URL source, crawls **deep** (iterative `katana | katana | katana` + hakrawler +
gospider), pulls and analyses JavaScript for **secrets and hidden endpoints**, splits
everything into **js / endpoints / params**, builds a **target-specific wordlist** from
the findings, then **fuzzes** with it and writes the hits back to disk.

Priorities, in order: **powerful → quiet → fast.** It favours coverage over speed and
keeps the screen clean — the only thing you see while it runs is a progress bar, ETA,
live counters, and the source it's currently visiting. All tool noise goes to a logfile.

> **Scope / legal:** only run this against assets you are authorised to test — your own
> systems, or a target that is explicitly in scope for a bug-bounty program or engagement.
> You own what you point it at.

---

## Why one Python file (not bash/go)

The heavy lifting is delegated to best-in-class Go/py CLIs (katana, gau, httpx, jsluice,
ffuf…). The orchestrator is a single stdlib-only Python file so the live progress UI, the
ETA maths, the JS parsing, the wordlist mutation, and the categorisation all live in one
readable, hackable place — and it runs anywhere with zero `pip install`.

---

## Install

```bash
# 1) get the tools (Go + pipx + SecLists)
chmod +x install-deps.sh && ./install-deps.sh

# 2) make sure Go's bin dir is on PATH
echo 'export PATH="$PATH:$(go env GOPATH)/bin"' >> ~/.bashrc && source ~/.bashrc

# 3) check what's wired up
python3 apex-recon.py --check
```

`apex-recon` degrades gracefully: whatever tool is missing, that source is skipped and
the run continues (the `--check` report lists what's present). It only *needs* one URL
source + a crawler to be useful (e.g. `gau` + `katana` + `httpx`).

Optional but recommended: add subfinder API keys in
`~/.config/subfinder/provider-config.yaml` for far better passive subdomain coverage.

---

## Usage

```bash
python3 apex-recon.py example.com                 # apex → full pipeline, subs ON
python3 apex-recon.py app.example.com             # single host → subs OFF, host-focused
python3 apex-recon.py '*.example.com' --headless  # wildcard + SPA (headless) crawl
python3 apex-recon.py example.com --stealth       # slow & quiet (dodge WAFs / rate limits)
python3 apex-recon.py example.com --aggressive    # deepest: depth 4, 4 crawl passes
python3 apex-recon.py example.com -H 'Cookie: session=…'   # authenticated recon
python3 apex-recon.py --check                     # dependency status only
```

Tip: `chmod +x apex-recon.py` and run it as `./apex-recon.py …`.

### Scope resolution
| You pass | Subdomain enum | Scope |
|---|---|---|
| `example.com` (apex) | ON | `*.example.com` |
| `app.example.com` (has subdomain) | OFF | `*.example.com` (use `--strict-host` for exact) |
| `*.example.com` | ON | `*.example.com` |

Override any time with `--subs` / `--no-subs` / `--strict-host`.

### Authenticated runs
The bugs that pay most (IDOR, BOLA, mass-assignment, auth bypass) live behind a login.
Pass `-H` once and **every** tool that supports it (httpx, katana, hakrawler, JS
download, ffuf) sends those headers:

```bash
python3 apex-recon.py app.target.com \
  -H 'Cookie: session=eyJ…' \
  -H 'Authorization: Bearer eyJ…'
```

### Key options
```
scope        --subs / --no-subs / --strict-host
depth        -d/--depth 3            crawl depth per pass
             --crawl-passes 3        iterative katana passes (= katana|katana|katana)
             --max-seeds 1500        new seeds fed into each next pass
             --headless              browser crawl for SPA/JS routes (needs Chrome)
             --no-gospider / --no-waymore
rate         --rate 150             requests/sec per tool
             -t/--threads 40        concurrency
             --stealth              preset: rate 25, threads 15
             --aggressive           preset: rate 400, threads 80, depth 4, passes 4
js/secrets   --max-js-size 5000000   bytes per JS file
             --no-trufflehog        skip the verified-secret pass
fuzz         --no-fuzz              skip fuzzing
             --fuzz-all             fuzz every live host (default: top 8)
             --max-fuzz-hosts 8
             --recursion 0          ffuf recursion depth (0 = off)
timeouts     --src-timeout 600  --crawl-timeout 1200  --fuzz-timeout 600  (seconds)
display      --no-color  --no-animate
```

---

## Pipeline (9 stages)

1. **Subdomain enumeration** — `subfinder -all` + `assetfinder` + `crt.sh`, resolve with `dnsx`.
2. **Live host probing** — `httpx` (status, title, tech, redirects) → live hosts.
3. **Passive URL collection** — `gau` (wayback/otx/commoncrawl/urlscan) + `waybackurls` +
   `waymore` (deep archive) + `katana -passive`. Every source is shown as it's visited.
4. **Deep crawl** — the powerful part:
   - **Iterative katana** — pass 1 seeds the live hosts and crawls to depth *D*; each pass
     feeds the *newly discovered* pages back in as seeds and crawls them to depth *D* again.
     `--crawl-passes 3` is your literal `katana | katana | katana`, reaching further than any
     single crawl. `-jc -kf all` pull JS-referenced URLs, robots, and sitemaps.
   - **hakrawler** and **gospider** add HTML/link coverage other crawlers miss.
   - Everything is filtered back to scope after each pass.
5. **Merge & normalise** — combine passive + active, dedupe/normalise with `uro`.
6. **Categorise** — split into `js_urls.txt`, `endpoints.txt`, `params.txt`,
   `urls_with_params.txt`, plus an extension breakdown.
7. **JS analysis & secret hunt** — keep live JS (`httpx -mc 200`), download in parallel,
   beautify, then:
   - **endpoints** via `jsluice` (AST — understands string concatenation) with a safe regex
     fallback; merged back into `endpoints.txt`.
   - **secrets** via `jsluice secrets` + a 20-pattern high-signal regex pack + a
     `trufflehog --only-verified` pass (zero false positives). Written redacted to
     `findings/secrets.txt`.
8. **Target wordlist** — mine path segments, param names, JS identifiers, subdomain labels
   and the target name; drop cache-busting hashes and random blobs; rank by frequency →
   `wordlists/target.txt`.
9. **Fuzz** — `ffuf -ac` with `target.txt` (+ SecLists `raft-medium-words` if present) against
   the primary host and top *N* live hosts. Hits → `fuzz/results.txt` and `results.json`.

Any stage that errors is logged and the pipeline continues; **Ctrl-C** cleans up and still
writes a partial summary.

---

## Output

```
recon_<host>_<timestamp>/
├── subdomains.txt              all discovered subdomains
├── subdomains_resolved.txt     (if dnsx present)
├── live.txt                    httpx: url  [status] [title] [tech]
├── live_urls.txt               bare live URLs
├── urls/
│   ├── passive.txt             gau / wayback / waymore / katana-passive
│   ├── active.txt              deep crawl output
│   └── all.txt                 merged + normalised (uro)
├── js/
│   ├── js_urls.txt             every .js URL
│   ├── js_alive.txt            200-only JS
│   ├── js_endpoints.txt        endpoints pulled out of JS (jsluice)
│   └── files/                  downloaded (beautified) JS
├── findings/
│   ├── endpoints.txt           non-static endpoints (+ JS endpoints merged in)
│   ├── params.txt              unique parameter names
│   ├── urls_with_params.txt    URLs that carry parameters (fuzz these values)
│   ├── secrets.txt             redacted secret candidates + source file
│   └── extensions.txt          extension histogram
├── wordlists/
│   ├── target.txt              target-specific fuzz wordlist (frequency-ranked)
│   ├── params.txt              param-name wordlist
│   └── fuzz_effective.txt      target + SecLists (what was actually fuzzed)
├── fuzz/
│   ├── results.txt             status  length  url
│   └── results.json            full ffuf results
├── apex-recon.log              every command + all tool stderr/stdout
└── summary.txt                 the end screen, plain text
```

---

## After the run — what to actually do

`apex-recon` maps the surface; it does **not** confirm bugs. Following the bug-bounty
methodology it was built from:

- **Secrets:** a found key ≠ a bug. Prove what it accesses before reporting (a source-map
  or analytics key with no impact is not a finding).
- **Endpoints/params:** feed `findings/params.txt` into `arjun` for hidden-param discovery;
  diff v1 vs v2 API paths; look for ID parameters → IDOR.
- **JS endpoints:** grep `js/files/` for `firebase`, `s3`, `amazonaws`, `graphql`,
  `internal`, admin routes — quick-win cloud misconfigs and undocumented APIs.
- **Fuzz hits:** manually verify 200/403/500s; a 403 on `/.git` or `/.env` is worth a
  bypass attempt.

Then go **deep on one bug class at a time** — that's where the payouts are.

---

## Notes & limitations

- `--headless` needs Chrome/Chromium installed for katana's browser crawl (SPA routes).
- Apex detection handles common 2-part TLDs (`co.uk`, `com.au`, …); for unusual ones use
  `--strict-host` or pass the exact host.
- Default rate limits are deliberately moderate. Use `--stealth` on WAF-heavy targets and
  `--aggressive` only where you're sure the target can take it (and it's in scope).
- This is recon automation — automation finds what everyone else's automation finds.
  Use it to build the map fast, then hunt manually for the unique bugs.
