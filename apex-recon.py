#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
apex-recon  —  deep, all-in-one recon & attack-surface mapper for bug bounty.

One tool, one command. It gathers URLs from every passive source, crawls deep
(iterative katana + hakrawler + gospider), pulls & analyses JavaScript for
secrets and hidden endpoints, splits everything into js / endpoints / params,
builds a target-specific wordlist from the findings, then fuzzes with it and
writes the hits back to disk.

Design goals (in order): POWERFUL  >  quiet  >  fast.
  * Powerful  : every source, deep iterative crawl, AST-based JS analysis.
  * Quiet     : the only thing on screen is a progress bar, ETA, colours, and
                the source currently being visited. All tool noise -> logfile.
  * Not fast  : sane rate limits by default (good bounty etiquette, dodges WAFs).

Language choice: Python orchestrator (stdlib only, no pip install needed) so the
live progress UI, ETA maths, JS parsing, wordlist mutation and categorisation
all live in one readable, hackable file — while the heavy lifting is delegated
to the best-in-class Go/py CLIs (katana, gau, httpx, jsluice, ffuf, ...).

SCOPE / LEGAL: only run this against assets you are explicitly authorised to
test (your own systems or an in-scope bug-bounty / pentest target). You own
what you point it at.

Author: built with the bug-bounty + bb-methodology playbooks.
"""

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import textwrap
import threading
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime

VERSION = "1.1"

# ----------------------------------------------------------------------------- #
#  Colour + terminal helpers
# ----------------------------------------------------------------------------- #
class C:
    """ANSI palette. Disabled automatically when output isn't a TTY."""
    enabled = sys.stdout.isatty()
    RESET = "\033[0m"; BOLD = "\033[1m"; DIM = "\033[2m"; ITAL = "\033[3m"
    RED = "\033[38;5;203m"; GREEN = "\033[38;5;114m"; YELLOW = "\033[38;5;221m"
    BLUE = "\033[38;5;75m"; MAG = "\033[38;5;176m"; CYAN = "\033[38;5;80m"
    ORANGE = "\033[38;5;215m"; GREY = "\033[38;5;245m"; WHITE = "\033[38;5;255m"
    HIDE = "\033[?25l"; SHOW = "\033[?25h"

    @classmethod
    def paint(cls, s, col):
        if not cls.enabled:
            return s
        return f"{col}{s}{cls.RESET}"


def c(s, col):
    return C.paint(str(s), col)


def human(n):
    """1234567 -> 1,234,567"""
    try:
        return f"{int(n):,}"
    except Exception:
        return str(n)


def hhmmss(seconds):
    seconds = int(max(0, seconds))
    m, s = divmod(seconds, 60)
    h, m = divmod(m, 60)
    if h:
        return f"{h:d}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


# ----------------------------------------------------------------------------- #
#  Live progress UI  (spinner + bar + ETA + counters, all on a fixed block)
# ----------------------------------------------------------------------------- #
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


class UI:
    """
    A single, always-at-the-bottom status block that a background thread keeps
    repainting. Stage functions just mutate state (set_source / set_sub / bump);
    the painter turns that into a colourful animated block.

    Falls back to plain one-line notes when stdout is not a TTY.
    """

    def __init__(self, stages, animate=True):
        # stages: list of (key, label, weight)
        self.stages = stages
        self.total_weight = sum(w for _, _, w in stages) or 1
        self.idx = -1
        self.sub = 0.0                 # 0..1 progress inside the current stage
        self.source = ""               # e.g. "waybackurls" or "katana pass 2/3"
        self.counts = defaultdict(int) # subdomains / urls / js / secrets ...
        self.start = time.time()
        self.stage_start = self.start
        self._prev_lines = 0
        self._frame = 0
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None
        self.animate = animate and sys.stdout.isatty()
        self.done_flag = False

    # -- lifecycle ---------------------------------------------------------- #
    def __enter__(self):
        if self.animate:
            sys.stdout.write(C.HIDE)
            sys.stdout.flush()
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, *a):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1.0)
        if self.animate:
            with self._lock:
                self._clear_block()
            sys.stdout.write(C.SHOW)
            sys.stdout.flush()

    # -- state mutation ----------------------------------------------------- #
    def stage(self, i):
        with self._lock:
            if self.animate:
                self._clear_block()
            self.idx = i
            self.sub = 0.0
            self.source = ""
            self.stage_start = time.time()
            key, label, _ = self.stages[i]
            head = c(f"[{i + 1}/{len(self.stages)}]", C.CYAN)
            if not self.animate:
                print(f"{head} {c(label, C.BOLD)}")
            else:
                self._paint()

    def set_source(self, s):
        with self._lock:
            self.source = s
            if not self.animate and s:
                print(f"    {c('->', C.GREY)} {c(s, C.BLUE)}")
            elif self.animate:
                self._paint()

    def set_sub(self, frac):
        with self._lock:
            self.sub = min(1.0, max(0.0, frac))
            if self.animate:
                self._paint()

    def bump(self, key, n=1):
        with self._lock:
            self.counts[key] += n

    def set_count(self, key, n):
        with self._lock:
            self.counts[key] = n

    def note(self, msg, col=C.GREY, symbol="i"):
        """Print a permanent line above the live block."""
        line = f"  {c(symbol, col)} {msg}"
        with self._lock:
            if self.animate:
                self._clear_block()
                print(line)
                self._paint()
            else:
                print(line)

    # -- painter ------------------------------------------------------------ #
    def _completed_weight(self):
        return sum(w for _, _, w in self.stages[: max(0, self.idx)])

    def _overall_frac(self):
        done = self._completed_weight()
        if self.idx >= 0:
            done += self.stages[self.idx][2] * self.sub
        return min(1.0, done / self.total_weight)

    def _eta(self):
        frac = self._overall_frac()
        elapsed = time.time() - self.start
        if frac <= 0.02:
            return None
        total_est = elapsed / frac
        return max(0, total_est - elapsed)

    def _bar(self, frac, width):
        filled = int(round(frac * width))
        filled = min(width, filled)
        return c("█" * filled, C.GREEN) + c("░" * (width - filled), C.GREY)

    def _lines(self):
        if self.idx < 0:
            return []
        cols = shutil.get_terminal_size((90, 24)).columns
        barw = max(14, min(30, cols - 46))
        spin = SPINNER[self._frame % len(SPINNER)]
        key, label, _ = self.stages[self.idx]
        elapsed = time.time() - self.start
        eta = self._eta()
        eta_s = "~" + hhmmss(eta) if eta is not None else "--:--"
        frac = self._overall_frac()

        l1 = (f"  {c(spin, C.CYAN)} {c(f'[{self.idx + 1}/{len(self.stages)}]', C.CYAN)} "
              f"{c(label, C.BOLD + C.WHITE)}")
        clock = f"{c('elapsed', C.GREY)} {c(hhmmss(elapsed), C.WHITE)}   {c('ETA', C.GREY)} {c(eta_s, C.ORANGE)}"
        # right-align the clock on the same visual row when width allows
        l1 = f"{l1}"
        l2 = f"      {c('->', C.GREY)} {c(self.source or '...', C.BLUE)}"
        l3 = f"  {self._bar(frac, barw)} {c(f'{frac * 100:5.1f}%', C.WHITE)}   {clock}"
        cnt = self.counts
        chips = [
            ("subs", cnt.get("subdomains", 0), C.MAG),
            ("live", cnt.get("live", 0), C.CYAN),
            ("urls", cnt.get("urls", 0), C.GREEN),
            ("js", cnt.get("js", 0), C.YELLOW),
            ("params", cnt.get("params", 0), C.BLUE),
            ("secrets", cnt.get("secrets", 0), C.RED),
            ("fuzz", cnt.get("fuzz", 0), C.ORANGE),
        ]
        chip_str = "   ".join(f"{c(k, col)} {c(human(v), C.WHITE)}" for k, v, col in chips)
        l4 = f"      {chip_str}"
        out = []
        for ln in (l1, l2, l3, l4):
            out.append(ln)
        return out

    def _clear_block(self):
        if self._prev_lines:
            sys.stdout.write(f"\033[{self._prev_lines}A")  # up to top of block
            sys.stdout.write("\033[J")                     # clear to end of screen
            self._prev_lines = 0

    def _paint(self):
        if not self.animate:
            return
        lines = self._lines()
        self._clear_block()
        sys.stdout.write("\n".join(lines) + "\n")
        sys.stdout.flush()
        self._prev_lines = len(lines)

    def _loop(self):
        while not self._stop.is_set():
            with self._lock:
                self._frame += 1
                self._paint()
            time.sleep(0.1)


# ----------------------------------------------------------------------------- #
#  Tool registry / dependency check
# ----------------------------------------------------------------------------- #
# key -> (binary, purpose, install-hint)
TOOLS = {
    "subfinder":   ("subfinder",   "passive subdomain enum",      "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    "assetfinder": ("assetfinder", "subdomain enum",              "go install github.com/tomnomnom/assetfinder@latest"),
    "httpx":       ("httpx",       "live host probing/fingerprint","go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    "dnsx":        ("dnsx",        "dns resolution",              "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
    "gau":         ("gau",         "passive urls (wayback/otx/cc/urlscan)", "go install github.com/lc/gau/v2/cmd/gau@latest"),
    "waybackurls": ("waybackurls", "passive urls (wayback)",      "go install github.com/tomnomnom/waybackurls@latest"),
    "waymore":     ("waymore",     "passive urls (deep archive)", "pipx install waymore"),
    "katana":      ("katana",      "deep JS-aware crawler",       "go install github.com/projectdiscovery/katana/cmd/katana@latest"),
    "hakrawler":   ("hakrawler",   "fast html crawler",           "go install github.com/hakluke/hakrawler@latest"),
    "gospider":    ("gospider",    "web spider",                  "go install github.com/jaeles-project/gospider@latest"),
    "uro":         ("uro",         "url dedupe/normalise",        "pipx install uro"),
    "unfurl":      ("unfurl",      "url component extraction",    "go install github.com/tomnomnom/unfurl@latest"),
    "jsluice":     ("jsluice",     "AST JS url/secret extraction","go install github.com/BishopFox/jsluice/cmd/jsluice@latest"),
    "mantra":      ("mantra",      "JS secret scanner",           "go install github.com/Brosck/mantra@latest"),
    "trufflehog":  ("trufflehog",  "verified secret scanner",     "go install github.com/trufflesecurity/trufflehog/v3@latest"),
    "nuclei":      ("nuclei",      "exposure/template scanner",   "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    "ffuf":        ("ffuf",        "content/parameter fuzzer",    "go install github.com/ffuf/ffuf/v2@latest"),
    "js-beautify": ("js-beautify", "beautify minified JS",        "pip install jsbeautifier"),
    "anew":        ("anew",        "append-if-new",               "go install github.com/tomnomnom/anew@latest"),
}


def have(tool):
    binary = TOOLS.get(tool, (tool,))[0]
    return shutil.which(binary) is not None


def dependency_table():
    rows = []
    for key, (binary, purpose, hint) in TOOLS.items():
        ok = shutil.which(binary) is not None
        rows.append((ok, binary, purpose, hint))
    return rows


def print_dependency_report():
    rows = dependency_table()
    present = [r for r in rows if r[0]]
    missing = [r for r in rows if not r[0]]
    print(c("\n  Dependency check", C.BOLD + C.WHITE))
    print(c("  " + "-" * 66, C.GREY))
    for ok, binary, purpose, hint in rows:
        mark = c("✓", C.GREEN) if ok else c("✗", C.RED)
        name = c(f"{binary:<13}", C.WHITE if ok else C.GREY)
        print(f"  {mark} {name} {c(purpose, C.GREY)}")
    print(c("  " + "-" * 66, C.GREY))
    print(f"  {c(len(present), C.GREEN)} present   {c(len(missing), C.RED)} missing\n")
    if missing:
        print(c("  Install the missing ones (needs Go + pipx/pip):", C.YELLOW))
        for ok, binary, purpose, hint in missing:
            print(f"    {c(binary, C.WHITE)}: {c(hint, C.DIM + C.GREY)}")
        print(c("\n  Also grab SecLists for the fuzz base wordlist:", C.YELLOW))
        print(f"    {c('git clone https://github.com/danielmiessler/SecLists ~/SecLists', C.DIM + C.GREY)}\n")


# ----------------------------------------------------------------------------- #
#  Built-in fallbacks (used only when the good tools / SecLists are absent)
# ----------------------------------------------------------------------------- #
COMMON_PATHS = """admin api api/v1 api/v2 app assets auth backup backups config
dashboard debug dev docs graphql health internal login logout metrics old
private prod public robots.txt sitemap.xml staging static status swagger
swagger.json test tests tmp upload uploads user users v1 v2 wp-admin wp-login.php
.git/config .env .env.local .env.prod .aws/credentials actuator actuator/env
actuator/health actuator/heapdump server-status phpinfo.php info.php console
management portal secure settings account billing invoice invoices order orders
export import download files file cdn media images img js css fonts vendor
node_modules .well-known/security.txt api-docs openapi.json redoc graphiql""".split()

# Secret patterns — high-signal set. Prefer jsluice / trufflehog when installed.
SECRET_PATTERNS = [
    ("AWS Access Key ID",     re.compile(r"AKIA[0-9A-Z]{16}")),
    ("AWS (asia/temp) Key",   re.compile(r"A[SK]IA[0-9A-Z]{16}")),
    ("Google API Key",        re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("GCP OAuth Client",      re.compile(r"[0-9]+-[0-9a-z_]{32}\.apps\.googleusercontent\.com")),
    ("Firebase Cloud Msg",    re.compile(r"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}")),
    ("Slack Token",           re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,48}")),
    ("Slack Webhook",         re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}")),
    ("Stripe Live Secret",    re.compile(r"sk_live_[0-9a-zA-Z]{20,}")),
    ("Stripe Live Publish",   re.compile(r"pk_live_[0-9a-zA-Z]{20,}")),
    ("GitHub Token",          re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}")),
    ("JWT",                   re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")),
    ("Private Key Block",     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("Twilio Key (SK)",       re.compile(r"SK[0-9a-fA-F]{32}")),
    ("SendGrid Key",          re.compile(r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}")),
    ("Mailgun Key",           re.compile(r"key-[0-9a-zA-Z]{32}")),
    ("Square Access Token",   re.compile(r"sq0atp-[0-9A-Za-z\-_]{22}")),
    ("Creds in URL",          re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]{2,9}://[^/\s:@'\"]{2,40}:[^/\s:@'\"]{2,40}@")),
    ("S3 Bucket URL",         re.compile(r"[a-z0-9.\-]{3,63}\.s3[.-][a-z0-9\-]*\.?amazonaws\.com")),
    ("Generic API secret",    re.compile(r"(?i)(?:api[_-]?key|apikey|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|password)\"?\s*[:=]\s*[\"'][0-9a-zA-Z\-_.=/+]{12,}[\"']")),
]

STATIC_EXT = {"png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "css",
              "woff", "woff2", "ttf", "eot", "otf", "mp4", "webm", "mp3", "avi",
              "pdf", "zip", "gz", "map"}

COMMON_2LD = {"co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
              "co.jp", "co.nz", "co.in", "com.br", "com.mx", "co.za", "com.sg"}


def apex_of(host):
    host = host.strip().lstrip("*.").split("/")[0].split(":")[0].lower()
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last2 = ".".join(labels[-2:])
    if last2 in COMMON_2LD and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last2


# ----------------------------------------------------------------------------- #
#  The orchestrator
# ----------------------------------------------------------------------------- #
CURRENT_PROC = {"p": None}
STOP = threading.Event()


class Recon:
    def __init__(self, target, opts):
        self.raw_target = target
        self.wildcard = target.strip().startswith("*.")
        self.host = target.strip().lstrip("*.").split("/")[0]
        self.apex = apex_of(self.host)
        self.opts = opts

        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base = re.sub(r"[^a-zA-Z0-9._-]", "_", self.host)
        self.outdir = opts.output or f"recon_{base}_{stamp}"
        self.dir = {
            "root": self.outdir,
            "urls": os.path.join(self.outdir, "urls"),
            "js": os.path.join(self.outdir, "js"),
            "jsfiles": os.path.join(self.outdir, "js", "files"),
            "findings": os.path.join(self.outdir, "findings"),
            "wordlists": os.path.join(self.outdir, "wordlists"),
            "fuzz": os.path.join(self.outdir, "fuzz"),
        }
        for p in self.dir.values():
            os.makedirs(p, exist_ok=True)
        self.logpath = os.path.join(self.outdir, "apex-recon.log")
        self.log = open(self.logpath, "a", buffering=1, encoding="utf-8", errors="replace")

        # scope: keep hosts under the apex (or exactly the host if --strict-host)
        if opts.strict_host:
            self.scope_re = re.compile(r"^https?://" + re.escape(self.host) + r"(?:[:/?#]|$)", re.I)
        else:
            self.scope_re = re.compile(r"^https?://([a-z0-9_-]+\.)*" + re.escape(self.apex) + r"(?:[:/?#]|$)", re.I)

        self.ui = None  # set in run()
        self.headers = list(opts.header or [])

    # ---- small io helpers ------------------------------------------------- #
    def p(self, key, name):
        return os.path.join(self.dir[key], name)

    def _read(self, path):
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8", errors="replace") as f:
            return [ln.rstrip("\n") for ln in f if ln.strip()]

    def _write(self, path, lines):
        with open(path, "w", encoding="utf-8", errors="replace") as f:
            for ln in lines:
                f.write(ln + "\n")
        return path

    def _dedupe(self, path):
        seen, out = set(), []
        for ln in self._read(path):
            if ln not in seen:
                seen.add(ln)
                out.append(ln)
        self._write(path, out)
        return len(out)

    @staticmethod
    def _looks_bogus(url):
        """Drop crawler-extraction artifacts: escaped-backslash paths (\\.js from
        regex/string literals), control chars, etc."""
        try:
            path = urllib.parse.urlparse(url).path
        except Exception:
            return True
        if "%5c" in path.lower() or "\\" in path:
            return True
        if "\\" in urllib.parse.unquote(path):
            return True
        if any(ord(ch) < 32 for ch in path):
            return True
        return False

    def _in_scope(self, url):
        return bool(self.scope_re.match(url)) and not self._looks_bogus(url)

    # ---- subprocess runner (all noise -> logfile) ------------------------- #
    def run(self, cmd, out_path=None, feed=None, timeout=None):
        """Run cmd quietly. stdout -> out_path (or /dev/null), stderr -> log.
        Optional 'feed' bytes piped to stdin. Returns exit code."""
        if STOP.is_set():
            return -1
        self.log.write(f"\n$ {' '.join(cmd)}\n")
        self.log.flush()
        stdout_f = open(out_path, "w", encoding="utf-8", errors="replace") if out_path else subprocess.DEVNULL
        try:
            p = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if feed is not None else subprocess.DEVNULL,
                stdout=stdout_f if out_path else subprocess.DEVNULL,
                stderr=self.log,
            )
            CURRENT_PROC["p"] = p
            if feed is not None:
                try:
                    p.stdin.write(feed if isinstance(feed, bytes) else feed.encode())
                    p.stdin.close()
                except BrokenPipeError:
                    pass
            p.wait(timeout=timeout)
            return p.returncode
        except subprocess.TimeoutExpired:
            p.kill()
            self.log.write("  [timeout, killed]\n")
            return -9
        except FileNotFoundError:
            self.log.write("  [binary not found]\n")
            return 127
        finally:
            CURRENT_PROC["p"] = None
            if out_path:
                stdout_f.close()

    def run_capture(self, cmd, feed=None, timeout=None):
        if STOP.is_set():
            return ""
        self.log.write(f"\n$ {' '.join(cmd)}\n")
        try:
            p = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if feed is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=self.log, text=True,
            )
            CURRENT_PROC["p"] = p
            out, _ = p.communicate(input=feed, timeout=timeout)
            return out or ""
        except subprocess.TimeoutExpired:
            p.kill()
            return ""
        except FileNotFoundError:
            return ""
        finally:
            CURRENT_PROC["p"] = None

    # ---- header args for various tools ------------------------------------ #
    def hx_headers(self):  # httpx / katana style: -H "k: v"
        args = []
        for h in self.headers:
            args += ["-H", h]
        return args

    # ======================================================================= #
    #  STAGE 1 — subdomain enumeration
    # ======================================================================= #
    def enum_subdomains(self):
        subs = set()
        # seed with the host itself
        subs.add(self.host)
        if not self.opts.subs:
            self._write(self.p("root", "subdomains.txt"), sorted(subs))
            self.ui.set_count("subdomains", len(subs))
            self.ui.note(f"single-host mode ({self.host}) — subdomain enum skipped", C.GREY)
            return

        tmp = self.p("root", ".subs_tmp")
        if have("subfinder"):
            self.ui.set_source("subfinder")
            self.run(["subfinder", "-d", self.apex, "-all", "-silent"], out_path=tmp)
            subs.update(self._read(tmp))
            self.ui.set_count("subdomains", len(subs)); self.ui.set_sub(0.4)
        if have("assetfinder"):
            self.ui.set_source("assetfinder")
            out = self.run_capture(["assetfinder", "--subs-only", self.apex])
            subs.update(x.strip() for x in out.splitlines() if x.strip())
            self.ui.set_count("subdomains", len(subs)); self.ui.set_sub(0.6)
        # crt.sh (free, no tool needed)
        self.ui.set_source("crt.sh")
        try:
            data = self._http_get(f"https://crt.sh/?q=%25.{self.apex}&output=json", timeout=25)
            if data:
                for row in json.loads(data):
                    for name in str(row.get("name_value", "")).split("\n"):
                        name = name.strip().lstrip("*.").lower()
                        if name.endswith(self.apex):
                            subs.add(name)
        except Exception as e:
            self.log.write(f"crt.sh error: {e}\n")
        self.ui.set_sub(0.8)

        # keep only in-apex, resolve if dnsx available
        subs = {s for s in subs if s.endswith(self.apex)}
        path = self._write(self.p("root", "subdomains.txt"), sorted(subs))
        if have("dnsx") and len(subs) > 1:
            self.ui.set_source("dnsx (resolve)")
            resolved = self.p("root", "subdomains_resolved.txt")
            self.run(["dnsx", "-l", path, "-silent"], out_path=resolved)
            if os.path.getsize(resolved) > 0:
                path = resolved
        self._resolved_path = path
        if os.path.exists(tmp):
            os.remove(tmp)
        self.ui.set_count("subdomains", len(subs))
        self.ui.set_sub(1.0)

    # ======================================================================= #
    #  STAGE 2 — live host probing
    # ======================================================================= #
    def probe_live(self):
        subs_file = getattr(self, "_resolved_path", self.p("root", "subdomains.txt"))
        live_full = self.p("root", "live.txt")
        live_urls = self.p("root", "live_urls.txt")
        if have("httpx"):
            self.ui.set_source("httpx")
            self.run(
                ["httpx", "-l", subs_file, "-silent", "-status-code", "-title",
                 "-tech-detect", "-follow-redirects", "-timeout", "10",
                 "-rl", str(self.opts.rate * 5), "-o", live_full] + self.hx_headers()
            )
            # bare live urls
            urls = []
            for ln in self._read(live_full):
                urls.append(ln.split(" ")[0])
            self._write(live_urls, sorted(set(urls)))
        else:
            # no httpx — assume https on each host
            urls = [f"https://{h}" for h in self._read(subs_file)]
            self._write(live_urls, urls)
            self._write(live_full, urls)
            self.ui.note("httpx missing — assuming https:// on every host", C.YELLOW, "!")
        self.ui.set_count("live", len(self._read(live_urls)))
        self.ui.set_sub(1.0)

    # ======================================================================= #
    #  STAGE 3 — passive URL collection (every source)
    # ======================================================================= #
    def passive_urls(self):
        subs_file = self.p("root", "subdomains.txt")
        out = self.p("urls", "passive.txt")
        collected = set()

        def absorb(text):
            for ln in text.splitlines():
                ln = ln.strip()
                if ln.startswith("http"):
                    collected.add(ln)

        # in subs/wildcard mode cover the whole apex; in single-host mode focus the host
        seed_domain = self.apex if self.opts.subs else self.host
        gau_subs = ["--subs"] if self.opts.subs else []

        srcs = []
        if have("gau"):
            srcs.append(("gau", lambda: self.run_capture(
                ["gau"] + gau_subs + ["--threads", str(self.opts.threads), seed_domain],
                timeout=self.opts.src_timeout)))
        if have("waybackurls"):
            feed = "\n".join(self._read(subs_file)) or seed_domain
            srcs.append(("waybackurls", lambda f=feed: self.run_capture(["waybackurls"], feed=f, timeout=self.opts.src_timeout)))
        if have("waymore") and not self.opts.no_waymore:
            wm = self.p("urls", ".waymore.txt")
            def _waymore(wm=wm):
                self.run(["waymore", "-i", seed_domain, "-mode", "U", "-oU", wm, "-f"], timeout=self.opts.src_timeout)
                return "\n".join(self._read(wm))
            srcs.append(("waymore", _waymore))
        if have("katana"):
            kp = self.p("urls", ".katpassive.txt")
            def _katp(kp=kp):
                self.run(["katana", "-list", self.p("root", "live_urls.txt"), "-passive",
                          "-silent", "-o", kp], timeout=self.opts.src_timeout)
                return "\n".join(self._read(kp))
            srcs.append(("katana -passive", _katp))

        if not srcs:
            self.ui.note("no passive-url tools found (gau/waybackurls/waymore/katana)", C.YELLOW, "!")

        for i, (name, fn) in enumerate(srcs):
            if STOP.is_set():
                break
            self.ui.set_source(name)
            absorb(fn())
            in_scope = {u for u in collected if self._in_scope(u)}
            self.ui.set_count("urls", len(in_scope))
            self.ui.set_sub((i + 1) / max(1, len(srcs)))

        collected = {u for u in collected if self._in_scope(u)}
        self._write(out, sorted(collected))
        # tidy temp files
        for tf in (".waymore.txt", ".katpassive.txt"):
            fp = self.p("urls", tf)
            if os.path.exists(fp):
                os.remove(fp)
        self.ui.set_count("urls", len(collected))

    # ======================================================================= #
    #  STAGE 4 — active deep crawl  (katana | katana | katana + hakrawler + gospider)
    # ======================================================================= #
    def active_crawl(self):
        live = self.p("root", "live_urls.txt")
        active = set()
        passes = max(1, self.opts.crawl_passes)

        if have("katana"):
            seeded = set()
            seed_file = self.p("urls", ".seed.txt")
            # pass 1 seeds = live hosts
            self._write(seed_file, self._read(live))
            seeded.update(self._read(live))
            for n in range(1, passes + 1):
                if STOP.is_set() or os.path.getsize(seed_file) == 0:
                    break
                self.ui.set_source(f"katana pass {n}/{passes}")
                kout = self.p("urls", f".kat{n}.txt")
                cmd = ["katana", "-list", seed_file, "-jc", "-kf", "all",
                       "-d", str(self.opts.depth), "-c", str(self.opts.threads),
                       "-rl", str(self.opts.rate), "-timeout", "15", "-silent", "-o", kout]
                if self.opts.headless:
                    cmd += ["-headless", "-no-sandbox", "-aff"]
                cmd += self.hx_headers()
                self.run(cmd, timeout=self.opts.crawl_timeout)
                new = {u for u in self._read(kout) if self._in_scope(u)}
                active |= new
                self.ui.set_count("urls", self.ui.counts.get("urls", 0))  # keep chip fresh
                self.ui.bump("urls", 0)
                # build next seeds: freshly-discovered crawlable pages not yet seeded
                next_seeds = []
                for u in new:
                    if u in seeded:
                        continue
                    ext = u.split("?")[0].rsplit(".", 1)[-1].lower() if "." in u.split("?")[0].split("/")[-1] else ""
                    if ext in STATIC_EXT:
                        continue
                    next_seeds.append(u)
                    seeded.add(u)
                    if len(next_seeds) >= self.opts.max_seeds:
                        break
                self._write(seed_file, next_seeds)
                self.ui.set_sub(n / (passes + 1))
                if not next_seeds:
                    break
            for n in range(1, passes + 1):
                fp = self.p("urls", f".kat{n}.txt")
                if os.path.exists(fp):
                    os.remove(fp)
            if os.path.exists(seed_file):
                os.remove(seed_file)
        else:
            self.ui.note("katana missing — deep crawl reduced", C.YELLOW, "!")

        if have("hakrawler"):
            self.ui.set_source("hakrawler")
            feed = "\n".join(self._read(live))
            hk = ["hakrawler", "-subs", "-u", "-insecure", "-d", str(self.opts.depth)]
            for h in self.headers:
                hk += ["-h", h]
            out = self.run_capture(hk, feed=feed, timeout=self.opts.crawl_timeout)
            active |= {u for u in out.splitlines() if u.startswith("http") and self._in_scope(u)}
            self.ui.set_sub(0.85)

        if have("gospider") and not self.opts.no_gospider:
            self.ui.set_source("gospider")
            gout = self.run_capture(
                ["gospider", "-S", live, "-t", str(self.opts.threads), "-d", str(self.opts.depth),
                 "-c", str(min(10, self.opts.threads)), "--js", "--sitemap", "--robots", "-q"],
                timeout=self.opts.crawl_timeout)
            for m in re.findall(r"https?://[^\s\]\"'<>]+", gout):
                if self._in_scope(m):
                    active.add(m)
            self.ui.set_sub(0.95)

        self._write(self.p("urls", "active.txt"), sorted(active))
        self.ui.set_sub(1.0)

    # ======================================================================= #
    #  STAGE 5 — merge / normalise / dedupe
    # ======================================================================= #
    def merge_urls(self):
        allset = set()
        for name in ("passive.txt", "active.txt"):
            for u in self._read(self.p("urls", name)):
                if self._in_scope(u):
                    allset.add(u)
        raw = self._write(self.p("urls", ".all_raw.txt"), sorted(allset))
        final = self.p("urls", "all.txt")
        if have("uro"):
            self.ui.set_source("uro (normalise)")
            self.run(["uro", "-i", raw, "-o", final])
            if os.path.getsize(final) == 0:
                self._write(final, sorted(allset))
        else:
            self._write(final, sorted(allset))
        os.remove(raw)
        self.ui.set_count("urls", len(self._read(final)))
        self.ui.set_sub(1.0)

    # ======================================================================= #
    #  STAGE 6 — categorise: js / endpoints / params / by-extension
    # ======================================================================= #
    def categorize(self):
        urls = self._read(self.p("urls", "all.txt"))
        js, endpoints, param_urls = [], [], []
        param_names = set()
        ext_counts = defaultdict(int)
        js_re = re.compile(r"\.(?:js|mjs|cjs)(?:[?#]|$)", re.I)

        for u in urls:
            parsed = urllib.parse.urlparse(u)
            leaf = parsed.path.rsplit("/", 1)[-1]           # from PATH only (not host)
            ext = leaf.rsplit(".", 1)[-1].lower() if "." in leaf else ""
            if ext and len(ext) <= 8 and ext.isalnum():
                ext_counts[ext] += 1
            if js_re.search(u):
                js.append(u)
            if parsed.query:
                param_urls.append(u)
                for k in urllib.parse.parse_qs(parsed.query, keep_blank_values=True):
                    param_names.add(k)
            if ext not in STATIC_EXT:
                endpoints.append(u)

        self._write(self.p("js", "js_urls.txt"), sorted(set(js)))
        self._write(self.p("findings", "endpoints.txt"), sorted(set(endpoints)))
        self._write(self.p("findings", "params.txt"), sorted(param_names))
        self._write(self.p("findings", "urls_with_params.txt"), sorted(set(param_urls)))
        # extension breakdown
        ext_lines = [f"{n:>7}  {e}" for e, n in sorted(ext_counts.items(), key=lambda x: -x[1])]
        self._write(self.p("findings", "extensions.txt"), ext_lines)

        self.ui.set_count("js", len(set(js)))
        self.ui.set_count("params", len(param_names))
        self.ui.set_sub(1.0)

    # ======================================================================= #
    #  STAGE 7 — JS analysis: download, beautify, extract endpoints + secrets
    # ======================================================================= #
    def analyze_js(self):
        js_urls = self._read(self.p("js", "js_urls.txt"))
        if not js_urls:
            self.ui.note("no JS files discovered", C.GREY)
            self.ui.set_sub(1.0)
            return

        # keep only live (200) JS if httpx present
        alive = js_urls
        if have("httpx"):
            self.ui.set_source("httpx (live JS)")
            af = self.p("js", "js_alive.txt")
            self.run(["httpx", "-l", self.p("js", "js_urls.txt"), "-silent", "-mc", "200",
                      "-timeout", "10", "-o", af] + self.hx_headers())
            got = self._read(af)
            if got:
                alive = got
        self._write(self.p("js", "js_alive.txt"), sorted(set(alive)))
        self.ui.set_sub(0.15)

        # download in parallel
        self.ui.set_source(f"downloading {len(alive)} JS files")
        files = self._download_all(alive, self.dir["jsfiles"])
        self.ui.set_sub(0.55)

        # beautify (optional)
        if have("js-beautify") and files:
            self.ui.set_source("beautifying JS")
            def _beauty(fp):
                self.run(["js-beautify", "-r", fp], timeout=60)
            self._pool(_beauty, files, workers=min(8, self.opts.threads), sub_lo=0.55, sub_hi=0.62)

        # extract endpoints + secrets
        self.ui.set_source("extracting endpoints + secrets")
        js_endpoints = set()
        secrets = []            # (kind, redacted, file, tool)
        js_words = set()

        use_jsluice = have("jsluice")
        done = 0
        for fp in files:
            if STOP.is_set():
                break
            try:
                text = open(fp, encoding="utf-8", errors="replace").read(3_000_000)
            except Exception:
                text = ""
            # words for wordlist
            for w in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,39}", text)[:4000]:
                js_words.add(w.lower())
            if use_jsluice:
                out = self.run_capture(["jsluice", "urls", fp], timeout=60)
                for line in out.splitlines():
                    try:
                        obj = json.loads(line)
                        url = obj.get("url", "")
                        if url:
                            js_endpoints.add(url)
                    except Exception:
                        pass
                sout = self.run_capture(["jsluice", "secrets", fp], timeout=60)
                for line in sout.splitlines():
                    try:
                        obj = json.loads(line)
                        kind = obj.get("kind", "secret")
                        data = json.dumps(obj.get("data", ""))
                        secrets.append((kind, self._redact(data), os.path.basename(fp), "jsluice"))
                    except Exception:
                        pass
            else:
                js_endpoints |= self._regex_endpoints(text)
            # always run the built-in secret regex as a second pass
            for kind, rx in SECRET_PATTERNS:
                for m in rx.finditer(text):
                    secrets.append((kind, self._redact(m.group(0)), os.path.basename(fp), "regex"))
            done += 1
            self.ui.set_sub(0.62 + 0.28 * (done / max(1, len(files))))

        # trufflehog verified pass over the folder (highest signal, zero FP)
        if have("trufflehog") and files and not self.opts.no_trufflehog:
            self.ui.set_source("trufflehog (verified)")
            tout = self.run_capture(
                ["trufflehog", "filesystem", self.dir["jsfiles"], "--only-verified", "--json", "--no-update"],
                timeout=self.opts.src_timeout)
            for line in tout.splitlines():
                try:
                    obj = json.loads(line)
                    det = obj.get("DetectorName", "verified")
                    raw = obj.get("Raw", "") or obj.get("Redacted", "")
                    secrets.append((f"{det} [VERIFIED]", self._redact(raw), "filesystem", "trufflehog"))
                except Exception:
                    pass

        # de-dup secrets
        seen, uniq = set(), []
        for kind, red, f, tool in secrets:
            key = (kind, red)
            if key in seen:
                continue
            seen.add(key)
            uniq.append((kind, red, f, tool))

        # persist
        js_ep_in_scope = sorted({u for u in js_endpoints})
        self._write(self.p("js", "js_endpoints.txt"), js_ep_in_scope)
        # merge JS endpoints back into findings/endpoints.txt
        merged = set(self._read(self.p("findings", "endpoints.txt"))) | {
            u for u in js_endpoints if u.startswith("http") and self._in_scope(u)}
        self._write(self.p("findings", "endpoints.txt"), sorted(merged))
        # secrets file (with context hints for commonly-public key types)
        sec_lines = []
        for kind, red, f, tool in uniq:
            block = f"[{tool}] {kind}\n        {red}\n        <- {f}"
            hint = self._secret_hint(kind)
            if hint:
                block += f"\n        ? {hint}"
            sec_lines.append(block)
        self._write(self.p("findings", "secrets.txt"), sec_lines)
        self._js_words = js_words

        self.ui.set_count("secrets", len(uniq))
        self.ui.set_count("js", len(files))
        if uniq:
            kinds = sorted({k.split(" [")[0] for k, _, _, _ in uniq})
            self.ui.note(f"secrets: {len(uniq)} candidate(s) — {', '.join(kinds[:6])}"
                         + (" ..." if len(kinds) > 6 else ""), C.RED, "!")
        self.ui.set_sub(1.0)

    def _regex_endpoints(self, text):
        found = set()
        # cheap + safe: pull quoted strings, validate each
        for m in re.findall(r"""["']([^"'\n\\ ]{2,300})["']""", text):
            if re.match(r"^(?:https?:)?//", m) or m.startswith("/") or m.startswith("./") or m.startswith("../"):
                if "/" in m and not m.lower().startswith("data:") and " " not in m:
                    if re.match(r"^[\w:/.?=&%#\-\[\]@!$,;+~]+$", m):
                        found.add(m)
            elif re.match(r"^[\w\-]+/[\w\-./]+$", m) and "." in m:
                found.add(m)
        return found

    def _secret_hint(self, kind):
        """Short triage note for key types that are commonly public / low-severity,
        so time isn't wasted reporting non-bugs (per 'a key != impact')."""
        k = kind.lower()
        if "google api" in k or "gcpkey" in k or "firebase" in k or "aiza" in k:
            return ("Firebase/Google web API keys are usually PUBLIC identifiers. Only a finding if the "
                    "key is unrestricted (callable on billable Google APIs) or Firebase/Firestore rules "
                    "are open — verify before reporting.")
        if "publish" in k or "pk_live" in k:
            return "Publishable key — designed to be public. The matching sk_ secret key is what matters."
        if "gcp oauth client" in k:
            return "OAuth client IDs are public by design; look for an accompanying client_secret instead."
        return ""

    def _redact(self, s):
        s = s.strip().strip("\"'")
        if len(s) <= 10:
            return s[:2] + "***"
        return s[:6] + "***" + s[-3:]

    def _download_all(self, urls, dest):
        files = []
        lock = threading.Lock()
        total = len(urls)
        done = [0]

        def fetch(u):
            if STOP.is_set():
                return None
            try:
                req = urllib.request.Request(u, headers={"User-Agent": self.opts.user_agent})
                for h in self.headers:
                    if ":" in h:
                        k, v = h.split(":", 1)
                        req.add_header(k.strip(), v.strip())
                with urllib.request.urlopen(req, timeout=15) as r:
                    data = r.read(self.opts.max_js_size)
                name = f"{urllib.parse.urlparse(u).netloc}_{hashlib.md5(u.encode()).hexdigest()[:10]}.js"
                fp = os.path.join(dest, name)
                with open(fp, "wb") as f:
                    f.write(data)
                return fp
            except Exception as e:
                self.log.write(f"js dl fail {u}: {e}\n")
                return None
            finally:
                with lock:
                    done[0] += 1
                    self.ui.set_sub(0.15 + 0.40 * (done[0] / max(1, total)))

        with cf.ThreadPoolExecutor(max_workers=self.opts.threads) as ex:
            for fp in ex.map(fetch, urls):
                if fp:
                    files.append(fp)
        return files

    def _pool(self, fn, items, workers=8, sub_lo=0.0, sub_hi=1.0):
        total = len(items)
        done = [0]
        lock = threading.Lock()

        def wrap(x):
            fn(x)
            with lock:
                done[0] += 1
                self.ui.set_sub(sub_lo + (sub_hi - sub_lo) * (done[0] / max(1, total)))

        with cf.ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(wrap, items))

    # ======================================================================= #
    #  STAGE 8 — target-specific wordlist
    # ======================================================================= #
    def build_wordlist(self):
        words = defaultdict(int)

        def looks_random(tok):
            # drop cache-busting hashes / secret blobs so the fuzz list stays useful
            if len(tok) > 24:
                return True
            if len(tok) >= 16 and re.match(r"^[0-9a-f]+$", tok):
                return True
            digits = sum(ch.isdigit() for ch in tok)
            if len(tok) >= 16 and digits / len(tok) > 0.4:
                return True
            return False

        def add(tok):
            tok = tok.strip().lower()
            if 2 <= len(tok) <= 24 and re.match(r"^[a-z0-9][a-z0-9_-]*$", tok) and not looks_random(tok):
                words[tok] += 1

        # from every URL: path segments + param names
        for u in self._read(self.p("urls", "all.txt")):
            parsed = urllib.parse.urlparse(u)
            for seg in parsed.path.split("/"):
                for piece in re.split(r"[._\-]", seg):
                    add(piece)
                add(seg)
            for k in urllib.parse.parse_qs(parsed.query):
                add(k)
        # from JS words
        for w in getattr(self, "_js_words", set()):
            add(w)
        # from subdomain labels + target tokens
        for h in self._read(self.p("root", "subdomains.txt")):
            for lab in h.replace("." + self.apex, "").split("."):
                add(lab)
        for tok in re.split(r"[.\-]", self.apex):
            add(tok)

        ranked = [w for w, _ in sorted(words.items(), key=lambda x: (-x[1], x[0]))]
        # drop pure noise (single chars already filtered)
        self._write(self.p("wordlists", "target.txt"), ranked)
        # also a params-only and paths-only list for targeted fuzzing
        self._write(self.p("wordlists", "params.txt"), self._read(self.p("findings", "params.txt")))
        self.ui.set_count("wordlist", len(ranked))
        self.ui.note(f"target wordlist: {len(ranked)} unique words", C.GREEN, "+")
        self.ui.set_sub(1.0)

    def _find_seclist(self):
        for cand in [
            os.path.expanduser("~/SecLists/Discovery/Web-Content/raft-medium-words.txt"),
            "/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt",
            os.path.expanduser("~/SecLists/Discovery/Web-Content/directory-list-2.3-medium.txt"),
            "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
            os.path.expanduser("~/wordlists/raft-medium-words.txt"),
        ]:
            if os.path.exists(cand):
                return cand
        return None

    def _ffuf_help(self):
        """Cache ffuf's help text so we can adapt to version flag differences."""
        if getattr(self, "_ffuf_help_cache", None) is None:
            txt = ""
            try:
                r = subprocess.run(["ffuf", "-h"], capture_output=True, text=True, timeout=15)
                txt = (r.stdout or "") + (r.stderr or "")
            except Exception:
                txt = ""
            self._ffuf_help_cache = txt
        return self._ffuf_help_cache

    def _ffuf_rate_flags(self):
        """Older ffuf builds lack -rate; fall back to -p delay, or nothing."""
        help_txt = self._ffuf_help()
        rate = self.opts.rate
        if not help_txt or re.search(r"(?m)^\s*-rate\b", help_txt):
            return ["-rate", str(rate)]            # modern ffuf (or probe failed → assume modern)
        # -rate unsupported: emulate with per-request delay if -p exists
        if re.search(r"(?m)^\s*-p\b", help_txt) and rate > 0:
            self.ui.note("ffuf lacks -rate (old build) — using -p delay; upgrade ffuf for true rate limiting",
                         C.YELLOW, "!")
            return ["-p", str(round(1.0 / rate, 3))]
        self.ui.note("ffuf lacks -rate (old build) — running without rate limit; consider upgrading ffuf",
                     C.YELLOW, "!")
        return []

    # ======================================================================= #
    #  STAGE 9 — fuzz with the generated wordlist
    # ======================================================================= #
    def fuzz(self):
        if not have("ffuf"):
            self.ui.note("ffuf missing — fuzzing skipped", C.YELLOW, "!")
            self.ui.set_sub(1.0)
            return
        if self.opts.no_fuzz:
            self.ui.note("fuzzing disabled (--no-fuzz)", C.GREY)
            self.ui.set_sub(1.0)
            return

        # effective wordlist = target words (+ SecLists base if available)
        wl = self.p("wordlists", "target.txt")
        base = self._find_seclist()
        eff = self.p("wordlists", "fuzz_effective.txt")
        merged = list(dict.fromkeys(self._read(wl) + (self._read(base) if base else COMMON_PATHS)))
        self._write(eff, merged)
        if base:
            self.ui.note(f"fuzz wordlist = target + SecLists ({len(merged)} entries)", C.GREEN, "+")
        else:
            self.ui.note(f"fuzz wordlist = target + built-in ({len(merged)} entries) — install SecLists for depth", C.YELLOW, "!")

        hosts = self._read(self.p("root", "live_urls.txt"))
        # always include the primary host first
        primary = [u for u in hosts if self.host in u] or hosts[:1]
        rest = [u for u in hosts if u not in primary]
        targets = (primary + rest)
        if not self.opts.fuzz_all:
            targets = targets[: self.opts.max_fuzz_hosts]
        if not targets:
            self.ui.set_sub(1.0)
            return

        results = []
        result_json = self.p("fuzz", "results.json")
        rate_flags = self._ffuf_rate_flags()
        for i, host in enumerate(targets):
            if STOP.is_set():
                break
            self.ui.set_source(f"ffuf {host}  ({i + 1}/{len(targets)})")
            jf = os.path.join(self.dir["fuzz"], f".ffuf_{i}.json")
            url = host.rstrip("/") + "/FUZZ"
            cmd = ["ffuf", "-u", url, "-w", eff, "-ac",
                   "-mc", "200,201,202,203,204,301,302,307,308,401,403,405,500",
                   "-t", str(self.opts.threads), *rate_flags,
                   "-timeout", "10", "-s", "-of", "json", "-o", jf]
            if self.opts.recursion:
                cmd += ["-recursion", "-recursion-depth", str(self.opts.recursion)]
            for h in self.headers:
                cmd += ["-H", h]
            self.run(cmd, timeout=self.opts.fuzz_timeout)
            try:
                data = json.load(open(jf))
                for r in data.get("results", []):
                    results.append({
                        "url": r.get("url"),
                        "status": r.get("status"),
                        "length": r.get("length"),
                        "words": r.get("words"),
                    })
            except Exception:
                pass
            finally:
                if os.path.exists(jf):
                    os.remove(jf)
            self.ui.set_count("fuzz", len(results))
            self.ui.set_sub((i + 1) / len(targets))

        # persist
        json.dump(results, open(result_json, "w"), indent=2)
        lines = [f"{r['status']:>3}  {str(r['length']):>8}  {r['url']}" for r in
                 sorted(results, key=lambda x: (x["status"] or 0, x["url"] or ""))]
        self._write(self.p("fuzz", "results.txt"), lines)
        self.ui.set_count("fuzz", len(results))
        self.ui.set_sub(1.0)

    # ---- http helper (subdomain enum crt.sh etc.) ------------------------- #
    def _http_get(self, url, timeout=20):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": self.opts.user_agent})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8", "replace")
        except Exception as e:
            self.log.write(f"http_get {url}: {e}\n")
            return ""

    # ======================================================================= #
    #  SUMMARY
    # ======================================================================= #
    def summary(self):
        def count(path):
            return len(self._read(path))

        subs = count(self.p("root", "subdomains.txt"))
        live = count(self.p("root", "live_urls.txt"))
        allu = count(self.p("urls", "all.txt"))
        js = count(self.p("js", "js_urls.txt"))
        eps = count(self.p("findings", "endpoints.txt"))
        prm = count(self.p("findings", "params.txt"))
        sec = count(self.p("findings", "secrets.txt"))  # 3 lines per secret
        secn = self.ui.counts.get("secrets", 0)
        wl = count(self.p("wordlists", "target.txt"))
        fz = count(self.p("fuzz", "results.txt"))
        elapsed = time.time() - self.ui.start

        W = 58  # inner width between the box bars

        def vis(s):
            return len(re.sub(r"\033\[[0-9;?]*[a-zA-Z]", "", s))

        def boxrow(inner):
            pad = " " * max(0, W - vis(inner))
            return c("  │", C.CYAN) + inner + pad + c("│", C.CYAN)

        def row(label, val, col):
            inner = f"  {label:<20}{c(human(val), col + C.BOLD)}"
            return boxrow(inner)

        lines = []
        lines.append("")
        lines.append(c("  ┌" + "─" * W + "┐", C.CYAN))
        lines.append(boxrow(c(f"  apex-recon complete — {self.host}", C.BOLD + C.WHITE)))
        lines.append(c("  ├" + "─" * W + "┤", C.CYAN))
        lines.append(row("subdomains", subs, C.MAG))
        lines.append(row("live hosts", live, C.CYAN))
        lines.append(row("urls (deduped)", allu, C.GREEN))
        lines.append(row("javascript files", js, C.YELLOW))
        lines.append(row("endpoints", eps, C.GREEN))
        lines.append(row("parameters", prm, C.BLUE))
        lines.append(row("secret candidates", secn, C.RED))
        lines.append(row("wordlist words", wl, C.ORANGE))
        lines.append(row("fuzz hits", fz, C.ORANGE))
        lines.append(c("  ├" + "─" * W + "┤", C.CYAN))
        lines.append(boxrow(f"  {c('time', C.GREY)}   {hhmmss(elapsed)}"))
        lines.append(boxrow(f"  {c('output', C.GREY)} {self.outdir}"))
        lines.append(c("  └" + "─" * W + "┘", C.CYAN))
        lines.append("")
        lines.append(c("  key files:", C.BOLD))
        for label, path in [
            ("all urls", self.p("urls", "all.txt")),
            ("js files", self.p("js", "js_urls.txt")),
            ("endpoints", self.p("findings", "endpoints.txt")),
            ("params", self.p("findings", "params.txt")),
            ("secrets", self.p("findings", "secrets.txt")),
            ("wordlist", self.p("wordlists", "target.txt")),
            ("fuzz hits", self.p("fuzz", "results.txt")),
        ]:
            lines.append(f"    {c(label + ':', C.GREY):<14} {path}")
        if secn:
            lines.append("")
            lines.append(c(f"  ⚑ {secn} secret candidate(s) — verify by hand before reporting "
                           f"(finding a key ≠ proving impact).", C.RED))
        lines.append("")

        block = "\n".join(lines)
        print(block)
        # plain-text copy
        with open(self.p("root", "summary.txt"), "w", encoding="utf-8") as f:
            f.write(re.sub(r"\033\[[0-9;?]*[a-zA-Z]", "", block))


# ----------------------------------------------------------------------------- #
#  Banner + CLI
# ----------------------------------------------------------------------------- #
BANNER = r"""
   __ _ _ __   _____  __     _ __ ___  ___ ___  _ __
  / _` | '_ \ / _ \ \/ /____| '__/ _ \/ __/ _ \| '_ \
 | (_| | |_) |  __/>  <_____| | |  __/ (_| (_) | | | |
  \__,_| .__/ \___/_/\_\    |_|  \___|\___\___/|_| |_|
       |_|          deep attack-surface mapper v%s
""" % VERSION


def build_parser():
    p = argparse.ArgumentParser(
        prog="apex-recon",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Deep, all-in-one recon: passive URLs + iterative deep crawl + "
                    "JS secrets/endpoints + target wordlist + fuzz.",
        epilog=textwrap.dedent("""\
            examples:
              apex-recon example.com                 # apex -> full pipeline, subs on
              apex-recon app.example.com             # single host, subs off
              apex-recon '*.example.com' --headless  # wildcard + SPA crawl
              apex-recon example.com --stealth       # slow + quiet (dodge WAFs)
              apex-recon example.com --aggressive    # deepest/most passes
              apex-recon example.com -H 'Cookie: session=...'   # authenticated
              apex-recon --check                     # just show dependency status

            only run this against assets you are authorised to test.
        """),
    )
    p.add_argument("target", nargs="?", help="domain, subdomain, or *.domain")
    p.add_argument("-o", "--output", help="output directory (default recon_<host>_<ts>)")
    p.add_argument("-H", "--header", action="append", metavar="'K: V'",
                   help="extra header for every request (repeatable) e.g. auth cookie")
    p.add_argument("--check", action="store_true", help="show dependency status and exit")

    g = p.add_argument_group("scope")
    g.add_argument("--subs", dest="subs_on", action="store_true", help="force subdomain enum")
    g.add_argument("--no-subs", dest="subs_off", action="store_true", help="skip subdomain enum")
    g.add_argument("--strict-host", action="store_true",
                   help="restrict scope to the exact host (not the whole apex)")

    g = p.add_argument_group("crawl depth (power knobs)")
    g.add_argument("-d", "--depth", type=int, default=3, help="crawl depth per pass (default 3)")
    g.add_argument("--crawl-passes", type=int, default=3,
                   help="iterative katana passes = katana|katana|katana (default 3)")
    g.add_argument("--max-seeds", type=int, default=1500, help="max new seeds fed to each next pass")
    g.add_argument("--headless", action="store_true", help="headless browser crawl (SPA/JS routes; needs Chrome)")
    g.add_argument("--no-gospider", action="store_true", help="skip gospider")
    g.add_argument("--no-waymore", action="store_true", help="skip waymore (deep archive, slow)")

    g = p.add_argument_group("rate / concurrency")
    g.add_argument("--rate", type=int, default=150, help="requests/sec per tool (default 150)")
    g.add_argument("-t", "--threads", type=int, default=40, help="concurrency (default 40)")
    g.add_argument("--stealth", action="store_true", help="preset: slow & quiet (rate 25, t 15)")
    g.add_argument("--aggressive", action="store_true", help="preset: deepest (rate 400, t 80, depth 4, passes 4)")
    g.add_argument("--user-agent", default="Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0 Safari/537.36")

    g = p.add_argument_group("js / secrets")
    g.add_argument("--max-js-size", type=int, default=5_000_000, help="max bytes per JS file")
    g.add_argument("--no-trufflehog", action="store_true", help="skip trufflehog verified pass")

    g = p.add_argument_group("fuzzing")
    g.add_argument("--no-fuzz", action="store_true", help="skip the fuzzing stage")
    g.add_argument("--fuzz-all", action="store_true", help="fuzz every live host (default: top N)")
    g.add_argument("--max-fuzz-hosts", type=int, default=8, help="hosts to fuzz when not --fuzz-all")
    g.add_argument("--recursion", type=int, default=0, help="ffuf recursion depth (0=off)")

    g = p.add_argument_group("timeouts (seconds)")
    g.add_argument("--src-timeout", type=int, default=600, help="per passive source / trufflehog")
    g.add_argument("--crawl-timeout", type=int, default=1200, help="per crawl pass")
    g.add_argument("--fuzz-timeout", type=int, default=600, help="per host fuzz")

    g = p.add_argument_group("display")
    g.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    g.add_argument("--no-animate", action="store_true", help="disable the live progress block")
    p.add_argument("--version", action="version", version=f"apex-recon {VERSION}")
    return p


def main():
    parser = build_parser()
    opts = parser.parse_args()

    if opts.no_color:
        C.enabled = False

    if opts.check:
        print(c(BANNER, C.CYAN))
        print_dependency_report()
        return

    if not opts.target:
        print(c(BANNER, C.CYAN))
        parser.print_help()
        sys.exit(0)

    # presets
    if opts.stealth:
        opts.rate, opts.threads = 25, 15
    if opts.aggressive:
        opts.rate, opts.threads, opts.depth, opts.crawl_passes = 400, 80, 4, 4

    # resolve subdomain-enum default
    wildcard = opts.target.strip().startswith("*.")
    host = opts.target.strip().lstrip("*.").split("/")[0]
    is_apex = host == apex_of(host)
    subs_default = wildcard or is_apex
    if opts.subs_off:
        opts.subs = False
    elif opts.subs_on:
        opts.subs = True
    else:
        opts.subs = subs_default

    # dependency sanity: we need at least a URL source or a crawler
    core_ok = any(have(t) for t in ("gau", "waybackurls", "katana", "hakrawler"))
    print(c(BANNER, C.CYAN))
    if not core_ok:
        print(c("  No URL-collection tools found. Install at least gau + katana + httpx.\n", C.RED))
        print_dependency_report()
        sys.exit(1)

    recon = Recon(opts.target, opts)

    # settings line
    scope = ("exact host" if opts.strict_host else f"*.{recon.apex}")
    missing = [b for ok, b, _, _ in dependency_table() if not ok]
    print(f"  {c('target', C.GREY)}   {c(recon.host, C.BOLD + C.WHITE)}   "
          f"{c('scope', C.GREY)} {scope}   {c('subs', C.GREY)} {'on' if opts.subs else 'off'}")
    print(f"  {c('crawl', C.GREY)}    depth {c(opts.depth, C.WHITE)} × {c(opts.crawl_passes, C.WHITE)} passes"
          f"   {c('rate', C.GREY)} {opts.rate}/s   {c('threads', C.GREY)} {opts.threads}"
          f"   {c('headless', C.GREY)} {'yes' if opts.headless else 'no'}")
    print(f"  {c('output', C.GREY)}   {recon.outdir}")
    if opts.header:
        print(f"  {c('auth', C.GREY)}     {len(opts.header)} custom header(s) attached")
    if missing:
        print(f"  {c('note', C.YELLOW)}     {len(missing)} optional tool(s) missing "
              f"({', '.join(missing[:5])}{' ...' if len(missing) > 5 else ''}) — those sources are skipped")
    print(c("  " + "─" * 62, C.GREY))

    # stage plan
    stages = [
        ("subdomains", "Subdomain enumeration",                    3, recon.enum_subdomains),
        ("live",       "Live host probing",                        2, recon.probe_live),
        ("passive",    "Passive URL collection",                   3, recon.passive_urls),
        ("crawl",      "Deep crawl  (katana×N · hakrawler · gospider)", 9, recon.active_crawl),
        ("merge",      "Merge & normalise URLs",                   1, recon.merge_urls),
        ("categorize", "Categorise  js / endpoints / params",      1, recon.categorize),
        ("js",         "JS analysis & secret hunt",                6, recon.analyze_js),
        ("wordlist",   "Build target-specific wordlist",           1, recon.build_wordlist),
        ("fuzz",       "Fuzz with the generated wordlist",         6, recon.fuzz),
    ]
    ui_stages = [(k, lbl, w) for k, lbl, w, _ in stages]

    # signal handling
    def _sigint(sig, frame):
        STOP.set()
        p = CURRENT_PROC.get("p")
        if p and p.poll() is None:
            try:
                p.kill()
            except Exception:
                pass
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _sigint)

    interrupted = False
    with UI(ui_stages, animate=not opts.no_animate) as ui:
        recon.ui = ui
        for i, (key, label, weight, fn) in enumerate(stages):
            if STOP.is_set():
                break
            ui.stage(i)
            try:
                fn()
                ui.set_sub(1.0)
            except KeyboardInterrupt:
                interrupted = True
                break
            except Exception as e:
                recon.log.write(f"\n!! stage {key} crashed: {e}\n")
                import traceback
                recon.log.write(traceback.format_exc())
                ui.note(f"stage '{label}' hit an error (see log) — continuing", C.YELLOW, "!")

    if interrupted:
        print(c("\n  interrupted — writing partial results…", C.YELLOW))

    recon.summary()
    recon.log.close()
    if interrupted:
        sys.exit(130)


if __name__ == "__main__":
    main()
