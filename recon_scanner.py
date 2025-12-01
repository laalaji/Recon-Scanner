#!/usr/bin/env python3
"""
full_recon_juicy.py
Advanced legally-safe recon crawler (no brute force, no subdomain expansion)

Features:
 - Recursive same-domain crawler (depth-limited)
 - Extracts and downloads JS/CSS/JSON/HTML and 50+ extension assets
 - Deep JS analysis: finds endpoints in JS, fetch/axios/XHR, websockets, GraphQL, hardcoded strings
 - Sensitive asset finder (.env, .git, wp-config.php, config backups, etc.)
 - Archive/enrichment via external tools (gau, gauplus, waybackurls, katana, paramspider) if installed and enabled
 - Param enumeration via paramspider (if installed) — discovery only
 - Deduplication (URL set + optional content-hash dedupe)
 - JSON & CSV reports; per-domain directories with pages/assets
 - Tool-checker (--check-tools)
 - Rate limit controls (--threads, --delay)
 - Polite defaults to reduce load

Usage examples:
  python3 full_recon_juicy.py --targets targets.txt --outdir results --threads 12 --depth 3 --use-tools
  python3 full_recon_juicy.py --url https://example.com --outdir results --crawl
  python3 full_recon_juicy.py --check-tools

Author: ChatGPT (for authorized security testing)
"""

from __future__ import annotations
import argparse
import asyncio
import aiohttp
import aiofiles
import os
import re
import json
import csv
import time
import hashlib
import subprocess
from urllib.parse import urlparse, urljoin, urldefrag
from bs4 import BeautifulSoup

# ------------------------
# Configuration
# ------------------------
EXTENSIONS = set([
    "js","jsx","ts","tsx","json","css","scss","sass","less","html","htm","txt","xml","env","yaml","yml","config","conf",
    "php","phtml","asp","aspx","jsp","md","ini","cfg","properties","py","rb","go","c","cpp","java","rs","swift","kt",
    "sql","db","sqlite","bak","old","sh","bat","ps1","dockerfile","gitignore","htaccess","map","woff","woff2","svg","eot","ttf","pem","key"
])

# Secret patterns + juicy indicators
PATTERNS = {
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "OpenAI Key": re.compile(r"sk-(?:live|test)?-[A-Za-z0-9]{16,}"),
    "Google API Key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "JWT": re.compile(r"eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[A-Za-z0-9\-_\.]+"),
    "Private Key BEGIN": re.compile(r"-----BEGIN (RSA|DSA|EC|OPENSSH|PGP) PRIVATE KEY-----"),
    "Possible Password": re.compile(r"(?i)(?:password|pwd|passwd)[\"'\s:=]{0,6}([^\s\"']{4,200})"),
    "Generic secret/token": re.compile(r"(?i)(?:secret|token|api[_-]?key)[\"'\s:=]{0,6}([^\s\"']{8,200})"),
}

# Juicy file names / endpoints to look for
JUICY_FILENAME_PATTERNS = [
    r"\.env(?:\.bak|\.old)?$",
    r"wp-config\.php",
    r"config\.php",
    r"config\.yml",
    r"database\.yml",
    r"composer\.json",
    r"package-lock\.json",
    r"credentials\.json",
    r"aws-credentials",
    r"\.git/config",
    r"firebase\.json",
    r"settings\.json",
    r"heroku\.yml",
    r"docker-compose\.yml",
    r"\.htpasswd",
    r"backup.*\.zip",
    r".*\.sql$",
]

# External tools (checks)
TOOLS = {
    "katana": ["katana", "--version"],
    "gau": ["gau", "--version"],
    "gauplus": ["gauplus", "--help"],
    "waybackurls": ["waybackurls", "--help"],
    "paramspider": ["paramspider", "--help"],
}

# Commands to run (if tool installed)
TOOL_RUN = {
    "katana": lambda t: ["katana", "-u", t, "-depth", "2", "-plain"],
    "gau": lambda t: ["gau", t],
    "gauplus": lambda t: ["gauplus", t],
    "waybackurls": lambda t: ["waybackurls"],
    "paramspider": lambda t: ["paramspider", "-d", urlparse(t).netloc],
}

# ------------------------
# Utilities
# ------------------------
def safe_mkdir(path: str):
    os.makedirs(path, exist_ok=True)

def normalize_url(u: str) -> str:
    if not u:
        return u
    u = u.strip()
    # remove fragments
    u, _ = urldefrag(u)
    # trim trailing slash except root
    if u.endswith("/") and len(urlparse(u).path) > 1:
        u = u[:-1]
    return u

def domain_from_url(url: str) -> str:
    parsed = urlparse(url)
    return parsed.netloc.replace(":", "_")

def ext_from_url(url: str) -> str:
    path = urlparse(url).path
    if "." in path:
        return path.rsplit(".", 1)[-1].lower()
    return ""

def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

# ------------------------
# Tool checker + runner
# ------------------------
def check_installed_tools() -> dict:
    print("\n=== Checking external tool availability ===")
    installed = {}
    for name, cmd in TOOLS.items():
        try:
            subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=4)
            installed[name] = True
            print(f"[✔] {name} installed")
        except FileNotFoundError:
            installed[name] = False
            print(f"[✘] {name} NOT found")
        except Exception:
            installed[name] = False
            print(f"[✘] {name} check error")
    return installed

def run_external_tools(target: str, outdir: str, installed: dict) -> str | None:
    """
    Runs available external tools and collects URLs to outdir/external_urls.txt
    Returns path to file or None.
    """
    safe_mkdir(outdir)
    collected = set()
    out_file = os.path.join(outdir, "external_urls.txt")
    for tool, ok in installed.items():
        if not ok:
            print(f"[SKIP] {tool}")
            continue
        factory = TOOL_RUN.get(tool)
        if not factory:
            continue
        cmd = factory(target)
        print(f"[RUN] {tool}: {' '.join(cmd)}")
        try:
            if tool == "waybackurls":
                p = subprocess.run(cmd, input=target.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
            else:
                p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
            out = p.stdout.decode(errors="ignore").strip()
            for l in out.splitlines():
                l = l.strip()
                if not l:
                    continue
                # Heuristic cleanup
                if l.startswith("/"):
                    continue
                if not l.startswith("http"):
                    l = urljoin(target, l)
                collected.add(normalize_url(l))
        except Exception as e:
            print(f"[!] {tool} failed: {e}")
            continue
    if collected:
        with open(out_file, "w", encoding="utf-8") as fh:
            for u in sorted(collected):
                fh.write(u + "\n")
        print(f"[+] External URLs saved ({len(collected)}): {out_file}")
        return out_file
    print("[!] No URLs collected from external tools.")
    return None

# ------------------------
# Crawler + JS analysis
# ------------------------
class JuicyCrawler:
    def __init__(self, base_url: str, outdir: str, depth: int = 2, concurrency: int = 8, delay: float = 0.2, user_agent: str = None, content_dedupe: bool = True):
        self.base = base_url if base_url.endswith("/") else base_url + "/"
        self.parsed_base = urlparse(self.base)
        self.domain = domain_from_url(base_url)
        self.outdir = outdir
        self.pages_dir = os.path.join(outdir, "pages")
        self.assets_dir = os.path.join(outdir, "assets")
        safe_mkdir(self.pages_dir)
        safe_mkdir(self.assets_dir)
        self.max_depth = depth
        self.seen_urls = set()
        self.to_fetch = asyncio.Queue()
        self.sem = asyncio.Semaphore(concurrency)
        self.delay = delay
        self.user_agent = user_agent or "JuicyRecon/1.0"
        self.found_resources = set()
        self.content_hashes = set() if content_dedupe else None
        self.juicy_finds = []  # collected findings
        self.session = None

    async def fetch(self, url: str):
        headers = {"User-Agent": self.user_agent}
        try:
            async with self.sem:
                async with self.session.get(url, headers=headers, timeout=30, allow_redirects=True) as resp:
                    status = resp.status
                    raw = await resp.read()
                    await asyncio.sleep(self.delay)
                    return status, raw, resp
        except Exception:
            return None, None, None

    def save_file(self, path: str, content: bytes):
        try:
            with open(path, "wb") as fh:
                fh.write(content)
        except Exception:
            pass

    def extract_links(self, text: str, base: str):
        soup = BeautifulSoup(text, "html.parser")
        links = set()
        # src/href
        for tag in soup.find_all(src=True):
            links.add(urljoin(base, tag["src"]))
        for tag in soup.find_all(href=True):
            links.add(urljoin(base, tag["href"]))
        # Inline scripts: find http(s) strings
        for script in soup.find_all("script"):
            script_text = script.string
            if not script_text:
                continue
            # find urls
            for found in re.findall(r"https?://[^\s'\"\\)]+", script_text):
                links.add(found)
        # a tags with mailto / tel are ignored
        return set(normalize_url(u) for u in links)

    def parse_js_for_endpoints(self, js_text: str, base: str):
        """
        Heuristic JS parsing to find endpoints and interesting strings.
        - Finds fetch(...) / axios("<url>") / new WebSocket("ws://") / graphql endpoints
        - Finds common fetch/axios usage patterns
        """
        endpoints = set()
        # fetch('...') or fetch("...")
        for m in re.finditer(r"fetch\s*\(\s*['\"](.*?)['\"]", js_text, re.I):
            u = m.group(1)
            if u.startswith("http"):
                endpoints.add(u)
            else:
                endpoints.add(urljoin(base, u))
        # axios.get/post("...") or axios("...")
        for m in re.finditer(r"axios(?:\.get|\.post|\.put|\.delete|)\s*\(\s*['\"](.*?)['\"]", js_text, re.I):
            u = m.group(1)
            endpoints.add(urljoin(base, u) if not u.startswith("http") else u)
        # XHR open("GET", "...")
        for m in re.finditer(r"\.open\s*\(\s*['\"][A-Z]+['\"],\s*['\"](.*?)['\"]", js_text, re.I):
            u = m.group(1)
            endpoints.add(urljoin(base, u) if not u.startswith("http") else u)
        # websockets
        for m in re.finditer(r"new\s+WebSocket\s*\(\s*['\"](wss?://.*?)['\"]", js_text, re.I):
            endpoints.add(m.group(1))
        # GraphQL / gql endpoints (simple heuristics)
        for m in re.finditer(r"(graphql|gqlEndpoint|GRAPHQL_URL|GRAPHQL_ENDPOINT|/graphql)", js_text, re.I):
            # try to find nearby string literal that looks like endpoint
            # fallback to base + /graphql
            if "/graphql" in js_text:
                endpoints.add(urljoin(base, "/graphql"))
        # find any path-like strings that look juicy
        for m in re.finditer(r"['\"](/api/[a-zA-Z0-9_\-/\.]+)['\"]", js_text):
            endpoints.add(urljoin(base, m.group(1)))
        # find potential API keys / tokens simple heuristics
        # (will be further scanned by PATTERNS)
        return set(normalize_url(u) for u in endpoints)

    def check_juicy_filename(self, url: str):
        for pat in JUICY_FILENAME_PATTERNS:
            if re.search(pat, url, re.I):
                return True
        return False

    def scan_text_for_patterns(self, text: str, source: str):
        """Scan text for PATTERNS and store findings."""
        for name, regex in PATTERNS.items():
            for m in regex.finditer(text):
                excerpt = text[max(m.start()-50,0):min(m.end()+50, len(text))]
                self.juicy_finds.append({
                    "type": name,
                    "match": excerpt,
                    "source": source
                })

    async def worker(self):
        while True:
            try:
                url, depth = await asyncio.wait_for(self.to_fetch.get(), timeout=1.0)
            except asyncio.TimeoutError:
                return
            if url in self.seen_urls or depth > self.max_depth:
                self.to_fetch.task_done()
                continue
            self.seen_urls.add(url)
            status, raw, resp = await self.fetch(url)
            print(f"[{status}] {url} (depth {depth})")
            if raw:
                # dedupe by content hash optionally
                if self.content_hashes is not None:
                    h = sha256_bytes(raw)
                    if h in self.content_hashes:
                        self.to_fetch.task_done()
                        continue
                    self.content_hashes.add(h)

                # Save page
                name = url.replace("://", "_").replace("/", "_").replace("?", "_")[:240]
                fpath = os.path.join(self.pages_dir, name)
                self.save_file(fpath, raw)

                # try decode text for parsing
                try:
                    text = raw.decode("utf-8", errors="ignore")
                except Exception:
                    text = ""

                # scan for secrets / juicy patterns
                self.scan_text_for_patterns(text, url)

                # find resource links
                links = self.extract_links(text, url)
                for l in links:
                    ext = ext_from_url(l)
                    if ext in EXTENSIONS:
                        self.found_resources.add(l)
                    # enqueue same-domain HTML-like pages
                    parsed = urlparse(l)
                    if parsed.netloc == self.parsed_base.netloc:
                        if ext in ("", "html", "htm", "php", "aspx", "jsp", "asp"):
                            await self.to_fetch.put((l, depth + 1))
                # deep parse inline JS for endpoints if scripts present
                # get script contents
                soup = BeautifulSoup(text, "html.parser")
                for script in soup.find_all("script"):
                    script_text = script.string
                    if not script_text:
                        continue
                    endpoints = self.parse_js_for_endpoints(script_text, url)
                    for e in endpoints:
                        if ext_from_url(e) in EXTENSIONS:
                            self.found_resources.add(e)
                        # also scan JS snippet for secrets
                        self.scan_text_for_patterns(script_text, url + " (inline script)")
                        # if endpoint is same-domain and html-like, queue
                        parsed = urlparse(e)
                        if parsed.netloc == self.parsed_base.netloc:
                            await self.to_fetch.put((e, depth + 1))

                # also find JS files referenced as <script src=...> — they are in found_resources already
            self.to_fetch.task_done()

    async def run(self, concurrency_workers=6):
        timeout = aiohttp.ClientTimeout(total=30)
        conn = aiohttp.TCPConnector(limit=concurrency_workers, ssl=False)
        async with aiohttp.ClientSession(connector=conn, timeout=timeout) as session:
            self.session = session
            await self.to_fetch.put((self.base, 0))
            workers = [asyncio.create_task(self.worker()) for _ in range(concurrency_workers)]
            await self.to_fetch.join()
            for w in workers:
                w.cancel()

# ------------------------
# Resource downloader + scanning
# ------------------------
async def download_and_scan(resources: set, outdir: str, crawler: JuicyCrawler, concurrency: int = 10):
    safe_mkdir(outdir)
    timeout = aiohttp.ClientTimeout(total=30)
    conn = aiohttp.TCPConnector(limit=concurrency, ssl=False)
    headers = {"User-Agent": crawler.user_agent}
    sem = asyncio.Semaphore(concurrency)
    results = []

    async with aiohttp.ClientSession(connector=conn, timeout=timeout) as session:
        async def fetch_one(url):
            async with sem:
                try:
                    async with session.get(url, headers=headers) as r:
                        if r.status == 200:
                            content = await r.read()
                            name = url.split("/")[-1] or "index"
                            fname = os.path.join(outdir, name)
                            base, ext = os.path.splitext(fname)
                            counter = 1
                            while os.path.exists(fname):
                                fname = f"{base}.{counter}{ext}"
                                counter += 1
                            async with aiofiles.open(fname, "wb") as fh:
                                await fh.write(content)
                            # scan file for patterns
                            try:
                                text = content.decode("utf-8", errors="ignore")
                            except Exception:
                                text = ""
                            crawler.scan_text_for_patterns(text, url)
                            # JS-specific parsing
                            if ext_from_url(url) in ("js", "jsx", "ts", "tsx"):
                                endpoints = crawler.parse_js_for_endpoints(text, url)
                                for e in endpoints:
                                    if ext_from_url(e) in EXTENSIONS:
                                        crawler.found_resources.add(e)
                            # juicy file name check
                            if crawler.check_juicy_filename(url):
                                crawler.juicy_finds.append({"type": "Juicy filename", "match": url, "source": url})
                            print(f"[DL] {url} -> {fname}")
                            return fname, url
                except Exception:
                    return None
            return None

        tasks = [asyncio.create_task(fetch_one(u)) for u in sorted(resources)]
        if tasks:
            completed = await asyncio.gather(*tasks)
            for c in completed:
                if c:
                    results.append(c)
    return results

# ------------------------
# Param discovery (paramspider) - optional
# ------------------------
def run_paramspider(target: str, outdir: str, installed: dict) -> str | None:
    if not installed.get("paramspider"):
        return None
    cmd = TOOL_RUN["paramspider"](target)
    output_file = os.path.join(outdir, "paramspider_urls.txt")
    print(f"[RUN] paramspider: {' '.join(cmd)}")
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        out = p.stdout.decode(errors="ignore").strip()
        urls = set()
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("http"):
                urls.add(normalize_url(line))
        if urls:
            with open(output_file, "w", encoding="utf-8") as fh:
                for u in sorted(urls):
                    fh.write(u + "\n")
            print(f"[+] Paramspider output saved ({len(urls)}): {output_file}")
            return output_file
    except Exception as e:
        print(f"[!] Paramspider failed: {e}")
    return None

# ------------------------
# Orchestration per target
# ------------------------
async def process_target(target: str, outdir: str, args, installed_tools: dict):
    target = target if target.startswith("http") else "https://" + target
    domain = domain_from_url(target)
    domain_dir = os.path.join(outdir, domain)
    safe_mkdir(domain_dir)
    pages_dir = os.path.join(domain_dir, "pages")
    assets_dir = os.path.join(domain_dir, "assets")
    safe_mkdir(pages_dir)
    safe_mkdir(assets_dir)
    print(f"\n=== Processing {target} ===")

    # Optionally run external tools for enrichment
    external_urls_file = None
    if args.use_tools:
        external_urls_file = run_external_tools(target, domain_dir, installed_tools)

    # Start crawl (deep)
    crawler = JuicyCrawler(target, domain_dir, depth=args.depth, concurrency=args.threads, delay=args.delay, content_dedupe=not args.no_content_dedupe)
    await crawler.run(concurrency_workers=min(12, args.threads))

    # Combine resources discovered via crawl and external tools
    resources = set(crawler.found_resources)
    if external_urls_file and os.path.exists(external_urls_file):
        with open(external_urls_file, "r", encoding="utf-8") as fh:
            for l in fh:
                resources.add(normalize_url(l.strip()))
    # Optionally also use paramspider urls
    param_file = None
    if args.use_tools:
        param_file = run_paramspider(target, domain_dir, installed_tools)
        if param_file and os.path.exists(param_file):
            with open(param_file, "r", encoding="utf-8") as fh:
                for l in fh:
                    resources.add(normalize_url(l.strip()))

    print(f"[*] Total unique resources to download/scan: {len(resources)}")

    # Download resources and scan
    downloaded = await download_and_scan(resources, assets_dir, crawler, concurrency=args.threads)

    # Also scan saved page files (crawler.juicy_finds collects earlier)
    # Combine findings
    findings = crawler.juicy_finds

    # Save JSON + CSV reports
    report = {
        "target": target,
        "scanned_at": int(time.time()),
        "findings": findings
    }
    json_file = os.path.join(domain_dir, f"report_{domain}.json")
    csv_file = os.path.join(domain_dir, f"report_{domain}.csv")
    with open(json_file, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    with open(csv_file, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["target", "type", "match_excerpt", "source"])
        for f in findings:
            writer.writerow([target, f.get("type"), (f.get("match") or "")[:400].replace("\n", " "), f.get("source")])
    print(f"[+] Reports: {json_file}, {csv_file} (findings: {len(findings)})")

# ------------------------
# CLI + main
# ------------------------
def parse_args():
    p = argparse.ArgumentParser(description="Full legally-safe juicy recon crawler (no brute force, no subdomain expansion)")
    p.add_argument("--targets", help="File with target URLs (one per line)")
    p.add_argument("--url", help="Single URL to scan")
    p.add_argument("--outdir", default="juicy_results", help="Output directory")
    p.add_argument("--threads", type=int, default=10, help="Concurrency (download + crawl)")
    p.add_argument("--depth", type=int, default=2, help="Crawl depth for same-domain pages")
    p.add_argument("--delay", type=float, default=0.2, help="Delay between requests to reduce load (seconds)")
    p.add_argument("--use-tools", action="store_true", help="Use external recon tools (gau, gauplus, waybackurls, katana, paramspider)")
    p.add_argument("--check-tools", action="store_true", help="Only check for external tools and exit")
    p.add_argument("--no-content-dedupe", dest="no_content_dedupe", action="store_true", help="Disable content-hash dedupe (may download duplicates)")
    return p.parse_args()

async def main_async(args):
    installed = check_installed_tools()
    if args.check_tools:
        return

    # Load targets
    targets = []
    if args.targets:
        if not os.path.exists(args.targets):
            print("[!] targets file not found")
            return
        with open(args.targets, "r", encoding="utf-8") as fh:
            for l in fh:
                s = l.strip()
                if s:
                    targets.append(s if s.startswith("http") else "https://" + s)
    if args.url:
        targets.append(args.url if args.url.startswith("http") else "https://" + args.url)
    if not targets:
        print("[!] No targets provided (--targets or --url)")
        return

    safe_mkdir(args.outdir)
    for t in targets:
        try:
            await process_target(t, args.outdir, args, installed)
        except Exception as e:
            print(f"[!] Error processing {t}: {e}")

def main():
    args = parse_args()
    if args.check_tools:
        check_installed_tools()
        return
    asyncio.run(main_async(args))

if __name__ == "__main__":
    main()
