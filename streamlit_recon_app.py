# beginner-friendly streamlit gui for the recon framework (authorized targets only)
# single file - run it and open http://localhost:8501

import streamlit as st
import socket
import dns.resolver
import concurrent.futures
import subprocess
import shutil
import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import json
import os
import time
from pathlib import Path
import tempfile

# Helper utilities

DEFAULT_WORDLIST = [
    "www","mail","ftp","api","dev","staging","test","smtp",
    "admin","portal","blog","shop","cdn","images","static"
]

ARTIFACTS_DIR = Path("./recon_artifacts")
ARTIFACTS_DIR.mkdir(exist_ok=True)

def resolve_a(hostname: str, timeout: float = 2.0) -> str:
    try:
        answers = dns.resolver.resolve(hostname, "A", lifetime=timeout)
        return answers[0].to_text()
    except Exception:
        try:
            # fallback to socket
            return socket.gethostbyname(hostname)
        except Exception:
            return ""

def bruteforce_subs(domain: str, words: list, threads: int = 25):
    results = []
    seen = set()
    def check(w):
        fqdn = f"{w}.{domain}"
        ip = resolve_a(fqdn)
        if ip:
            return {"subdomain": fqdn, "ip": ip}
        return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = [ex.submit(check, w) for w in words]
        for fut in concurrent.futures.as_completed(futures):
            r = fut.result()
            if r and r["subdomain"] not in seen:
                seen.add(r["subdomain"])
                results.append(r)
    return results

# Optional integration with amass/subfinder
def run_external_enum(tool: str, domain: str, timeout: int = 60):
    if shutil.which(tool) is None:
        return []
    try:
        out = subprocess.check_output([tool, "enum" if tool=="amass" else "-d", domain, "-silent"], text=True, stderr=subprocess.DEVNULL, timeout=timeout)
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        res = []
        for l in lines:
            ip = resolve_a(l)
            res.append({"subdomain": l, "ip": ip})
        return res
    except Exception:
        return []

# Port scanning fallback (lightweight)
def is_port_open(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False

def fallback_port_scan(host: str, ports: range, timeout: float = 0.6, max_workers: int = 100):
    open_ports = []
    def check(p):
        if is_port_open(host, p, timeout=timeout):
            return p
        return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = [ex.submit(check, p) for p in ports]
        for fut in concurrent.futures.as_completed(futures):
            p = fut.result()
            if p:
                open_ports.append(p)
    return sorted(open_ports)

# Crawl (simple BFS)
def crawl_site(start_url: str, max_pages: int = 50, same_domain_only: bool = True):
    seen = set()
    to_visit = [start_url]
    found = []
    domain = urlparse(start_url).netloc
    while to_visit and len(found) < max_pages:
        url = to_visit.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            r = requests.get(url, timeout=6)
            if r.status_code != 200:
                continue
            found.append(url)
            soup = BeautifulSoup(r.text, "html.parser")
            for a in soup.find_all("a", href=True):
                href = a['href']
                full = urljoin(url, href)
                parsed = urlparse(full)
                if same_domain_only and parsed.netloc != domain:
                    continue
                if full not in seen and full not in to_visit:
                    to_visit.append(full)
            time.sleep(0.15)
        except Exception:
            continue
    return found

# Screenshot using Playwright if installed, otherwise save HTML
def safe_screenshot(url: str, out_dir: Path):
    # try playwright
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        # fallback: save HTML
        try:
            r = requests.get(url, timeout=6)
            name = url_to_filename(url)
            path = out_dir / f"{name}.html"
            path.write_text(r.text, encoding="utf-8")
            return str(path)
        except Exception:
            return None
    # playwright path
    out_dir.mkdir(parents=True, exist_ok=True)
    name = url_to_filename(url)
    img = out_dir / f"{name}.png"
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            page.set_default_navigation_timeout(30000)
            page.goto(url)
            page.screenshot(path=str(img), full_page=True)
            browser.close()
        return str(img)
    except Exception:
        return None

def url_to_filename(url: str) -> str:
    return url.replace("://", "_").replace("/", "_").replace("?", "_").replace("&", "_").replace("=", "_")[:180]

# Streamlit UI

st.set_page_config(page_title="Recon GUI — Beginner", layout="wide")
st.title("Automated Reconnaissance — Beginner GUI")
st.caption("Only run against assets you own or have written authorization to test.")

with st.sidebar:
    st.header("Scan settings")
    target = st.text_input("Target domain (e.g. example.com)")
    wordlist_upload = st.file_uploader("Optional subdomain wordlist (one per line)")
    use_external = st.checkbox("Try external tools (amass/subfinder/nmap) if available", value=False)
    do_subs = st.checkbox("Subdomain enumeration", value=True)
    do_ports = st.checkbox("Port scan (light)", value=True)
    do_crawl = st.checkbox("Crawl site (links)", value=True)
    do_screens = st.checkbox("Capture screenshots (Playwright if installed)", value=True)
    max_pages = st.number_input("Max pages to crawl", min_value=5, max_value=1000, value=50)
    port_range_min = st.number_input("Port range start", min_value=1, max_value=65535, value=1)
    port_range_max = st.number_input("Port range end", min_value=1, max_value=65535, value=1024)
    run_button = st.button("Start scan")

# Load wordlist
if wordlist_upload is not None:
    wl_text = wordlist_upload.getvalue().decode("utf-8", errors="ignore")
    wordlist = [l.strip() for l in wl_text.splitlines() if l.strip()]
else:
    wordlist = DEFAULT_WORDLIST

results = {}

if run_button:
    if not target:
        st.error("Please enter a target domain in the sidebar.")
    else:
        st.info("Starting scan — this runs lightweight checks only. Be responsible.")
        tempdir = ARTIFACTS_DIR / f"{target}_{int(time.time())}"
        tempdir.mkdir(parents=True, exist_ok=True)

        # Subdomain enumeration
        subdomains = []
        if do_subs:
            with st.spinner("Enumerating subdomains (bruteforce)..."):
                subs_bf = bruteforce_subs(target, wordlist, threads=30)
            st.write(f"Found {len(subs_bf)} subdomains by bruteforce")
            subdomains.extend(subs_bf)

            if use_external:
                st.write("Trying amass/subfinder (if installed)...")
                am = run_external_enum('amass', target) if shutil.which('amass') else []
                sf = run_external_enum('subfinder', target) if shutil.which('subfinder') else []
                st.write(f"amass: {len(am)} / subfinder: {len(sf)}")
                # merge
                seen = set([s['subdomain'] for s in subdomains])
                for s in (am+sf):
                    if s['subdomain'] not in seen:
                        seen.add(s['subdomain'])
                        subdomains.append(s)
        else:
            st.info("Skipping subdomain enumeration")

        results['subdomains'] = subdomains

        # Port scanning
        port_results = {}
        if do_ports:
            hosts = [s['subdomain'] for s in subdomains] or [target]
            pbar = st.progress(0)
            total = len(hosts)
            for idx, h in enumerate(hosts, start=1):
                st.write(f"Scanning {h} (light)...")
                # try nmap
                if use_external and shutil.which('nmap'):
                    try:
                        out = subprocess.check_output(['nmap', '-p', f"{port_range_min}-{port_range_max}", '--open', '-T4', h], text=True, stderr=subprocess.DEVNULL, timeout=60)
                        port_results[h] = {'nmap_raw': out}
                    except Exception as e:
                        port_results[h] = {'error': str(e)}
                else:
                    open_ports = fallback_port_scan(h, range(port_range_min, port_range_max+1), timeout=0.5, max_workers=120)
                    port_results[h] = {'open_ports': open_ports}
                pbar.progress(int(idx/total*100))
            pbar.empty()
        else:
            st.info("Skipping port scans")

        results['portscan'] = port_results

        # Crawl
        crawled = []
        if do_crawl:
            start_url_http = f"http://{target}"
            start_url_https = f"https://{target}"
            with st.spinner("Crawling site (this is polite and limited)..."):
                # try https then http
                try:
                    crawled = crawl_site(start_url_https if url_works(start_url_https:=start_url_https) else start_url_http, max_pages=max_pages, same_domain_only=True)
                except Exception:
                    crawled = crawl_site(start_url_http, max_pages=max_pages, same_domain_only=True)
            st.write(f"Crawled {len(crawled)} pages")
        else:
            st.info("Skipping crawl")

        results['crawled'] = crawled

        # Screenshots
        screenshots = {}
        if do_screens:
            urls = crawled[:20] if crawled else [f"http://{target}"]
            ss_bar = st.progress(0)
            for i, u in enumerate(urls, start=1):
                st.write(f"Capturing: {u}")
                path = safe_screenshot(u, tempdir)
                screenshots[u] = path
                if path and path.endswith('.png'):
                    try:
                        st.image(path, width=300)
                    except Exception:
                        st.write(f"Saved artifact: {path}")
                else:
                    st.write(f"Saved artifact: {path}")
                ss_bar.progress(int(i/len(urls)*100))
            ss_bar.empty()
        else:
            st.info("Skipping screenshots")

        results['screenshots'] = screenshots

        # Final report
        results['summary'] = {
            'target': target,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S')
        }

        st.success("Scan complete — review below and download the JSON report")

        # Show interactive tables
        if subdomains:
            st.subheader("Subdomains")
            st.table(subdomains)
        if port_results:
            st.subheader("Port scan results (sample)")
            st.json(port_results)
        if crawled:
            st.subheader("Crawled URLs")
            for u in crawled[:100]:
                st.write(u)

        # Download report
        report_json = json.dumps(results, indent=2)
        st.download_button("Download JSON report", data=report_json, file_name=f"recon_{target}.json", mime="application/json")

# small helper used in the crawl step
def url_works(url: str, timeout: float = 4.0) -> bool:
    try:
        r = requests.head(url, timeout=timeout, allow_redirects=True)
        return r.status_code < 400
    except Exception:
        return False
