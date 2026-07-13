# beginner-recon-studio

**read this first** - only run this against systems u own or have written
permission to test. unauthorized scanning can be illegal. this is for learning,
testing ur own stuff, and portfolio pieces with proper authorization.

## what it does

- single-file streamlit gui (`streamlit_recon_app.py`)
- subdomain enumeration off an included wordlist (or upload ur own)
- light tcp connect port checks (or nmap if u have it + enable it)
- a polite, limited crawler for internal links
- page screenshots via playwright (optional), html snapshots as a fallback
- saves artifacts to `./recon_artifacts/<target>_<timestamp>/`
- downloadable json report
- safe defaults (timeouts, throttling, low concurrency)

## quick start

```bash
git clone https://github.com/noahkhetani/Beginner-Recon-Studio.git
cd Beginner-Recon-Studio
python -m venv .venv
# mac/linux
source .venv/bin/activate
# windows powershell
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

optional, for screenshots: `pip install playwright` then
`python -m playwright install`.

then run it: `streamlit run streamlit_recon_app.py` and open the url it prints
(usually http://localhost:8501).

## using it

1. put a target domain in the sidebar (e.g. example.com)
2. pick modules: subdomains, port scan, crawl, screenshots
3. optionally turn on external tools (amass, subfinder, nmap) if u have them
4. hit start scan - results stream live, artifacts land in `./recon_artifacts/`
5. download the json report for ur portfolio

## safety

keep ur scope + authorization with every report, strip out ips/pii before
publishing anything, and only bump the timeouts/delays up for authorized tests.
