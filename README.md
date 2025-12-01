# Recon-Scanner

##Quick setup & best-practice run

`Save to full_recon_juicy.py`

Install Python deps:

python3 -m pip install aiohttp aiofiles beautifulsoup4 python-magic


(Optional) Install external enrichment tools if you want broader URL collection:

katana (ProjectDiscovery)

gau, gauplus

waybackurls

paramspider (global command)

Create targets.txt with one URL per line, e.g.:

https://uat.compport.com
https://example.com


Run the script (polite defaults):

python3 full_recon_juicy.py --targets targets.txt --outdir juicy_results --threads 12 --depth 3 --use-tools


To only check tools:

python3 full_recon_juicy.py --check-tools

What you’ll find in output

juicy_results/<domain>/pages/ — saved HTML pages

juicy_results/<domain>/assets/ — downloaded JS/CSS/JSON/etc.

juicy_results/<domain>/report_<domain>.json — detailed findings

juicy_results/<domain>/report_<domain>.csv — CSV summary

juicy_results/<domain>/external_urls.txt — URLs from external tools (if used)
