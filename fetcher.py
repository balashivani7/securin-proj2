# fetcher.py
import requests
import time
from db import init_db, SessionLocal, upsert_cve

BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def fetch_page(start_index=0, results_per_page=2000, params_extra=None):
    params = {"startIndex": start_index, "resultsPerPage": results_per_page}
    if params_extra:
        params.update(params_extra)
    resp = requests.get(BASE, params=params, timeout=30)
    resp.raise_for_status()
    return resp.json()

def fetch_and_store(limit_pages=2, results_per_page=2000, params_extra=None, sleep_between=1):
    """
    Fetch pages from NVD and store in SQLite.
    - limit_pages: number of pages to fetch (use small number when demoing)
    - results_per_page: items per page (API may restrict maximum)
    - params_extra: dict with extra query params (optional)
    """
    init_db()
    session = SessionLocal()
    start = 0
    for page in range(limit_pages):
        print(f"Fetching page {page+1} (startIndex={start}) ...")
        data = fetch_page(start_index=start, results_per_page=results_per_page, params_extra=params_extra)
        vuln_items = data.get("vulnerabilities", [])
        if not vuln_items:
            print("No more results returned; stopping.")
            break
        print(f" -> Items on this page: {len(vuln_items)}")
        for item in vuln_items:
            try:
                upsert_cve(session, item)
            except Exception as e:
                print("Save error:", e)
        start += results_per_page
        time.sleep(sleep_between)  # pause between pages to be polite to API
    session.close()
    print("Fetcher finished.")

if __name__ == "__main__":
    # For a quick demo, we fetch only 2 pages. Increase limit_pages for more data.
    fetch_and_store(limit_pages=2, results_per_page=2000)
