# proj2 - CVE Lookup Prototype

## Quick start
1. Create & activate virtualenv:
   - Windows (PowerShell):
     python -m venv venv
     venv\Scripts\Activate
   - macOS/Linux:
     python3 -m venv venv
     source venv/bin/activate

2. Install dependencies:
   pip install -r requirements.txt

3. Fetch demo data (2 pages):
   python fetcher.py

4. Run API:
   uvicorn api:app --reload --port 8000

5. Open API docs:
   http://127.0.0.1:8000/docs
