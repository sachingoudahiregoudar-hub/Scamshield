# ScamShield

A Streamlit-based educational website URL risk screening application.

## Requirements
- Python 3.10 or newer
- Internet connection for installing packages
- Optional: Google Safe Browsing API key

## Install and run

### Windows
1. Install Python from https://www.python.org/downloads/
2. During installation, enable **Add Python to PATH**.
3. Open this folder in VS Code.
4. Open Terminal and run:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
py -m streamlit run app.py
```

If PowerShell blocks activation, you can skip activation and run:

```powershell
py -m pip install -r requirements.txt
py -m streamlit run app.py
```

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

## Optional Google Safe Browsing

Set an environment variable named `GOOGLE_SAFE_BROWSING_KEY` before starting Streamlit.

Windows PowerShell:
```powershell
$env:GOOGLE_SAFE_BROWSING_KEY="YOUR_API_KEY"
py -m streamlit run app.py
```

macOS / Linux:
```bash
export GOOGLE_SAFE_BROWSING_KEY="YOUR_API_KEY"
python -m streamlit run app.py
```

Do not commit API keys to GitHub or put them directly in source code. Check Google's current API eligibility, terms, quotas and pricing before use.

## What it does
- Validates and normalizes HTTP/HTTPS URLs
- Screens for common URL-based warning indicators
- Calculates an explainable heuristic risk score
- Optionally checks Google Safe Browsing
- Keeps session-only scan history
- Exports reports as CSV

## Important limitations
This is an educational screening tool, not a guarantee that a website is safe or fraudulent. The risk score is not a probability. URL patterns alone cannot establish legitimacy. The app does not open or fetch the submitted website. Scan history is stored only in the active Streamlit session.
