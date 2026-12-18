# ScamShield Pro

A Streamlit educational multi-scam screening app.

## Features
- URL structure and phishing-indicator scanner
- SMS / WhatsApp / social-message scam phrase scanner
- Email content phishing indicator scanner
- Phone number, UPI ID and email-format checks
- Session-only scan history and CSV export
- Optional Google Safe Browsing URL lookup using an environment variable
- India-focused safety guidance, including 1930 and cybercrime.gov.in

## Run locally
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

## Deploy on Streamlit Community Cloud
1. Upload `app.py`, `requirements.txt`, `README.md`, and `.gitignore` to your GitHub repository.
2. In Streamlit Community Cloud, select the repository, branch `main`, and main file `app.py`.
3. Deploy.

## Optional Google Safe Browsing
Set `GOOGLE_SAFE_BROWSING_KEY` as an environment variable / Streamlit secret. Without it, the app still performs local URL checks.

For Streamlit secrets, add:
```toml
GOOGLE_SAFE_BROWSING_KEY = "your_api_key"
```

## Important limitations
This app uses heuristic keyword and format checks. It does not verify a phone number's owner, UPI account holder, email sender identity, or a website's real-world legitimacy. It does not open submitted URLs. A low score is not a safety guarantee. Do not paste OTPs, passwords, PINs, full card numbers, or other secrets into the app.
