import os
import re
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit, unquote

import pandas as pd
import requests
import streamlit as st


# ------------------------------------------------------------
# ScamShield - educational website URL risk screening tool
# ------------------------------------------------------------

st.set_page_config(
    page_title="ScamShield | Website Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&display=swap');

    html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }
    .stApp { background: #f4f7fb; color: #17243a; }
    [data-testid="stHeader"] { background: rgba(244,247,251,.92); }
    .block-container { max-width: 1220px; padding-top: 2rem; padding-bottom: 3rem; }
    [data-testid="stSidebar"] { background: #10243d; }
    [data-testid="stSidebar"] * { color: #eef4fb !important; }
    .brand { font-size: 2rem; font-weight: 800; letter-spacing: -.8px; color: #142c49; }
    .muted { color: #687991; }
    .eyebrow { color: #55708e; font-size: .76rem; font-weight: 700; letter-spacing: 1.5px; text-transform: uppercase; }
    .panel { background: white; border: 1px solid #e2eaf3; border-radius: 14px; padding: 1.15rem 1.25rem; }
    .stButton > button[kind="primary"], .stFormSubmitButton > button {
        background: #173b63; border: 0; border-radius: 9px; color: white;
        font-weight: 700; min-height: 44px;
    }
    .stButton > button[kind="primary"]:hover, .stFormSubmitButton > button:hover {
        background: #24517f; color: white;
    }
    div[data-testid="stMetric"] {
        background: white; border: 1px solid #e2eaf3; border-radius: 12px; padding: 14px 16px;
    }
    div[data-testid="stProgress"] > div { background: #e4ebf3; }
    .footer { color: #7b8ba0; text-align: center; font-size: .82rem; padding-top: 1.2rem; }
    </style>
    """,
    unsafe_allow_html=True,
)


# -------------------------- State --------------------------

if "history" not in st.session_state:
    st.session_state.history = []
if "last_result" not in st.session_state:
    st.session_state.last_result = None


# ---------------------- URL validation ----------------------

def normalize_url(raw_url: str):
    """Validate and normalize a URL without visiting it."""
    raw_url = (raw_url or "").strip()

    if not raw_url:
        return None, "Enter a website address to begin."
    if len(raw_url) > 2048:
        return None, "The URL is too long (maximum 2,048 characters)."
    if any(ch.isspace() for ch in raw_url):
        return None, "The URL cannot contain spaces."
    if "\\" in raw_url:
        return None, "The URL contains an invalid backslash character."

    if not re.match(r"^https?://", raw_url, flags=re.IGNORECASE):
        raw_url = "https://" + raw_url

    try:
        parsed = urlsplit(raw_url)

        if parsed.scheme.lower() not in {"http", "https"}:
            return None, "Only HTTP and HTTPS addresses are supported."
        if not parsed.hostname:
            return None, "A valid domain or IP address is required."
        if parsed.username is not None or parsed.password is not None:
            return None, "URLs containing embedded usernames or passwords are not accepted."

        # Accessing .port also validates malformed/out-of-range ports.
        port = parsed.port
        hostname = parsed.hostname.rstrip(".")

        try:
            ip_obj = ipaddress.ip_address(hostname)
            normalized_host = ip_obj.compressed.lower()
            is_ipv6 = ip_obj.version == 6
        except ValueError:
            try:
                normalized_host = hostname.encode("idna").decode("ascii").lower()
            except UnicodeError:
                return None, "The internationalized domain name is invalid."

            if normalized_host == "localhost" or "." not in normalized_host:
                return None, "Enter a public domain name, such as example.com."
            if len(normalized_host) > 253:
                return None, "The domain name is too long."

            labels = normalized_host.split(".")
            for label in labels:
                if (
                    not label
                    or len(label) > 63
                    or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                ):
                    return None, "The domain name contains an invalid label."
            is_ipv6 = False

        netloc = f"[{normalized_host}]" if is_ipv6 else normalized_host
        if port is not None:
            netloc += f":{port}"

        normalized = urlunsplit(
            (
                parsed.scheme.lower(),
                netloc,
                parsed.path or "/",
                parsed.query,
                "",  # fragments are not sent to servers
            )
        )
        return normalized, None

    except ValueError:
        return None, "The URL or port number is invalid."


# -------------------- Threat intelligence -------------------

def check_google_safe_browsing(url: str):
    """Optional Google Safe Browsing lookup. Never required for local analysis."""
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_KEY")
    if not api_key:
        return "NOT CONFIGURED", "No API key configured; local checks were used."

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/"
        "threatMatches:find"
    )
    payload = {
        "client": {"clientId": "scamshield-demo", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        response = requests.post(
            endpoint,
            params={"key": api_key},
            json=payload,
            timeout=8,
        )
        response.raise_for_status()
        data = response.json()

        if data.get("matches"):
            return "UNSAFE", "Google Safe Browsing reported a matching threat."
        return "NO MATCH", "No match was returned for the checked threat categories."
    except requests.RequestException:
        return "UNAVAILABLE", "The threat-intelligence service could not be reached."
    except ValueError:
        return "UNAVAILABLE", "The threat-intelligence service returned an invalid response."


# ----------------------- Risk analysis ----------------------

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly",
    "rb.gy", "shorturl.at", "ow.ly", "buff.ly", "rebrand.ly",
}
SUSPICIOUS_TERMS = {
    "account", "bank", "bonus", "claim", "confirm", "free",
    "gift", "login", "password", "prize", "refund", "secure",
    "signin", "update", "verify", "wallet", "winner", "urgent",
}


def analyze_url(url: str):
    parsed = urlsplit(url)
    domain = (parsed.hostname or "").lower()
    decoded = unquote(url).lower()
    checks = []
    score = 0

    def add(name, result, explanation, points=0):
        nonlocal score
        score += points
        checks.append(
            {"Security check": name, "Result": result,
             "Explanation": explanation, "Risk points": points}
        )

    # HTTPS is a transport-security signal, not proof that a site is legitimate.
    if parsed.scheme == "https":
        add("HTTPS connection", "PASS", "The address uses HTTPS. This does not prove the site is trustworthy.")
    else:
        add("HTTPS connection", "WARNING", "The address uses unencrypted HTTP.", 15)

    try:
        ipaddress.ip_address(domain)
        add("IP-based address", "WARNING", "The host is an IP address rather than a conventional domain.", 25)
    except ValueError:
        add("IP-based address", "PASS", "The host is a domain name.")

    found_terms = sorted(
        term for term in SUSPICIOUS_TERMS
        if re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", decoded)
    )
    if found_terms:
        add("Suspicious terms", "REVIEW", "Found: " + ", ".join(found_terms), min(20, 5 * len(found_terms)))
    else:
        add("Suspicious terms", "PASS", "No selected high-risk terms were found.")

    if len(url) > 120:
        add("URL length", "REVIEW", "The full URL is unusually long.", 10)
    else:
        add("URL length", "PASS", "The URL is not unusually long.")

    try:
        is_ip = False
        try:
            ipaddress.ip_address(domain)
            is_ip = True
        except ValueError:
            pass
        subdomain_count = 0 if is_ip else max(0, len(domain.split(".")) - 2)
        if subdomain_count > 2:
            add("Subdomain structure", "REVIEW", f"The hostname has {subdomain_count} subdomains.", 10)
        else:
            add("Subdomain structure", "PASS", "No unusually deep subdomain structure was found.")
    except Exception:
        add("Subdomain structure", "REVIEW", "Could not fully assess subdomain structure.", 0)

    if "@" in parsed.netloc:
        add("Embedded credentials", "WARNING", "The URL contains an @ sign in its authority section.", 25)
    else:
        add("Embedded credentials", "PASS", "No embedded credentials were found.")

    if domain in SHORTENERS:
        add("URL shortener", "REVIEW", "A recognized URL shortener hides the final destination.", 20)
    else:
        add("URL shortener", "PASS", "The host is not in the built-in shortener list.")

    if "xn--" in domain:
        add("Internationalized domain", "REVIEW", "Punycode is present; check carefully for lookalike characters.", 20)
    else:
        add("Internationalized domain", "PASS", "No Punycode label was detected.")

    if len(domain) > 50:
        add("Domain length", "REVIEW", "The hostname is unusually long.", 10)
    else:
        add("Domain length", "PASS", "The hostname is not unusually long.")

    # Optional external check
    intel_status, intel_detail = check_google_safe_browsing(url)
    if intel_status == "UNSAFE":
        score = 100
        checks.append({
            "Security check": "Google Safe Browsing",
            "Result": "UNSAFE",
            "Explanation": intel_detail,
            "Risk points": "Threat match",
        })
    elif intel_status == "NO MATCH":
        checks.append({
            "Security check": "Google Safe Browsing",
            "Result": "PASS",
            "Explanation": intel_detail,
            "Risk points": 0,
        })
    else:
        checks.append({
            "Security check": "Google Safe Browsing",
            "Result": intel_status,
            "Explanation": intel_detail,
            "Risk points": "—",
        })

    score = min(100, score)
    if intel_status == "UNSAFE" or score >= 50:
        status = "HIGH RISK"
    elif score >= 25:
        status = "SUSPICIOUS"
    else:
        status = "LOW RISK"

    return {
        "url": url,
        "domain": domain,
        "score": score,
        "status": status,
        "checks": checks,
        "intel_status": intel_status,
        "intel_detail": intel_detail,
        "scanned_at": datetime.now().astimezone().strftime("%d %b %Y, %I:%M:%S %p"),
    }


# --------------------------- Sidebar ------------------------

with st.sidebar:
    st.markdown("## 🛡️ ScamShield")
    st.caption("Website threat screening")
    st.divider()
    page = st.radio(
        "Navigation",
        ["Website Scanner", "Scan History", "About"],
        label_visibility="collapsed",
    )
    st.divider()
    st.markdown("**Detection modules**")
    st.markdown(
        "- URL structure analysis\n"
        "- Phishing indicators\n"
        "- Domain and IP checks\n"
        "- Optional threat intelligence"
    )
    st.divider()
    st.caption("Version 1.0 · Educational project")


# ---------------------------- Header ------------------------

st.markdown('<div class="brand">🛡️ ScamShield</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="muted">Intelligent Website Threat Detection System</div>',
    unsafe_allow_html=True,
)
st.write("")


# ------------------------- Scanner page ---------------------

if page == "Website Scanner":
    st.markdown("### Website security scanner")
    st.write("Check a URL for common phishing and suspicious-address indicators.")
    st.markdown('<div class="eyebrow">URL analysis</div>', unsafe_allow_html=True)

    with st.form("scan_form"):
        entered_url = st.text_input(
            "Website address",
            placeholder="https://example.com",
            help="Paste a URL. ScamShield analyses its structure and does not open the website.",
        )
        submitted = st.form_submit_button("🔍  Analyse website", type="primary", use_container_width=True)

    if submitted:
        clean_url, error = normalize_url(entered_url)
        if error:
            st.error(error)
            st.session_state.last_result = None
        else:
            with st.spinner("Checking URL indicators..."):
                result = analyze_url(clean_url)
            st.session_state.last_result = result
            st.session_state.history.insert(
                0,
                {
                    "Website": result["url"],
                    "Domain": result["domain"],
                    "Risk score": result["score"],
                    "Status": result["status"],
                    "Scanned at": result["scanned_at"],
                },
            )

    result = st.session_state.last_result
    if result:
        st.divider()
        st.markdown("### Analysis report")
        st.caption(f"Scanned address: {result['url']}")

        c1, c2, c3 = st.columns(3)
        c1.metric("Risk score", f"{result['score']} / 100")
        c2.metric("Assessment", result["status"])
        c3.metric("Checks performed", len(result["checks"]))

        st.progress(result["score"] / 100)

        if result["status"] == "HIGH RISK":
            st.error("High risk: strong warning indicators were detected. Do not enter passwords or payment details.")
        elif result["status"] == "SUSPICIOUS":
            st.warning("Suspicious: review the findings and verify the website independently before trusting it.")
        else:
            st.success("Low risk: this scan found few warning indicators. This is not a guarantee of safety.")

        st.markdown("#### Security check details")
        checks_df = pd.DataFrame(result["checks"])
        st.dataframe(checks_df, use_container_width=True, hide_index=True)

        with st.expander("Threat intelligence status"):
            st.write(f"**Google Safe Browsing:** {result['intel_status']}")
            st.write(result["intel_detail"])
            if result["intel_status"] == "NOT CONFIGURED":
                st.caption("Configure GOOGLE_SAFE_BROWSING_KEY to enable this optional check.")

        report_csv = checks_df.to_csv(index=False).encode("utf-8")
        st.download_button(
            "⬇️ Download detailed report (CSV)",
            data=report_csv,
            file_name="scamshield_report.csv",
            mime="text/csv",
            use_container_width=True,
        )
        st.caption(f"Scan time: {result['scanned_at']}")
        st.info(
            "The risk score is a rule-based screening score, not a probability that a site is fraudulent. "
            "A low score does not certify a website as safe. ScamShield does not visit the submitted site."
        )


# ------------------------- History page ---------------------

elif page == "Scan History":
    st.markdown("### Scan history")
    st.write("Records are kept in this browser session. They are cleared when the session resets.")
    if st.session_state.history:
        history_df = pd.DataFrame(st.session_state.history)
        a, b, c = st.columns(3)
        a.metric("Total scans", len(history_df))
        b.metric("High risk", int((history_df["Status"] == "HIGH RISK").sum()))
        c.metric("Suspicious", int((history_df["Status"] == "SUSPICIOUS").sum()))
        st.dataframe(history_df, use_container_width=True, hide_index=True)
        st.download_button(
            "⬇️ Export scan history (CSV)",
            data=history_df.to_csv(index=False).encode("utf-8"),
            file_name="scamshield_history.csv",
            mime="text/csv",
        )
        if st.button("Clear scan history"):
            st.session_state.history = []
            st.session_state.last_result = None
            st.rerun()
    else:
        st.info("No scans yet. Run a website analysis to create your first record.")


# --------------------------- About page ----------------------

else:
    st.markdown("### About ScamShield")
    st.write(
        "ScamShield is an educational Python application that screens website URLs "
        "for common phishing indicators and suspicious URL patterns."
    )
    st.markdown("#### Key features")
    st.markdown(
        "- URL validation and normalization\n"
        "- HTTPS, IP address and domain-structure checks\n"
        "- Suspicious keyword and URL-shortener detection\n"
        "- Risk scoring with explanations\n"
        "- Scan history and CSV reports\n"
        "- Optional Google Safe Browsing integration"
    )
    st.markdown("#### Technologies")
    st.markdown("Python · Streamlit · Pandas · Requests · Google Safe Browsing API (optional)")
    st.markdown("#### Important limitation")
    st.warning(
        "This project is a screening aid, not a definitive fraud detector. "
        "Its local rules can produce false positives and false negatives. "
        "Do not use a low-risk result as proof that a website is legitimate."
    )


# ---------------------------- Footer -------------------------

st.markdown("---")
st.markdown(
    '<div class="footer">SCAMSHIELD · Built with Python and Streamlit · For educational use</div>',
    unsafe_allow_html=True,
)
