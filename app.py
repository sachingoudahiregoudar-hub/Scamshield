import os
import re
import ipaddress
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit, unquote

import pandas as pd
import requests
import streamlit as st

st.set_page_config(page_title="ScamShield Pro", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"] {font-family:'DM Sans',sans-serif}
.stApp {background:#111820;color:#edf3fa}
[data-testid="stHeader"] {background:rgba(17,24,32,.95)}
.block-container {max-width:1120px;padding-top:1.5rem;padding-bottom:3rem}
[data-testid="stSidebar"] {background:#172638}
[data-testid="stMetric"] {background:#1b2938;border:1px solid #304255;padding:14px;border-radius:12px}
div.stButton>button, div.stFormSubmitButton>button {background:#174778;color:white;border:0;border-radius:10px;min-height:44px;font-weight:700}
div.stButton>button:hover {background:#23619a;color:white}
.brand {font-size:2.25rem;font-weight:800;letter-spacing:-1px;color:#eaf3ff}
.sub {color:#a8b8c9}
.panel {background:#192634;border:1px solid #304255;border-radius:14px;padding:1rem}
.small {font-size:.85rem;color:#a8b8c9}
</style>
""", unsafe_allow_html=True)

if "history" not in st.session_state:
    st.session_state.history = []

st.markdown('<div class="brand">🛡️ ScamShield <span style="color:#55a6e8">PRO</span></div>', unsafe_allow_html=True)
st.markdown('<div class="sub">Multi-scam screening • URL, message, email, phone and payment warning signs</div>', unsafe_allow_html=True)
st.caption("Educational risk screening only. It does not confirm identity, prove fraud, or replace official reporting.")

# -------------------- Shared scoring --------------------
def classify(score):
    if score >= 65:
        return "HIGH RISK", "🔴"
    if score >= 30:
        return "SUSPICIOUS", "🟠"
    return "LOW INDICATED RISK", "🟢"

def result_panel(kind, score, findings, summary=None):
    score = max(0, min(100, int(score)))
    label, emoji = classify(score)
    st.markdown("---")
    c1, c2 = st.columns([1, 2])
    with c1:
        st.metric("Risk indicator", f"{score}/100")
        st.progress(score)
        st.subheader(f"{emoji} {label}")
    with c2:
        st.markdown("**What we noticed**")
        if findings:
            for item in findings:
                st.markdown(f"- {item}")
        else:
            st.write("No selected warning patterns were detected.")
        if summary:
            st.info(summary)
    st.caption("A low score is not a safety guarantee. Scammers can use convincing language and clean-looking URLs.")
    return label, score

def save_history(kind, target, score, label):
    st.session_state.history.insert(0, {
        "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Scan type": kind, "Input": target[:180],
        "Risk score": score, "Result": label
    })
    st.session_state.history = st.session_state.history[:100]

# -------------------- URL scanner --------------------
SHORTENERS = {"bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","rb.gy","shorturl.at","ow.ly","buff.ly","rebrand.ly"}
URL_TERMS = {"account","bank","bonus","claim","confirm","free","gift","login","password","prize","refund","secure","signin","update","verify","wallet","winner","urgent","kyc"}

def normalize_url(raw):
    raw = (raw or "").strip()
    if not raw:
        return None, "Enter a URL."
    if len(raw) > 2048:
        return None, "URL is too long (maximum 2,048 characters)."
    if any(c.isspace() for c in raw) or "\\" in raw:
        return None, "URL contains spaces or invalid characters."
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    try:
        p = urlsplit(raw)
        if p.scheme.lower() not in {"http","https"} or not p.hostname:
            return None, "Enter a valid HTTP or HTTPS URL."
        if p.username is not None or p.password is not None:
            return None, "URLs containing embedded usernames or passwords are rejected."
        port = p.port
        host = p.hostname.rstrip(".")
        try:
            ip = ipaddress.ip_address(host)
            host = ip.compressed.lower()
            ipv6 = ip.version == 6
        except ValueError:
            host = host.encode("idna").decode("ascii").lower()
            if host == "localhost" or "." not in host or len(host) > 253:
                return None, "Enter a public domain name."
            for part in host.split("."):
                if not part or len(part) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", part):
                    return None, "Domain contains an invalid label."
            ipv6 = False
        netloc = f"[{host}]" if ipv6 else host
        if port:
            netloc += f":{port}"
        return urlunsplit((p.scheme.lower(), netloc, p.path or "/", p.query, "")), None
    except (ValueError, UnicodeError):
        return None, "Invalid URL or port."

def analyze_url(url):
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    decoded = unquote(url).lower()
    score, findings = 0, []
    def flag(points, text):
        nonlocal score
        score += points
        findings.append(text)
    if p.scheme == "http":
        flag(15, "Uses HTTP rather than encrypted HTTPS.")
    try:
        ipaddress.ip_address(host)
        flag(25, "Uses a raw IP address instead of a normal domain.")
    except ValueError:
        pass
    terms = sorted(t for t in URL_TERMS if re.search(rf"(?<![a-z0-9]){re.escape(t)}(?![a-z0-9])", decoded))
    if terms:
        flag(min(20, 5 * len(terms)), "Contains attention-grabbing terms: " + ", ".join(terms) + ".")
    if len(url) > 120:
        flag(10, "Unusually long URL.")
    if host in SHORTENERS:
        flag(15, "Uses a URL-shortening service, which hides the final destination.")
    try:
        ipaddress.ip_address(host)
        subdomains = 0
    except ValueError:
        subdomains = max(0, len(host.split(".")) - 2)
    if subdomains > 2:
        flag(10, f"Has {subdomains} subdomain levels.")
    if "xn--" in host:
        flag(20, "Contains punycode, which can be used for look-alike domains.")
    if re.search(r"%[0-9a-fA-F]{2}", url):
        findings.append("Contains URL-encoded characters; inspect the destination carefully.")
    if not findings:
        findings.append("No selected URL warning patterns were found.")
    return min(score,100), findings

def optional_safe_browsing(url):
    key = os.getenv("GOOGLE_SAFE_BROWSING_KEY")
    if not key:
        return "Not configured"
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    payload = {"client":{"clientId":"scamshield-pro","clientVersion":"2.0"},
      "threatInfo":{"threatTypes":["MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE"],
      "platformTypes":["ANY_PLATFORM"],"threatEntryTypes":["URL"],"threatEntries":[{"url":url}]}}
    try:
        r = requests.post(endpoint, params={"key":key}, json=payload, timeout=8)
        r.raise_for_status()
        return "Threat match found" if r.json().get("matches") else "No match returned"
    except requests.RequestException:
        return "Service unavailable"

# -------------------- Text scam scanner --------------------
RULES = [
    (24, "OTP / credential theft", [r"\botp\b", r"\bshare (?:your )?(?:otp|pin|password)\b", r"\bverification code\b", r"\b cvv\b", r"\bupi pin\b"]),
    (22, "Urgency or account threat", [r"\baccount (?:blocked|suspended|frozen|will be closed)\b", r"\bact immediately\b", r"\bwithin \d+ minutes?\b", r"\burgent(?:ly)?\b", r"\blast warning\b"]),
    (24, "Payment / UPI manipulation", [r"\bscan (?:the )?qr\b", r"\bcollect request\b", r"\bapprove (?:the )?request\b", r"\bpay to receive\b", r"\brefund.*(?:upi|pin)\b", r"\benter your upi pin\b"]),
    (22, "Prize / lottery bait", [r"\byou (?:have )?won\b", r"\blottery\b", r"\bprize money\b", r"\bclaim your reward\b", r"\bselected winner\b"]),
    (22, "Job / task scam indicators", [r"\bregistration fee\b", r"\bpay.*(?:training|interview|job) fee\b", r"\bwork from home.*daily\b", r"\bearn \d+.*(?:per day|daily)\b", r"\btelegram task\b"]),
    (25, "Investment / guaranteed returns", [r"\bguaranteed returns?\b", r"\bdouble your money\b", r"\bno risk\b", r"\binsider tips?\b", r"\bprofit guaranteed\b", r"\bcrypto signals?\b"]),
    (20, "Impersonation / fake support", [r"\bcustomer care\b", r"\bhelpline\b", r"\bremote access\b", r"\binstall anydesk\b", r"\bshare screen\b", r"\bwe are from (?:your )?bank\b"]),
    (18, "Delivery / parcel trap", [r"\bparcel (?:held|stuck|on hold)\b", r"\bcustoms fee\b", r"\bdelivery fee.*pending\b", r"\bupdate address.*delivery\b"]),
    (18, "Suspicious links", [r"https?://\S+", r"\bwww\.\S+"]),
    (16, "Sensitive information request", [r"\b aadhaar\b", r"\bpan card\b", r"\bbank details\b", r"\bcard number\b", r"\bpassword\b"]),
    (12, "Unusual contact channel", [r"\bcontact me on telegram\b", r"\bwhatsapp only\b", r"\bmessage privately\b"]),
]
def analyze_text(text):
    score, findings, categories = 0, [], []
    low = text.lower()
    for points, category, patterns in RULES:
        hits = [pat for pat in patterns if re.search(pat, low)]
        if hits:
            score += points
            categories.append(category)
            findings.append(f"{category}: matched wording that commonly appears in scam attempts.")
    if len(re.findall(r"[!]{2,}", text)) or len(re.findall(r"\b(?:FREE|URGENT|WINNER|ACT NOW)\b", text)):
        score += 5
        findings.append("Uses excessive urgency or promotional emphasis.")
    if not findings:
        findings.append("No selected scam phrases were found. Carefully verify the sender and context.")
    return min(score,100), findings, categories

# -------------------- Contact / payment scanner --------------------
def analyze_contact(value, mode):
    v = (value or "").strip()
    score, findings = 0, []
    if not v:
        return None, ["Enter a value to check."]
    if mode == "Phone number":
        digits = re.sub(r"\D", "", v)
        if not (10 <= len(digits) <= 13):
            findings.append("Number length is unusual; check that it was entered correctly.")
            score += 10
        if re.search(r"(.)\1{6,}", digits):
            findings.append("Contains a long repeated-digit sequence; this may be a placeholder or suspicious pattern.")
            score += 10
        if len(digits) >= 10 and digits[-10] in "012345":
            findings.append("Indian mobile numbers generally do not start with 0–5; verify the number.")
            score += 15
        findings.append("This tool cannot look up the owner, SIM registration, spam reports, or live reputation of a phone number.")
    elif mode == "UPI ID":
        if not re.fullmatch(r"[A-Za-z0-9._-]{2,256}@[A-Za-z0-9.-]{2,64}", v):
            findings.append("Does not match a common UPI ID format.")
            score += 10
        else:
            findings.append("Format resembles a UPI ID, but the ID's owner and trustworthiness are not verified.")
        findings.append("Never enter your UPI PIN to receive money. A PIN is used to authorize a debit.")
    else:
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v):
            findings.append("Email address format appears invalid.")
            score += 10
        else:
            findings.append("Email syntax looks plausible; this does not verify the sender or mailbox.")
        domain = v.rsplit("@",1)[-1].lower()
        if domain in {"gmail.com","outlook.com","yahoo.com","hotmail.com"}:
            findings.append("Uses a public email provider; verify the sender through an independently known channel.")
    return min(score,100), findings

# -------------------- UI --------------------
with st.sidebar:
    st.markdown("## 🛡️ ScamShield Pro")
    st.caption("Choose what you want to check")
    st.markdown("- Website / URL")
    st.markdown("- SMS / WhatsApp / message")
    st.markdown("- Email content")
    st.markdown("- Phone number / UPI ID")
    st.markdown("---")
    st.caption("No scan input is intentionally stored on a server. History below is session-only.")

tabs = st.tabs(["🌐 URL Scanner", "💬 Message Scanner", "✉️ Email Scanner", "📱 Phone & UPI", "🧾 History & Safety"])

with tabs[0]:
    st.subheader("Website and link risk screening")
    st.write("Checks URL structure and common phishing patterns. The app does not open or visit the URL.")
    with st.form("url_form"):
        raw_url = st.text_input("Website address", placeholder="https://example.com")
        do_url = st.form_submit_button("🔎 Analyse website", use_container_width=True)
    if do_url:
        url, error = normalize_url(raw_url)
        if error:
            st.error(error)
        else:
            score, findings = analyze_url(url)
            label, score = result_panel("URL", score, findings)
            intel = optional_safe_browsing(url)
            st.caption(f"Optional Google Safe Browsing status: {intel}")
            save_history("URL", url, score, label)

with tabs[1]:
    st.subheader("SMS, WhatsApp and social-message scam checker")
    st.write("Paste the message text. Remove private details first; do not paste OTPs, passwords, full card numbers or account numbers.")
    with st.form("message_form"):
        msg = st.text_area("Message to analyse", height=180, placeholder="Example: Your bank account will be blocked. Share your OTP immediately...")
        do_msg = st.form_submit_button("🔎 Check message", use_container_width=True)
    if do_msg:
        if len(msg.strip()) < 5:
            st.warning("Paste a longer message to analyse.")
        else:
            score, findings, cats = analyze_text(msg)
            label, score = result_panel("Message", score, findings, "Matched categories: " + (", ".join(cats) if cats else "none selected"))
            save_history("Message", msg, score, label)

with tabs[2]:
    st.subheader("Email phishing content checker")
    st.write("Paste the email subject and body. You can include sender address, but redact personal information.")
    with st.form("email_form"):
        subject = st.text_input("Email subject")
        sender = st.text_input("Sender email (optional)")
        body = st.text_area("Email body", height=180)
        do_email = st.form_submit_button("🔎 Check email", use_container_width=True)
    if do_email:
        content = f"{subject}\n{sender}\n{body}".strip()
        if len(content) < 8:
            st.warning("Enter an email subject or body.")
        else:
            score, findings, cats = analyze_text(content)
            if sender and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", sender.strip()):
                score = min(100, score + 10)
                findings.append("Sender field does not look like a valid email address.")
            label, score = result_panel("Email", score, findings, "Matched categories: " + (", ".join(cats) if cats else "none selected"))
            save_history("Email", content, score, label)

with tabs[3]:
    st.subheader("Phone number, UPI ID and email format checks")
    st.warning("These checks inspect format and warning signs only. They do not identify the owner or check a live fraud/spam database.")
    mode = st.selectbox("What do you want to check?", ["Phone number", "UPI ID", "Email address"])
    with st.form("contact_form"):
        value = st.text_input("Enter value", placeholder="e.g. 9876543210 or name@upi")
        do_contact = st.form_submit_button("🔎 Check details", use_container_width=True)
    if do_contact:
        score, findings = analyze_contact(value, mode)
        if score is None:
            st.warning(findings[0])
        else:
            label, score = result_panel(mode, score, findings)
            save_history(mode, value, score, label)

with tabs[4]:
    st.subheader("Scan history")
    if st.session_state.history:
        df = pd.DataFrame(st.session_state.history)
        st.dataframe(df, use_container_width=True, hide_index=True)
        st.download_button("⬇️ Download history as CSV", df.to_csv(index=False).encode("utf-8"), "scamshield_history.csv", "text/csv")
        if st.button("Clear session history"):
            st.session_state.history = []
            st.rerun()
    else:
        st.info("No scans in this session yet.")
    st.markdown("### What to do if you suspect a scam")
    st.markdown("""
    - **Do not** share OTPs, UPI PINs, passwords, CVV, or screen-sharing access.
    - Do not pay a fee to receive a prize, refund, loan, job, or parcel release without independent verification.
    - Contact your bank using the number on its official app/card/website, not a number in a suspicious message.
    - In India, report cyber financial fraud promptly through **1930** or **https://www.cybercrime.gov.in/**.
    - Preserve screenshots, transaction IDs, phone numbers and messages for an official report.
    """)
    st.markdown("### Important limitations")
    st.markdown("""
    ScamShield Pro uses transparent pattern-based rules, not a trained AI model or a guaranteed fraud database.
    Scammers change tactics; legitimate messages can contain suspicious words, and malicious messages may avoid them.
    A low-risk result never proves that a link, sender, phone number, UPI ID or email is safe.
    """)

st.markdown("---")
st.caption("SCAMSHIELD PRO • Educational screening tool • Built with Python and Streamlit")
