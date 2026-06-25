
import re
import math
import socket
import ssl
import urllib.parse
import ipaddress
from collections import Counter
from datetime import datetime

# ── Optional imports ───────────────────────────────────────────────────────────
try:
    import requests
    from bs4 import BeautifulSoup
    WEB_AVAILABLE = True
except ImportError:
    WEB_AVAILABLE = False

try:
    import whois as whois_lib
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

# CONSTANTS


PHISHING_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure", "security",
    "account", "update", "confirm", "password", "banking", "paypal", "amazon",
    "apple", "microsoft", "google", "facebook", "netflix", "ebay", "wallet",
    "support", "helpdesk", "alert", "urgent", "suspended", "limited", "unusual",
    "authorize", "recover", "unlock", "validate", "authenticate", "credential",
    "billing", "invoice", "payment", "transaction", "refund", "reward"
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "buff.ly",
    "short.link", "rebrand.ly", "cutt.ly", "tiny.cc", "is.gd", "bl.ink",
    "snip.ly", "clk.sh", "shorturl.at", "rb.gy", "qlink.me", "mcaf.ee"
]

SUSPICIOUS_TLDS = [
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
    ".loan", ".work", ".date", ".review", ".win", ".trade", ".online",
    ".site", ".website", ".space", ".fun", ".icu", ".buzz", ".vip"
]

TRUSTED_BRANDS = [
    "paypal", "amazon", "google", "microsoft", "apple", "facebook",
    "netflix", "ebay", "instagram", "twitter", "linkedin", "dropbox",
    "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc",
    "dhl", "fedex", "ups", "usps", "whatsapp", "telegram"
]

# Homograph lookalike map: Unicode → ASCII
HOMOGRAPH_MAP = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ї": "i", "ѕ": "s", "ԁ": "d", "ɡ": "g",
    "ⅼ": "l", "ℐ": "i", "０": "0", "１": "1", "２": "2", "３": "3",
    "４": "4", "５": "5", "６": "6", "７": "7", "８": "8", "９": "9",
}

KNOWN_BLACKLIST = [
    "malware-site.com", "phishing-example.tk", "fake-paypal.com",
    "secure-login-verify.xyz", "account-update-required.ml",
]

SUSPICIOUS_PORTS = [8080, 8443, 8888, 9090, 3000, 4443, 7070, 2082, 2083]

OBFUSCATION_PATTERNS = [
    r"eval\s*\(",
    r"unescape\s*\(",
    r"String\.fromCharCode",
    r"atob\s*\(",
    r"\\x[0-9a-fA-F]{2}",
    r"\\u[0-9a-fA-F]{4}",
    r"document\.write\s*\(",
    r"setTimeout\s*\(\s*['\"]",
    r"setInterval\s*\(\s*['\"]",
]

JS_SUSPICIOUS_PATTERNS = [
    r"window\.location\s*=",
    r"document\.location\s*=",
    r"window\.location\.replace\s*\(",
    r"window\.location\.href\s*=",
    r"history\.pushState",
    r"navigator\.credentials",
    r"keylogger",
    r"onkeypress",
    r"onkeydown",
]

# HELPERS


def normalize_url(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url


def extract_url_parts(url: str) -> dict:
    parsed = urllib.parse.urlparse(url)
    return {
        "scheme":   parsed.scheme,
        "hostname": parsed.hostname or "",
        "port":     parsed.port,
        "path":     parsed.path or "",
        "query":    parsed.query or "",
        "full_url": url,
        "parsed":   parsed,
    }


def _shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _fetch_html(url: str) -> str | None:
    """Fetch page HTML. Returns None on failure."""
    if not WEB_AVAILABLE:
        return None
    try:
        r = requests.get(url, timeout=6, allow_redirects=True,
                         headers={"User-Agent": "Mozilla/5.0"})
        return r.text
    except Exception:
        return None


def _fetch_response(url: str):
    """Return requests.Response or None."""
    if not WEB_AVAILABLE:
        return None
    try:
        return requests.get(url, timeout=6,
                            headers={"User-Agent": "Mozilla/5.0"})
    except Exception:
        return None


# SECTION 1 — URL-BASED RULES  (Rules 1–14)


def check_https(parts: dict) -> tuple[int, str | None]:
    """Rule 1 – No HTTPS."""
    if parts["scheme"] != "https":
        return 20, "Rule 1 | No HTTPS – connection is not encrypted"
    return 0, None


def check_ip_url(parts: dict) -> tuple[int, str | None]:
    """Rule 2 – IP address used instead of domain."""
    try:
        ipaddress.ip_address(parts["hostname"])
        return 35, f"Rule 2 | IP address used as URL ({parts['hostname']}) instead of domain"
    except ValueError:
        return 0, None


def check_url_length(parts: dict) -> tuple[int, str | None]:
    """Rule 3 – Very long URL."""
    length = len(parts["full_url"])
    if length > 100:
        score = min(20, int((length - 100) / 10) * 4)
        return score, f"Rule 3 | Unusually long URL ({length} characters)"
    return 0, None


def check_url_shortener(parts: dict) -> tuple[int, str | None]:
    """Rule 4 – URL shortener detection."""
    hostname = parts["hostname"].lower()
    for s in URL_SHORTENERS:
        if hostname == s or hostname.endswith("." + s):
            return 30, f"Rule 4 | URL shortening service detected ({hostname})"
    return 0, None


def check_suspicious_tld(parts: dict) -> tuple[int, str | None]:
    """Rule 5 – Suspicious TLD."""
    hostname = parts["hostname"].lower()
    for tld in SUSPICIOUS_TLDS:
        if hostname.endswith(tld):
            return 15, f"Rule 5 | Suspicious TLD detected ({tld})"
    return 0, None


def check_phishing_keywords(parts: dict) -> tuple[int, str | None]:
    """Rule 6 – Phishing keywords in URL."""
    full = (parts["hostname"] + parts["path"] + parts["query"]).lower()
    found = [kw for kw in PHISHING_KEYWORDS if kw in full]
    if found:
        score = min(25, len(found) * 8)
        return score, f"Rule 6 | Phishing keywords: {', '.join(found[:5])}"
    return 0, None


def check_typosquatting(parts: dict) -> tuple[int, str | None]:
    """Rule 7 – Typosquatting / brand impersonation."""
    hostname = parts["hostname"].lower()
    # Also catch digit substitution: paypa1, g00gle, amaz0n
    normalized = re.sub(r"[0-9]", lambda m: {"0":"o","1":"l","3":"e","4":"a","5":"s","8":"b"}.get(m.group(),""), hostname)
    for brand in TRUSTED_BRANDS:
        for h in (hostname, normalized):
            if brand in h:
                legit = f"{brand}.com"
                if not h.endswith(legit) and h != legit:
                    return 25, f"Rule 7 | Possible typosquatting of '{brand}' in domain"
    return 0, None


def check_excessive_subdomains(parts: dict) -> tuple[int, str | None]:
    """Rule 8 – Excessive subdomains."""
    hostname = parts["hostname"].lower()
    if hostname.startswith("www."):
        hostname = hostname[4:]
    depth = len(hostname.split(".")) - 2
    if depth >= 2:
        return 15, f"Rule 8 | Excessive subdomains ({depth} extra levels)"
    return 0, None


def check_special_chars(parts: dict) -> tuple[int, str | None]:
    """Rule 9 – Suspicious special characters."""
    full  = parts["full_url"]
    score = 0
    reasons = []
    if "@" in full:
        score += 15
        reasons.append("'@' symbol hides real destination")
    if full.count("-") > 4:
        score += 10
        reasons.append("excessive hyphens")
    if full.count("%") > 3:
        score += 10
        reasons.append("heavy URL encoding")
    if score:
        return min(score, 25), f"Rule 9 | Suspicious characters: {'; '.join(reasons)}"
    return 0, None


def check_random_subdomain(parts: dict) -> tuple[int, str | None]:
    """Rule 10 – Random-looking subdomain."""
    labels = parts["hostname"].lower().split(".")
    if len(labels) < 3:
        return 0, None
    sub = labels[0]
    if len(sub) < 4:
        return 0, None
    if re.fullmatch(r"[0-9a-f]{8,}", sub):
        return 20, f"Rule 10 | Hex-like subdomain: '{sub}'"
    vowels = sum(1 for c in sub if c in "aeiou")
    if vowels / max(len(sub), 1) < 0.15 and len(sub) > 6:
        return 15, f"Rule 10 | Random-looking subdomain: '{sub}'"
    return 0, None


def check_homograph(parts: dict) -> tuple[int, str | None]:
    """Rule 11 – Homograph / Unicode spoofing attack."""
    hostname = parts["hostname"]
    # Check for non-ASCII characters
    try:
        hostname.encode("ascii")
    except UnicodeEncodeError:
        # Has non-ASCII — check if it maps to a trusted brand
        decoded = "".join(HOMOGRAPH_MAP.get(c, c) for c in hostname.lower())
        for brand in TRUSTED_BRANDS:
            if brand in decoded:
                return 35, f"Rule 11 | Homograph attack detected – spoofs '{brand}'"
        return 20, "Rule 11 | Non-ASCII (Unicode) characters in domain"
    # Check punycode xn-- encoding
    if "xn--" in hostname.lower():
        return 25, "Rule 11 | Punycode (xn--) domain – possible homograph attack"
    return 0, None


def check_non_standard_port(parts: dict) -> tuple[int, str | None]:
    """Rule 12 – Non-standard port."""
    port = parts["port"]
    if port is None:
        return 0, None
    if port in SUSPICIOUS_PORTS:
        return 20, f"Rule 12 | Suspicious non-standard port ({port})"
    if port not in (80, 443):
        return 10, f"Rule 12 | Unusual port number ({port})"
    return 0, None


def check_excessive_redirects(parts: dict) -> tuple[int, str | None]:
    """Rule 13 – Excessive HTTP redirects."""
    if not WEB_AVAILABLE:
        return 0, None
    url = parts["full_url"]
    try:
        history = []
        resp = requests.get(url, timeout=6, allow_redirects=True,
                            headers={"User-Agent": "Mozilla/5.0"})
        history = resp.history
        if len(history) >= 4:
            return 25, f"Rule 13 | Excessive redirects detected ({len(history)} hops)"
        if len(history) >= 2:
            return 10, f"Rule 13 | Multiple redirects ({len(history)} hops)"
    except Exception:
        pass
    return 0, None


def check_high_entropy_domain(parts: dict) -> tuple[int, str | None]:
    """Rule 14 – High Shannon entropy in domain (random-looking)."""
    hostname = parts["hostname"].lower()
    # Strip TLD for entropy calc
    labels = hostname.split(".")
    domain_part = labels[-2] if len(labels) >= 2 else hostname
    entropy = _shannon_entropy(domain_part)
    if entropy > 3.8 and len(domain_part) > 8:
        return 20, f"Rule 14 | High-entropy domain name (score {entropy:.2f}) – looks randomly generated"
    return 0, None


# SECTION 2 — DOMAIN / DNS RULES  (Rules 15–21)


def check_domain_age(parts: dict) -> tuple[int, str | None]:
    """Rule 15 – Domain age check."""
    if not WHOIS_AVAILABLE:
        return 0, None
    hostname = parts["hostname"]
    if not hostname:
        return 0, None
    try:
        w = whois_lib.whois(hostname)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation is None:
            return 0, None
        if isinstance(creation, str):
            creation = datetime.strptime(creation, "%Y-%m-%d")
        age_days = (datetime.utcnow() - creation).days
        if age_days < 30:
            return 30, f"Rule 15 | Domain is very new ({age_days} days old)"
        if age_days < 180:
            return 15, f"Rule 15 | Domain recently registered ({age_days} days old)"
        return 0, None
    except Exception:
        return 0, None


def check_domain_reputation(parts: dict) -> tuple[int, str | None]:
    """Rule 16 – Domain reputation via public DNS blocklists (DNSBL)."""
    hostname = parts["hostname"]
    if not hostname:
        return 0, None
    # Query Spamhaus DBL (domain block list)
    dbl_query = f"{hostname}.dbl.spamhaus.org"
    try:
        socket.gethostbyname(dbl_query)
        # If it resolves, domain is listed
        return 35, f"Rule 16 | Domain found on Spamhaus DBL reputation blacklist"
    except socket.gaierror:
        pass
    return 0, None


def check_blacklist(parts: dict) -> tuple[int, str | None]:
    """Rule 17 – Known phishing domain blacklist."""
    hostname = parts["hostname"].lower()
    for bad in KNOWN_BLACKLIST:
        if hostname == bad or hostname.endswith("." + bad):
            return 40, f"Rule 17 | Domain matches known phishing blacklist entry"
    return 0, None


def check_whois_info(parts: dict) -> tuple[int, str | None]:
    """Rule 18 – WHOIS data missing or suspicious."""
    if not WHOIS_AVAILABLE:
        return 0, None
    hostname = parts["hostname"]
    if not hostname:
        return 0, None
    try:
        w = whois_lib.whois(hostname)
        score = 0
        reasons = []
        if not w.registrar:
            score += 10
            reasons.append("no registrar listed")
        if not w.creation_date:
            score += 10
            reasons.append("no creation date")
        if not w.emails:
            score += 5
            reasons.append("no contact email")
        if score:
            return score, f"Rule 18 | Suspicious WHOIS data: {', '.join(reasons)}"
        return 0, None
    except Exception:
        return 10, "Rule 18 | WHOIS lookup failed – domain may be hidden"


def check_dns_records(parts: dict) -> tuple[int, str | None]:
    """Rule 19 – DNS record analysis (missing MX / suspicious NS)."""
    hostname = parts["hostname"]
    if not hostname:
        return 0, None
    score = 0
    reasons = []
    # Check A record
    try:
        socket.gethostbyname(hostname)
    except socket.gaierror:
        score += 20
        reasons.append("no A record – domain does not resolve")
    # Check MX via socket (lightweight, no dnspython needed)
    # We attempt a basic lookup by checking common MX naming patterns
    try:
        socket.gethostbyname("mail." + hostname)
    except socket.gaierror:
        # Not necessarily suspicious on its own, only flag with other issues
        pass
    if score:
        return score, f"Rule 19 | DNS issues: {', '.join(reasons)}"
    return 0, None


def check_fast_flux(parts: dict) -> tuple[int, str | None]:
    """Rule 20 – Fast-flux detection (multiple IPs for same domain)."""
    hostname = parts["hostname"]
    if not hostname:
        return 0, None
    try:
        results = socket.getaddrinfo(hostname, None)
        ips = {r[4][0] for r in results}
        if len(ips) >= 5:
            return 25, f"Rule 20 | Fast-flux suspected – {len(ips)} IPs for one domain"
        if len(ips) >= 3:
            return 10, f"Rule 20 | Multiple IPs for domain ({len(ips)}) – possible fast-flux"
    except Exception:
        pass
    return 0, None


def check_ssl_cert(parts: dict) -> tuple[int, str | None]:
    """Rule 21 – SSL certificate validation."""
    if parts["scheme"] != "https":
        return 0, None
    hostname = parts["hostname"]
    if not hostname:
        return 0, None
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(
            socket.create_connection((hostname, 443), timeout=4),
            server_hostname=hostname
        ) as ssock:
            cert = ssock.getpeercert()
            # Check expiry
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            if exp < datetime.utcnow():
                return 30, "Rule 21 | SSL certificate has EXPIRED"
            return 0, None
    except ssl.SSLCertVerificationError:
        return 25, "Rule 21 | SSL certificate is invalid or self-signed"
    except Exception:
        return 0, None


# SECTION 3 — WEB CONTENT RULES  (Rules 22–32)


def _get_soup(parts: dict):
    """Fetch and parse HTML into BeautifulSoup. Returns (soup, html) or (None, None)."""
    if not WEB_AVAILABLE:
        return None, None
    html = _fetch_html(parts["full_url"])
    if not html:
        return None, None
    try:
        from bs4 import BeautifulSoup
        return BeautifulSoup(html, "html.parser"), html
    except Exception:
        return None, None


def check_password_input(parts: dict) -> tuple[int, str | None]:
    """Rule 22 – Password input field in page."""
    soup, _ = _get_soup(parts)
    if soup is None:
        return 0, None
    inputs = soup.find_all("input", {"type": "password"})
    if inputs:
        return 20, f"Rule 22 | Password input field(s) detected ({len(inputs)} found)"
    return 0, None


def check_login_form(parts: dict) -> tuple[int, str | None]:
    """Rule 23 – Login / authentication form."""
    soup, _ = _get_soup(parts)
    if soup is None:
        return 0, None
    forms = soup.find_all("form")
    for form in forms:
        text = form.get_text().lower()
        action = (form.get("action") or "").lower()
        keywords = ["login", "signin", "sign in", "username", "email", "password"]
        if any(kw in text or kw in action for kw in keywords):
            return 20, "Rule 23 | Login / authentication form detected on page"
    return 0, None


def check_external_form_action(parts: dict) -> tuple[int, str | None]:
    """Rule 24 – Form action sends data to external domain."""
    soup, _ = _get_soup(parts)
    if soup is None:
        return 0, None
    hostname = parts["hostname"].lower()
    for form in soup.find_all("form"):
        action = form.get("action", "")
        if action.startswith("http"):
            action_host = urllib.parse.urlparse(action).hostname or ""
            if action_host and action_host != hostname:
                return 35, f"Rule 24 | Form submits data to external domain: {action_host}"
    return 0, None


def check_hidden_inputs(parts: dict) -> tuple[int, str | None]:
    """Rule 25 – Suspicious hidden input fields."""
    soup, _ = _get_soup(parts)
    if soup is None:
        return 0, None
    hidden = soup.find_all("input", {"type": "hidden"})
    suspicious_names = ["redirect", "return_url", "next", "target", "goto",
                        "forward", "destination", "token", "csrf", "session"]
    flagged = [h for h in hidden if any(
        n in (h.get("name") or "").lower() for n in suspicious_names)]
    if len(hidden) > 5:
        return 15, f"Rule 25 | Excessive hidden inputs ({len(hidden)} fields)"
    if flagged:
        return 10, f"Rule 25 | Suspicious hidden fields: {[h.get('name') for h in flagged[:3]]}"
    return 0, None


def check_suspicious_javascript(parts: dict) -> tuple[int, str | None]:
    """Rule 26 – Suspicious JavaScript behaviour."""
    _, html = _get_soup(parts)
    if html is None:
        return 0, None
    found = []
    for pattern in JS_SUSPICIOUS_PATTERNS:
        if re.search(pattern, html):
            found.append(pattern.split(r"\s")[0].replace("\\", ""))
    if found:
        score = min(25, len(found) * 8)
        return score, f"Rule 26 | Suspicious JS patterns: {', '.join(found[:3])}"
    return 0, None


def check_iframe_abuse(parts: dict) -> tuple[int, str | None]:
    """Rule 27 – Suspicious iframe usage."""
    soup, _ = _get_soup(parts)
    if soup is None:
        return 0, None
    iframes = soup.find_all("iframe")
    hidden_iframes = [
        f for f in iframes
        if f.get("style") and ("display:none" in f.get("style", "").replace(" ", "")
                               or "visibility:hidden" in f.get("style", "").replace(" ", ""))
    ]
    if hidden_iframes:
        return 25, f"Rule 27 | Hidden iframes detected ({len(hidden_iframes)})"
    if len(iframes) > 3:
        return 10, f"Rule 27 | Excessive iframes on page ({len(iframes)})"
    return 0, None


def check_popup_credential(parts: dict) -> tuple[int, str | None]:
    """Rule 28 – Popup credential request."""
    _, html = _get_soup(parts)
    if html is None:
        return 0, None
    popup_patterns = [
        r"window\.open\s*\(",
        r"prompt\s*\(\s*['\"].*password",
        r"confirm\s*\(\s*['\"].*login",
        r"showModalDialog",
        r"dialog\.showModal",
    ]
    found = [p for p in popup_patterns if re.search(p, html, re.IGNORECASE)]
    if found:
        return 20, f"Rule 28 | Popup credential request patterns detected ({len(found)})"
    return 0, None


def check_fake_brand_reference(parts: dict) -> tuple[int, str | None]:
    """Rule 29 – Fake brand reference in page content."""
    soup, _ = _get_soup(parts)
    if soup is None:
        return 0, None
    hostname = parts["hostname"].lower()
    page_text = soup.get_text().lower()
    title_tag = soup.find("title")
    title = title_tag.get_text().lower() if title_tag else ""

    for brand in TRUSTED_BRANDS:
        # Brand mentioned in content but NOT in the actual domain
        if brand in page_text or brand in title:
            if brand not in hostname:
                return 25, f"Rule 29 | Page references brand '{brand}' but domain doesn't match"
    return 0, None


def check_favicon_mismatch(parts: dict) -> tuple[int, str | None]:
    """Rule 30 – Favicon loaded from external / suspicious domain."""
    soup, _ = _get_soup(parts)
    if soup is None:
        return 0, None
    hostname = parts["hostname"].lower()
    icons = soup.find_all("link", rel=lambda r: r and "icon" in " ".join(r).lower())
    for icon in icons:
        href = icon.get("href", "")
        if href.startswith("http"):
            icon_host = urllib.parse.urlparse(href).hostname or ""
            if icon_host and icon_host != hostname and icon_host not in TRUSTED_BRANDS:
                return 15, f"Rule 30 | Favicon loaded from external domain: {icon_host}"
    return 0, None


def check_external_resources(parts: dict) -> tuple[int, str | None]:
    """Rule 31 – Suspicious external JS / CSS resources."""
    soup, _ = _get_soup(parts)
    if soup is None:
        return 0, None
    hostname = parts["hostname"].lower()
    external = []
    cdn_whitelist = ["jquery.com", "cloudflare.com", "bootstrapcdn.com",
                     "googleapis.com", "gstatic.com", "jsdelivr.net", "unpkg.com"]

    for tag in soup.find_all(["script", "link"]):
        src = tag.get("src") or tag.get("href") or ""
        if src.startswith("http"):
            host = urllib.parse.urlparse(src).hostname or ""
            if host and host != hostname:
                if not any(host.endswith(cdn) for cdn in cdn_whitelist):
                    external.append(host)

    unique_external = list(set(external))
    if len(unique_external) >= 5:
        return 20, f"Rule 31 | Many external resources from suspicious hosts ({len(unique_external)})"
    if unique_external:
        return 5, f"Rule 31 | External resources from: {', '.join(unique_external[:3])}"
    return 0, None


def check_obfuscated_js(parts: dict) -> tuple[int, str | None]:
    """Rule 32 – Obfuscated JavaScript detection."""
    _, html = _get_soup(parts)
    if html is None:
        return 0, None
    found = []
    for pattern in OBFUSCATION_PATTERNS:
        if re.search(pattern, html):
            found.append(pattern.split(r"\s")[0].replace("\\", ""))
    if found:
        score = min(30, len(found) * 8)
        return score, f"Rule 32 | Obfuscated JavaScript detected: {', '.join(found[:3])}"
    return 0, None


# ══════════════════════════════════════════════════════════════════════════════
# MAIN DETECTOR
# ══════════════════════════════════════════════════════════════════════════════

class PhishingDetector:
    """
    Runs all 32 detection rules across three categories:
      - URL-based      (Rules 1–14)
      - Domain / DNS   (Rules 15–21)
      - Web Content    (Rules 22–32)
    """

    URL_CHECKS = [
        check_https,
        check_ip_url,
        check_url_length,
        check_url_shortener,
        check_suspicious_tld,
        check_phishing_keywords,
        check_typosquatting,
        check_excessive_subdomains,
        check_special_chars,
        check_random_subdomain,
        check_homograph,
        check_non_standard_port,
        check_excessive_redirects,
        check_high_entropy_domain,
    ]

    DOMAIN_CHECKS = [
        check_domain_age,
        check_domain_reputation,
        check_blacklist,
        check_whois_info,
        check_dns_records,
        check_fast_flux,
        check_ssl_cert,
    ]

    CONTENT_CHECKS = [
        check_password_input,
        check_login_form,
        check_external_form_action,
        check_hidden_inputs,
        check_suspicious_javascript,
        check_iframe_abuse,
        check_popup_credential,
        check_fake_brand_reference,
        check_favicon_mismatch,
        check_external_resources,
        check_obfuscated_js,
    ]

    def analyze(self, raw_url: str, deep: bool = True) -> dict:
        """
        Analyze a URL.
        deep=True  → runs all 32 rules (fetches page, WHOIS, DNS).
        deep=False → runs URL-only rules (Rules 1–14), fast & offline.
        """
        url   = normalize_url(raw_url)
        parts = extract_url_parts(url)

        flags:  list[str] = []
        total_score = 0

        all_checks = self.URL_CHECKS
        if deep:
            all_checks = self.URL_CHECKS + self.DOMAIN_CHECKS + self.CONTENT_CHECKS

        for check_fn in all_checks:
            try:
                score, reason = check_fn(parts)
            except Exception:
                continue
            if score > 0 and reason:
                total_score += score
                flags.append(reason)

        final_score = min(100, total_score)

        if final_score <= 30:
            classification = "SAFE"
        elif final_score <= 70:
            classification = "SUSPICIOUS"
        else:
            classification = "PHISHING"

        return {
            "url":            url,
            "score":          final_score,
            "classification": classification,
            "flags":          flags,
            "rules_run":      len(all_checks),
        }
