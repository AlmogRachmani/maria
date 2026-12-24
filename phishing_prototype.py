from urllib.parse import urlparse
from difflib import SequenceMatcher
import ipaddress

LEGIT_DOMAINS = {
    "paypal.com", "google.com", "apple.com", "microsoft.com", "facebook.com",
    "instagram.com", "amazon.com", "netflix.com", "whatsapp.com",
    "leumi.co.il", "bankhapoalim.co.il", "discountbank.co.il", "gov.il",
}

BRANDS = ["paypal", "google", "apple", "microsoft", "facebook", "instagram",
          "amazon", "netflix", "whatsapp", "leumi", "hapoalim", "discount"]

SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "cutt.ly"}
SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "click", "live"}
SUSPICIOUS_WORDS = ["login", "verify", "account", "update", "secure", "bank",
                    "confirm", "password", "signin", "wallet"]
MULTI_PART_SUFFIXES = {"co.il", "org.il", "ac.il", "gov.il", "co.uk", "com.au"}

LOOKALIKE_CHARS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a",
                                 "5": "s", "7": "t", "@": "a", "$": "s"})


def get_registered_domain(host):
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:]), parts[-3]
    if len(parts) >= 2:
        return ".".join(parts[-2:]), parts[-2]
    return host, host


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def analyze_url(url):
    score = 0
    reasons = []

    if "://" not in url:
        url = "http://" + url
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    full = url.lower()

    if "@" in parsed.netloc:
        score += 30
        reasons.append(f"'@' trick - really goes to {host}")

    if is_ip(host):
        score += 30
        reasons.append("IP address instead of a domain")
        registered, name = host, host
    else:
        registered, name = get_registered_domain(host)

    if "xn--" in host or not host.isascii():
        score += 30
        reasons.append("Punycode / look-alike letters")

    if registered in SHORTENERS:
        score += 20
        reasons.append("Shortened link hides the destination")

    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        score += 15
        reasons.append(f"Suspicious ending .{tld}")

    if registered not in LEGIT_DOMAINS and not is_ip(host):
        normalized = name.translate(LOOKALIKE_CHARS)
        for brand in BRANDS:
            similarity = SequenceMatcher(None, normalized, brand).ratio()
            if name != brand and (normalized == brand or similarity >= 0.8):
                score += 50
                reasons.append(f"Imitates {brand}")
                break
            if brand in full.replace(registered, ""):
                score += 30
                reasons.append(f"Uses the name {brand}, real domain is {registered}")
                break

    if parsed.scheme != "https":
        score += 10
        reasons.append("No HTTPS")

    found = [w for w in SUSPICIOUS_WORDS if w in full]
    if found and registered not in LEGIT_DOMAINS:
        score += min(5 * len(found), 15)
        reasons.append("Suspicious words: " + ", ".join(found))

    if host.count(".") >= 4:
        score += 10
        reasons.append("Too many subdomains")
    if registered.count("-") >= 2 and "xn--" not in registered:
        score += 10
        reasons.append("Many hyphens in the domain")
    if len(url) > 75:
        score += 5
        reasons.append("Very long URL")

    score = min(score, 100)
    if score < 30:
        verdict = "SAFE"
    elif score < 60:
        verdict = "SUSPICIOUS"
    else:
        verdict = "DANGEROUS"

    return score, verdict, reasons


def print_result(url):
    score, verdict, reasons = analyze_url(url)
    print(f"\n{url}")
    print(f"  {verdict} ({score}/100)")
    for reason in reasons:
        print(f"  - {reason}")


if __name__ == "__main__":
    examples = [
        "https://www.google.com/search?q=python",
        "https://www.paypal.com/myaccount",
        "http://paypa1.com/login",
        "https://paypal.com.secure-login.xyz/verify-account",
        "http://google.com@evil-site.top/login",
        "http://185.23.44.1/bank/update",
        "https://bit.ly/3xYz12",
        "https://xn--pple-43d.com",
    ]

    print("Phishing URL Detector")
    for url in examples:
        print_result(url)

    while True:
        url = input("\nURL to check (Enter to quit): ").strip()
        if not url:
            break
        print_result(url)
