import json
import re
import urllib.request
from datetime import datetime, timezone
from email import message_from_string
from email.utils import parseaddr, parsedate_to_datetime
from functools import lru_cache

from domain_check import FREE_EMAIL, check_domains

# Domain endings that use two parts, like example.co.uk
TWO_PART_ENDINGS = {"co.uk", "org.uk", "com.au", "co.nz", "co.za", "com.br", "co.jp", "gc.ca"}


def main_domain(domain):
    """mail.adamson-associate.com -> adamson-associate.com"""
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_ENDINGS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def domain_of(address):
    """'Adamson <jobs@adamson-associate.com>' -> ('Adamson', 'adamson-associate.com')"""
    name, addr = parseaddr(address or "")
    domain = addr.split("@")[-1].lower() if "@" in addr else ""
    return name, domain


def edit_distance(a, b):
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        new_row = [i]
        for j, cb in enumerate(b, 1):
            new_row.append(min(row[j] + 1, new_row[j - 1] + 1, row[j - 1] + (ca != cb)))
        row = new_row
    return row[-1]


def looks_like_company_name(display_name, domain):
    """Is the domain almost the company name, but not exactly?
    'Adamson Associates Architects' + 'adamson-associate.com' -> True (one letter missing)."""
    words = re.findall(r"[a-z0-9]+", display_name.lower())
    label = re.sub(r"[^a-z0-9]", "", main_domain(domain).split(".")[0])
    if len(label) < 5:
        return False
    # The name's first word, first two words, first three words ... joined together
    candidates = ["".join(words[:n]) for n in range(1, len(words) + 1)]
    distances = [edit_distance(label, c) for c in candidates]
    if not distances or 0 in distances:
        return False          # exact match: the domain really is the company name
    return min(distances) in (1, 2)


@lru_cache(maxsize=256)
def domain_created(domain):
    """Ask the public domain registry (RDAP) when the domain was created. None if unknown."""
    try:
        request = urllib.request.Request(f"https://rdap.org/domain/{domain}",
                                         headers={"Accept": "application/rdap+json"})
        with urllib.request.urlopen(request, timeout=6) as response:
            data = json.load(response)
        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                return datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
    except Exception:
        return None
    return None


def check_header(header_text):
    """Check a raw email header (Gmail: Show original). Returns (findings, details)."""
    findings = []
    message = message_from_string(header_text.strip() + "\n\n")

    from_name, from_domain = domain_of(message.get("From"))
    _, reply_domain = domain_of(message.get("Reply-To"))
    _, return_domain = domain_of(message.get("Return-Path"))

    # The first Authentication-Results line is written by the receiving server (for Gmail: mx.google.com)
    auth = (message.get_all("Authentication-Results") or [""])[0].lower()
    spf = re.search(r"\bspf=(\w+)", auth)
    dkim = re.search(r"\bdkim=(\w+)", auth)
    dmarc = re.search(r"\bdmarc=(\w+)", auth)
    policy = re.search(r"\bp=(\w+)", auth)
    spf, dkim, dmarc = (m.group(1) if m else "not found" for m in (spf, dkim, dmarc))
    policy = policy.group(1) if policy else "not found"

    details = {"From": message.get("From", "not found"), "Reply-To": message.get("Reply-To", "none"),
               "SPF": spf, "DKIM": dkim, "DMARC": dmarc, "DMARC policy": policy,
               "Domain age": "unknown"}

    if not from_domain:
        findings.append(("YELLOW", "Header: no sender address found. Did you paste the whole header?"))
        return findings, details

    # 1. Did the sender's own domain vouch for this email?
    if dmarc == "fail":
        findings.append(("RED", f"Header: DMARC failed. The sender address {from_domain} is probably forged."))
    if spf in ("fail", "softfail"):
        findings.append(("YELLOW", f"Header: SPF {spf}. The sending server is not allowed to send for {from_domain}."))
    if dkim in ("fail", "none"):
        findings.append(("YELLOW", f"Header: DKIM {dkim}. The email has no valid signature from {from_domain}."))
    if dmarc == "pass" and policy == "none" and from_domain not in FREE_EMAIL:
        findings.append(("INFO", f"Header: DMARC passed, but {from_domain} uses p=none. "
                                 "A pass only proves the email came from that domain, not that the company is real."))

    # 2. Replies go somewhere else
    if reply_domain and main_domain(reply_domain) != main_domain(from_domain):
        level = "RED" if reply_domain in FREE_EMAIL else "YELLOW"
        findings.append((level, f"Header: replies go to {reply_domain}, not to the sender {from_domain}."))

    # 3. A company name, but a free email address
    if from_domain in FREE_EMAIL and len(from_name.split()) >= 2 and re.search(
            r"(inc|ltd|corp|llc|associates|group|company|hr|recruit|team|bank|agency|canada)", from_name.lower()):
        findings.append(("RED", f"Header: '{from_name}' writes from a free {from_domain} address, not a company one."))

    # 4. Domain almost matches the company name, like adamson-associate.com for 'Adamson Associates'
    if from_name and looks_like_company_name(from_name, from_domain):
        findings.append(("RED", f"Header: {from_domain} is a near copy of the name '{from_name}'. "
                                "Check the company's real website address."))

    # 5. Look-alike of a known brand (amaz0n.ca, cra-arc-gc.ca ...)
    for level, text in check_domains(f"sender@{from_domain}"):
        if level == "RED":
            findings.append(("RED", f"Header sender: {text}"))

    # 6. How old is the domain?
    #    (counted on the day the email was sent, not today)
    if from_domain not in FREE_EMAIL:
        site = main_domain(from_domain)
        created = domain_created(site)
        try:
            sent = parsedate_to_datetime(message.get("Date"))
        except Exception:
            sent = datetime.now(timezone.utc)
        if created is None:
            findings.append(("INFO", f"Header: could not look up when {site} was created."))
        else:
            age = (sent - created).days
            details["Domain age"] = f"{age} days when the email was sent (created {created.date()})"
            if age < 30:
                findings.append(("RED", f"Header: {site} was only {age} days old when this email was sent "
                                        f"(created {created.date()})."))
            elif age < 180:
                findings.append(("YELLOW", f"Header: {site} was new when this email was sent ({age} days old)."))

    return findings, details
