import re

# Real websites of organizations that scammers often copy
OFFICIAL_DOMAINS = [
    "canada.ca", "gc.ca",
    "canadapost-postescanada.ca", "canadapost.ca",
    "interac.ca",
    "td.com", "rbc.com", "rbcroyalbank.com", "cibc.com", "scotiabank.com", "bmo.com",
    "paypal.com", "amazon.ca", "amazon.com",
    "microsoft.com", "live.com", "apple.com", "google.com",
    "linkedin.com", "indeed.com", "netflix.com",
]

# Brand names that should only appear in their own real websites
BRANDS = ["paypal", "amazon", "interac", "canadapost", "scotiabank",
          "netflix", "microsoft", "linkedin", "rbcroyalbank", "cibc"]

# Short-link services hide the real address
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly", "is.gd", "ow.ly"]

# Free email services (a real company uses its own domain)
FREE_EMAIL = ["gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "yahoo.ca",
              "icloud.com", "aol.com", "proton.me", "protonmail.com", "gmx.com"]

# Numbers and letter pairs that scammers use to fake letters
LOOKALIKES = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"),
              ("4", "a"), ("5", "s"), ("7", "t")]


def is_official(domain):
    return any(domain == d or domain.endswith("." + d) for d in OFFICIAL_DOMAINS)


def edit_distance(a, b):
    # How many letters you must change to turn a into b
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        new_row = [i]
        for j, cb in enumerate(b, 1):
            new_row.append(min(row[j] + 1, new_row[j - 1] + 1, row[j - 1] + (ca != cb)))
        row = new_row
    return row[-1]


def check_domains(text):
    text = text.lower()
    findings = []

    # 1. Find every web address and email address in the text
    link_domains = re.findall(r"https?://([^/\s\"'<>?#]+)", text)
    email_domains = re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", text)

    for domain in set(link_domains + email_domains):
        domain = domain.split(":")[0].removeprefix("www.")

        if is_official(domain):
            continue

        # 2. A link to a bare number address, like http://192.168.1.5
        if re.fullmatch(r"[\d.]+", domain):
            findings.append(("RED", f"Link goes to a number address, not a website name: {domain}"))
            continue

        # 3. Short links
        if domain in SHORTENERS:
            findings.append(("YELLOW", f"Short link hides the real address: {domain}"))
            continue

        # 4. Free email address
        if domain in FREE_EMAIL and domain in email_domains:
            findings.append(("YELLOW", f"Uses a free email address, not a company one: {domain}"))
            continue

        # 5. Pretends to be a Government of Canada site, like cra-arc-gc.ca
        if "gc-ca" in domain or "canada-ca" in domain or "gc.ca" in domain:
            findings.append(("RED", f"Pretends to be a Government of Canada website: {domain}"))
            continue

        # 6. Swapped letters, like amaz0n.ca or arnazon.com
        fixed = domain
        for fake, real in LOOKALIKES:
            fixed = fixed.replace(fake, real)
        if fixed != domain and is_official(fixed):
            findings.append(("RED", f"Fake look-alike of {fixed}: {domain}"))
            continue

        # 7. One letter off, like amazom.ca
        name = domain.split(".")[0]
        close = [d for d in OFFICIAL_DOMAINS
                 if len(d.split(".")[0]) >= 5 and edit_distance(name, d.split(".")[0]) == 1]
        if close:
            findings.append(("RED", f"Looks almost like {close[0]}: {domain}"))
            continue

        # 8. Uses a brand name, but is not the brand's real website
        brand = next((b for b in BRANDS if b in domain), None)
        if brand:
            findings.append(("RED", f"Uses the name '{brand}' but is not its real website: {domain}"))

    return findings
