"""Shared certificate evidence for the overview and module filters."""
from collections import Counter, defaultdict
from datetime import date, datetime
from html import escape
import re
from urllib.parse import urlencode

# Date of the committed December CMVP capture. Update this with the next snapshot.
SNAPSHOT = date(2026, 12, 3)
SNAPSHOT_LABEL = f"{SNAPSHOT:%B} {SNAPSHOT.day}, {SNAPSHOT.year}"
STATUS = {
    "current": "Active and unexpired",
    "past": "Still marked Active after expiration",
    "uncertain": "Active, expiration date missing",
    "nonactive": "Historical, revoked, or other status",
}
TYPES = ("Software", "HSM", "TPM", "Chip / secure element", "Firmware",
         "Software hybrid", "Firmware hybrid", "Unclassified")
CNSA = {
    "aes256": "AES-256",
    "sha2": "SHA-384 or SHA-512",
    "kem1024": "ML-KEM-1024",
    "dsa87": "ML-DSA-87 signing",
    "lms": "LMS signing",
    "xmss": "XMSS signing",
    "sha3": "SHA3-384 or SHA3-512",
}
ALGORITHMS = {
    "classical": "Classical public-key", "pqc": "Any post-quantum",
    "both": "Classical and post-quantum", "mlkem": "ML-KEM",
    "mldsa": "ML-DSA", "missing": "Approved list missing", **CNSA,
}
NSA = "https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf#page=3"


def normalize(value):
    return re.sub(r"\s*-\s*", "-", re.sub(r"[‐‑–]", "-", value.upper()))


def expiration(value):
    for pattern in ("%m/%d/%Y", "%Y-%m-%d", "%B %d, %Y", "%b %d, %Y"):
        try:
            return datetime.strptime(value or "", pattern).date()
        except ValueError:
            continue
    return None


def module_type(cert):
    typ = cert.get("moduleType")
    name = cert.get("moduleName") or ""
    description = cert.get("description") or ""
    # Product names and an explicit identification of the module carry more weight
    # than a passing reference to external hardware in a certificate description.
    def identifies(pattern):
        return bool(re.search(pattern, name, re.I) or re.search(
            r"\b(?:is|are) (?:an? |the )(?:[\w,-]+ ){0,5}" + pattern,
            description, re.I
        ))
    if re.search(r"\b(?:TPM|trusted platform module)\b", name, re.I):
        return "TPM"
    if typ in ("Software", "Firmware"):
        return typ
    if identifies(r"\b(?:TPM|trusted platform module)\b"):
        return "TPM"
    if identifies(r"\b(?:HSMs?|hardware security modules?|Luna|nShield|payShield)\b"):
        return "HSM"
    if (re.search(r"\b(?:single[ -]?chip|secure element|smart card|system[ -]on[ -]chip|SoC)\b",
                  name + " " + (cert.get("embodiment") or ""), re.I)
            or re.search(r"\b(?:is|are) (?:an? |the )?(?:single-chip|secure element|smart card)\b",
                         description, re.I)):
        return "Chip / secure element"
    return {"Software-hybrid": "Software hybrid", "Firmware-hybrid": "Firmware hybrid"}.get(
        typ, "Unclassified"
    )


def policy_rows(policy):
    for table in policy.get("tables") or []:
        for row in table.get("rows") or []:
            yield [normalize(cell) for cell in row if isinstance(cell, str)]


def evidence(raw):
    cert = raw["certificate"]
    entries = [(normalize(item["name"]), str(item.get("acvpCert") or "").upper())
               for item in cert.get("approvedAlgorithms") or [] if item.get("name")]
    names = {name for name, _ in entries}
    flags = set()
    if not names:
        flags.add("missing")
    if any(re.match(r"(?:DETERMINISTIC )?(?:RSA|ECDSA|EDDSA|DSA|KAS-(?:ECC|FFC|IFC)|KTS-IFC)\b", n)
           for n in names):
        flags.add("classical")
    if any(re.match(r"(?:ML-DSA|ML-KEM|SLH-DSA|LMS|XMSS|HSS)\b", n) for n in names):
        flags.add("pqc")
    if {"classical", "pqc"} <= flags:
        flags.add("both")
    for flag, prefix in (("mlkem", "ML-KEM"), ("mldsa", "ML-DSA")):
        if any(re.match(prefix + r"\b", n) for n in names):
            flags.add(flag)
    for flag, pattern in {
        "sha2": r"SHA(?:2)?-(?:384|512)\b",
        "sha3": r"SHA3-(?:384|512)\b",
        "aes256": r"AES(?:-[A-Z]+)?[ -]256\b",
        "lms": r"LMS SIGGEN\b",
        "xmss": r"XMSS SIGGEN\b",
    }.items():
        if any(re.match(pattern, name) for name in names):
            flags.add(flag)

    rows = list(policy_rows(raw.get("securityPolicy") or {}))
    approved = {(name, identifier) for name, identifier in entries if identifier}
    for row in rows:
        if (len(row) >= 3 and (row[0], row[1]) in approved
                and re.fullmatch(r"AES-(?:CBC|CCM|CFB|CTR|ECB|GCM|GCM-SIV|OFB|XTS)", row[0])
                and any(re.search(r"KEY (?:LENGTHS?|SIZES?)\s*[:-]\s*(?:\d+\s*[,/]\s*)*256\b", cell)
                        for cell in row[2:])):
            flags.add("aes256")
            break

    params = set()
    for flag, family, sizes, operation, required in (
        ("dsa87", "ML-DSA", "44|65|87", r"SIGGEN\b", "ML-DSA-87"),
        ("kem1024", "ML-KEM", "512|768|1024", r"ENCAP(?:DECAP)?\b|DECAP\b", "ML-KEM-1024"),
    ):
        approved_ids = {identifier for name, identifier in entries if identifier and name.startswith(family)}
        if not approved_ids and not any(n.startswith(family) for n in names):
            continue
        operation_ids = {identifier for name, identifier in entries if identifier and
                         re.match(family + r"(?:-\d+)?\s+(?:" + operation + ")", name)}
        pattern = rf"\b{family}-(?:{sizes})\b"
        params.update(match for name in names for match in re.findall(pattern, name))
        if any(re.match(re.escape(required) + r"\s+(?:" + operation + ")", n) for n in names):
            flags.add(flag)
        for row in rows:
            # Algorithm-detail tables put the operation and its CAVP ID in adjacent
            # columns. Approved-service tables cite them together in one cell.
            detailed = len(row) >= 3 and (row[0], row[1]) in approved and row[0].startswith(family)
            if not detailed and not any(re.search(rf"\b{family}(?:-\d+)?\s+\w+\s*:\s*\(({re.escape(i)})\)", cell)
                       for i in approved_ids for cell in row):
                continue
            found = {match for cell in row for match in re.findall(pattern, cell)}
            params.update(found)
            approved_operation = (detailed and row[1] in operation_ids and
                                  re.match(family + r"(?:-\d+)?\s+(?:" + operation + ")", row[0]))
            if required in found and (approved_operation or any(
                re.search(rf"\b{family}(?:-\d+)?\s+(?:{operation})\s*:\s*\({re.escape(i)}\)", cell)
                for i in operation_ids for cell in row
            )):
                flags.add(flag)

    end = expiration(cert.get("sunsetDate"))
    if cert.get("status") != "Active":
        status = "nonactive"
    elif end is None:
        status = "uncertain"
    else:
        status = "past" if end <= SNAPSHOT else "current"
    return {"type": module_type(cert), "status": status, "flags": flags, "params": sorted(params),
            "expiration": end.isoformat() if end else "", "cmvp": cert.get("status") or "Unknown"}


def percent(count, total):
    return 100 * count / total if total else 0


def bar(label, count, total, color="classical", **filters):
    share = percent(count, total)
    link = "modules/index.html?" + escape(urlencode(filters), quote=True)
    return (
        f"<div class='validation-bar'><a href='{link}'>{escape(label)}</a>"
        f"<span class='validation-track' aria-hidden='true'>"
        f"<span class='{color}' style='width:{share:.4f}%'></span></span>"
        f"<strong>{share:.1f}%</strong><a class='validation-count' href='{link}'"
        f" aria-label='{escape(label)}, {count:,} of {total:,}'>{count:,} / {total:,}</a></div>"
    )


def render(records, entries):
    statuses = Counter(entry["status"] for entry in entries.values())
    active = [entry for entry in entries.values() if entry["status"] == "current"]
    algorithms = Counter(flag for entry in active for flag in entry["flags"])
    years = defaultdict(Counter)
    for record in records:
        latest = record["last_validation"]
        if latest:
            cohort = years[latest[0]]
            cohort["total"] += 1
            cohort.update(entries[record["cert"]]["flags"])

    total = len(records)
    status_bars = "".join(bar(label, statuses[key], total,
                              "classical" if key == "current" else "attention", status=key)
                          for key, label in STATUS.items())
    algorithm_bars = "".join(bar(ALGORITHMS[key], algorithms[key], len(active), color,
                                 status="current", algo=key)
                             for key, color in (("classical", "classical"), ("pqc", "quantum"),
                                                ("both", "quantum"), ("missing", "neutral")))
    timeline = "".join(
        f"<div class='validation-year'><h4>{year}</h4><div>"
        + "".join(bar(ALGORITHMS[key], counts[key], counts["total"], color, year=year, algo=key)
                  for key, color in (("classical", "classical"), ("mlkem", "quantum"), ("mldsa", "quantum")))
        + "</div></div>"
        for year, counts in sorted(years.items())
    )
    rows = []
    for key, label in CNSA.items():
        cells = []
        for typ in (None, "Software", "HSM", "Chip / secure element", "TPM"):
            group = [entry for entry in active if typ is None or entry["type"] == typ]
            count = sum(key in entry["flags"] for entry in group)
            query = {"status": "current", "algo": key}
            if typ:
                query["kind"] = typ
            link = "modules/index.html?" + escape(urlencode(query), quote=True)
            cells.append(f"<td><a href='{link}'>{count:,} / {len(group):,}</a></td>")
        rows.append(f"<tr><th scope='row'>{label}</th>{''.join(cells)}</tr>")

    return (
        "<section aria-labelledby='validation-charts'><h2 id='validation-charts'>"
        "What can you actually use?</h2>"
        f"<p class='muted'>{total:,} certificate records · {SNAPSHOT_LABEL} snapshot. "
        "Click a count to see the certificates behind it.</p>"
        "<div class='validation-panel'><h3>How many certificates were still current?</h3>"
        f"{status_bars}<p class='muted'>CMVP calls the scheduled end of a validation its sunset date. "
        "We count a certificate as current when CMVP listed it as Active and that date was still ahead "
        f"on {SNAPSHOT_LABEL}. If an Active record already showed a past date, check the live CMVP entry "
        "before relying on it.</p></div>"
        "<div class='validation-panel'><h3>What do current certificates cover?</h3>"
        f"{algorithm_bars}<p class='muted'>These are approved algorithm entries on current CMVP certificates. "
        "Classical means public-key algorithms such as RSA, ECDSA and ECDH. Post-quantum includes "
        "ML-KEM, ML-DSA, SLH-DSA and stateful hash-based signatures. A certificate can appear in both groups. "
        "Check the Security Policy for the approved operation, configuration and module version.</p></div>"
        "<div class='validation-panel'><h3>When did ML-KEM and ML-DSA show up?</h3>"
        f"{timeline}<p class='muted'>We group certificates by the year of their latest recorded CMVP "
        "validation or update. That includes historical certificates. We use the "
        f"approved algorithms we captured on {SNAPSHOT_LABEL}. CMVP does not tell us when each algorithm was "
        "added. The same certificate can show up in all three bars.</p></div>"
        "<div class='validation-panel'><h3>CNSA 2.0 in the public record</h3>"
        "<p>For key establishment and signing, the parameter set matters. A certificate that just says ML-KEM "
        "or ML-DSA doesn’t answer whether you can use ML-KEM-1024 or sign with ML-DSA-87.</p>"
        "<div class='tw'><table><thead><tr><th scope='col'>Algorithm evidence</th>"
        "<th scope='col'>All current</th><th scope='col'>Software</th><th scope='col'>HSM</th>"
        "<th scope='col'>Chip / SE</th><th scope='col'>TPM</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
        "<p class='muted'>Each cell shows how many current certificates list the algorithm, out of all current "
        "certificates of that type. We count exact parameters when the certificate or a matching "
        "approved Security Policy operation supplies them. Missing detail can leave a working implementation "
        "out of these counts. An algorithm match is one piece of the evidence you need for a CNSA 2.0 deployment. "
        "LMS and XMSS apply to software and firmware signing. SHA3-384 and SHA3-512 apply "
        f"to internal hardware integrity. Check the use case in the <a href='{NSA}'>NSA CNSA 2.0 FAQ</a>.</p>"
        "</div></section>"
    )


CSS = """
.validation-panel{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:16px 20px;margin:12px 0}
.validation-panel h3{margin:0 0 12px}
.validation-panel p{font-size:13px;margin:12px 0 0}
.validation-bar{display:grid;grid-template-columns:minmax(10rem,1.7fr) minmax(4rem,2fr) 4.1rem 5.8rem;gap:8px;align-items:center;font-size:13px;margin:6px 0}
.validation-bar strong,.validation-bar .validation-count{text-align:right;font-variant-numeric:tabular-nums}
.validation-track{display:block;height:9px;background:var(--med-bg);border-radius:6px;overflow:hidden}
.validation-track span{display:block;height:100%;background:var(--accent);border-radius:6px}
.validation-track .quantum{background:#8b74de}
.validation-track .attention{background:#c47925}
.validation-track .neutral{background:var(--ink-3)}
.validation-year{display:grid;grid-template-columns:3.25rem minmax(0,1fr);align-items:center;border-top:1px solid var(--line);padding:4px 0}
.validation-year h4{margin:0}
@media(max-width:650px){
 .validation-panel{padding:12px}
 .validation-year{grid-template-columns:1fr}
 .validation-bar{grid-template-columns:minmax(0,1fr) minmax(4rem,1fr) 3.1rem;gap:2px 8px}
 .validation-bar .validation-count{grid-column:1/-1}
}
"""
