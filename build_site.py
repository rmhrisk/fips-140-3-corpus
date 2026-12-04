#!/usr/bin/env python3
"""Generate the published static site into docs/ (GitHub Pages ready):

    docs/index.html            landing page
    docs/report.html           the corpus analysis report (wrapped with site nav)
    docs/modules/index.html    browsable index of every module
    docs/modules/<cert>.html   one detail page per module

All pages share one design system and one top navigation. Pure stdlib; reads
corpus_analysis.json + drift.json, and wraps the already-rendered corpus_report.html.
"""
import json, html, os, re, base64
from pathlib import Path
import validation_charts
import render_html  # the pipeline's Security-Policy document reconstruction

def esc(s): return html.escape("" if s is None else str(s))

d = json.load(open("corpus_analysis.json"))
S = d["summary"]; RECS = d["records"]
DRIFT = {m["cert"]: m for m in json.load(open("drift.json"))} if os.path.exists("drift.json") else {}
REF = S["coverage"]["reference_date"]; N = S["n"]

CERT_URL = "https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/{}"
PRI_ORD = {"Critical": 3, "High": 2, "Medium": 1, "Low": 0}
PRI_CLS = {"Critical": "t-crit", "High": "t-high", "Medium": "t-med", "Low": "t-low"}
EV_CLS = {"complete": "ok", "named": "ok", "exact": "ok", "measured": "ok",
          "partial": "part", "component-only": "part",
          "not captured": "miss", "none/unknown": "miss", "not collected": "miss", "unknown": "miss",
          "n/a": "na", "opaque": "miss", "low": "part", "high": "ok"}

CSS = """
:root{
  --paper:#f4f6f8;--surface:#fff;--surface-2:#f8fafb;--ink:#0f1720;--ink-2:#47535f;--ink-3:#7c8894;
  --line:#e2e7ec;--line-2:#eef1f4;--accent:#0e6e6e;--accent-2:#0a5a5a;--accent-wash:#e6f0ef;--accent-line:#bcdad7;
  --crit-fg:#9e1f24;--crit-bg:#f8e4e4;--high-fg:#8a5410;--high-bg:#f7e8d3;--med-fg:#535f6c;--med-bg:#e9edf1;--low-fg:#2f6b58;--low-bg:#e2efe9;
  --serif:'Iowan Old Style','Palatino Linotype',Palatino,'Book Antiqua',Georgia,serif;
  --sans:ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
  --mono:ui-monospace,'SF Mono','JetBrains Mono',Menlo,Consolas,monospace;
}
@media(prefers-color-scheme:dark){:root{
  --paper:#0d1216;--surface:#141b21;--surface-2:#101820;--ink:#e6ecf1;--ink-2:#a6b2bc;--ink-3:#72808b;
  --line:#243039;--line-2:#1b242c;--accent:#43b9af;--accent-2:#5fc9bf;--accent-wash:#12302e;--accent-line:#1f4b48;
  --crit-fg:#e98a8f;--crit-bg:#341d1f;--high-fg:#dba766;--high-bg:#31261a;--med-fg:#9fabb6;--med-bg:#1e262d;--low-fg:#6fc2a8;--low-bg:#16281f;
}}
:root[data-theme=light]{--paper:#f4f6f8;--surface:#fff;--surface-2:#f8fafb;--ink:#0f1720;--ink-2:#47535f;--ink-3:#7c8894;--line:#e2e7ec;--line-2:#eef1f4;--accent:#0e6e6e;--accent-2:#0a5a5a;--accent-wash:#e6f0ef;--accent-line:#bcdad7;--crit-fg:#9e1f24;--crit-bg:#f8e4e4;--high-fg:#8a5410;--high-bg:#f7e8d3;--med-fg:#535f6c;--med-bg:#e9edf1;--low-fg:#2f6b58;--low-bg:#e2efe9}
:root[data-theme=dark]{--paper:#0d1216;--surface:#141b21;--surface-2:#101820;--ink:#e6ecf1;--ink-2:#a6b2bc;--ink-3:#72808b;--line:#243039;--line-2:#1b242c;--accent:#43b9af;--accent-2:#5fc9bf;--accent-wash:#12302e;--accent-line:#1f4b48;--crit-fg:#e98a8f;--crit-bg:#341d1f;--high-fg:#dba766;--high-bg:#31261a;--med-fg:#9fabb6;--med-bg:#1e262d;--low-fg:#6fc2a8;--low-bg:#16281f}
*{box-sizing:border-box} html{scroll-behavior:smooth}
body{font:15.5px/1.62 var(--sans);margin:0;color:var(--ink);background:var(--paper);-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none;border-bottom:1px solid var(--accent-line)} a:hover{border-bottom-color:var(--accent)}
a:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:2px}
b,strong{font-weight:600;color:var(--ink)} .muted{color:var(--ink-2)} .mono{font:.92em var(--mono)}
code{font:.92em var(--mono);background:var(--surface-2);border:1px solid var(--line);border-radius:4px;padding:1px 5px}

.nav{border-bottom:1px solid var(--line);background:var(--surface)}
.nav-in{max-width:1120px;margin:0 auto;padding:12px 32px;display:flex;align-items:baseline;gap:22px}
.nav .brand{font:600 14px/1 var(--mono);letter-spacing:.02em;color:var(--ink);border:0;white-space:nowrap}
.nav a{font:500 13.5px/1 var(--sans);color:var(--ink-2);border:0;padding:4px 0}
.nav a:hover{color:var(--ink)} .nav a.on{color:var(--accent)}
.nav .sp{flex:1}

.wrap{max-width:1120px;margin:0 auto;padding:0 32px}
main{max-width:900px;margin:0 auto;padding:34px 32px 56px}
h1{font:600 34px/1.1 var(--serif);letter-spacing:-.015em;margin:0 0 6px;text-wrap:balance}
h2{font:600 22px/1.2 var(--serif);letter-spacing:-.01em;margin:36px 0 10px;text-wrap:balance}
h3{font:600 12px/1.3 var(--sans);letter-spacing:.04em;text-transform:uppercase;color:var(--ink-3);margin:0 0 9px}
p{margin:11px 0;max-width:70ch} .dek{font-size:18px;line-height:1.5;color:var(--ink-2);margin:10px 0 0;max-width:64ch}
.eyebrow{font:600 11.5px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--accent);margin-bottom:14px}

.obs{display:flex;flex-direction:column;gap:1px;margin:22px 0;background:var(--line);border:1px solid var(--line);border-radius:12px;overflow:hidden}
.obs-row{display:grid;grid-template-columns:150px 1fr;gap:22px;background:var(--surface);padding:16px 18px;align-items:baseline}
.obs-k{align-self:baseline}
.obs-v{font:600 25px/1.05 var(--serif);font-variant-numeric:tabular-nums;color:var(--ink)}
.obs-l{font-size:11.5px;color:var(--ink-3);margin-top:4px;text-transform:uppercase;letter-spacing:.03em}
.obs-why{font-size:14px;line-height:1.5;color:var(--ink-2);max-width:66ch} .obs-why b{color:var(--ink)}
@media(max-width:600px){.obs-row{grid-template-columns:1fr;gap:6px}}

.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin:20px 0}
.card{display:block;background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:18px 20px;color:inherit}
a.card:hover{border-color:var(--accent-line);background:var(--surface-2)}
.card h3{color:var(--accent);margin-bottom:8px} .card .big{font:600 19px/1.2 var(--serif);color:var(--ink);margin:0 0 4px}
.card p{font-size:13.5px;color:var(--ink-2);margin:6px 0 0}

.panel{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:14px 0}
.pull{margin:18px 0 8px;padding:6px 0 6px 22px;border-left:3px solid var(--accent);max-width:60ch}
.pull p{margin:0;max-width:none;font:italic 400 21px/1.4 var(--serif);color:var(--ink);text-wrap:balance}
.pull p+p{margin-top:12px;font-size:17px;line-height:1.5;color:var(--ink-2)}
.chk{margin:10px 0 4px;padding-left:24px;list-style:none} .chk li{margin:8px 0;max-width:70ch;position:relative}
.chk li::before{content:'✓';position:absolute;left:-22px;top:1px;color:var(--accent);font-weight:700}
.panel h3{color:var(--accent)} .panel p{font-size:14px;margin:6px 0 0}
.cols2{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin:16px 0}
.cols3{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:16px 0}
@media(max-width:720px){.cols2,.cols3{grid-template-columns:1fr}}
.flow{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:16px 0}
.flow .step{font:500 13px var(--sans);background:var(--surface);border:1px solid var(--line);border-radius:20px;padding:6px 13px;color:var(--ink-2)}
.flow .step.end{border-color:var(--accent-line);background:var(--accent-wash);color:var(--accent-2);font-weight:600}
.flow .arr{color:var(--ink-3);font-size:13px}
.kv{display:flex;flex-wrap:wrap;gap:6px 22px;font-size:14px} .kv div{min-width:0} .kv .k{color:var(--ink-3);font-size:12px}
.chip{display:inline-block;font:500 12px var(--mono);padding:3px 9px;border-radius:6px;background:var(--surface-2);border:1px solid var(--line);color:var(--ink-2);margin:3px 4px 3px 0}
.tag{display:inline-block;font:600 11px/1 var(--sans);padding:4px 10px;border-radius:20px;letter-spacing:.01em}
.t-crit{background:var(--crit-bg);color:var(--crit-fg)} .t-high{background:var(--high-bg);color:var(--high-fg)}
.t-med{background:var(--med-bg);color:var(--med-fg)} .t-low{background:var(--low-bg);color:var(--low-fg)}
.pill{display:inline-block;font:600 10.5px/1 var(--sans);padding:3px 8px;border-radius:20px}
.ok{background:var(--low-bg);color:var(--low-fg)} .part{background:var(--high-bg);color:var(--high-fg)} .miss{background:var(--crit-bg);color:var(--crit-fg)} .na{background:var(--med-bg);color:var(--med-fg)}
.ev{display:flex;justify-content:space-between;align-items:center;font-size:13px;padding:6px 0;border-bottom:1px solid var(--line-2)} .ev:last-child{border-bottom:0}
ul{margin:6px 0;padding-left:20px} li{margin:3px 0;font-size:14px;color:var(--ink-2)}

.tw{overflow-x:auto;margin:14px 0} table{width:100%;border-collapse:collapse;font-size:13.5px}
th,td{text-align:left;padding:9px 11px;border-bottom:1px solid var(--line-2)} td{font-variant-numeric:tabular-nums}
th{font:600 11px/1.2 var(--sans);letter-spacing:.05em;text-transform:uppercase;color:var(--ink-3)}
tbody tr:hover{background:var(--surface-2)} tbody tr[data-href]{cursor:pointer} td .cn{font:600 12.5px var(--mono);color:var(--ink-3)}
tr:last-child td{border-bottom:0}
.mbar{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0 2px;align-items:center}
.mbar input,.mbar select{font:14px var(--sans);padding:8px 11px;border:1px solid var(--line);border-radius:8px;background:var(--surface);color:var(--ink)}
.mbar input{flex:1 1 220px;min-width:180px}
.mbar input:focus,.mbar select:focus{outline:2px solid var(--accent);outline-offset:1px;border-color:var(--accent)}
.chipbar{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:8px 0}
.chipbar .chip-lbl{font:600 11px var(--sans);text-transform:uppercase;letter-spacing:.04em;color:var(--ink-3);margin-right:2px}
.chipf{font:500 12.5px var(--sans);padding:5px 12px;border:1px solid var(--line);border-radius:20px;background:var(--surface);color:var(--ink-2);cursor:pointer}
.chipf:hover{border-color:var(--accent-line);color:var(--ink)}
.chipf.on{background:var(--accent-wash);border-color:var(--accent);color:var(--accent-2);font-weight:600}
.chipf:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.chipf.clear{color:var(--ink-3);border-style:dashed}
th[data-k]{cursor:pointer;user-select:none;white-space:nowrap} th[data-k]:hover{color:var(--accent)}
th[data-k]:focus-visible{outline:2px solid var(--accent);outline-offset:-2px}
th[aria-sort=ascending]::after{content:' ▲';font-size:9px} th[aria-sort=descending]::after{content:' ▼';font-size:9px}

/* Keep long product names and the last columns readable in a narrow preview. */
.module-list table{table-layout:fixed}
.module-list td,.module-list th{white-space:normal;overflow-wrap:anywhere}
.module-list th:nth-child(1){width:7%}
.module-list th:nth-child(2){width:17%}
.module-list th:nth-child(7){width:15%}
.module-list th:nth-child(8),.module-list th:nth-child(9){width:8%}
.mbar select{max-width:100%}
@media(max-width:860px){
  .module-list table,.module-list thead,.module-list tbody{display:block}
  .module-list thead tr{display:flex;flex-wrap:wrap;gap:5px;margin-bottom:10px}
  .module-list thead th[data-k]{width:auto;padding:6px 8px;border:1px solid var(--line);border-radius:5px}
  .module-list thead th:not([data-k]){display:none}
  .module-list tbody tr{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px 14px;
    padding:12px;margin:0 0 8px;border:1px solid var(--line);border-radius:8px}
  .module-list td{display:block;padding:0;border:0;min-width:0}
  .module-list td:empty{display:none}
  .module-list td[data-label]::before{content:attr(data-label);display:block;color:var(--ink-2);font-size:11px}
  .module-list td:nth-child(1),.module-list td:nth-child(2){grid-column:1/-1}
  .module-list td:nth-child(2){font-weight:600}
}

.crumb{font-size:13px;color:var(--ink-3);margin:0 0 6px} .crumb a{color:var(--ink-2)}
.foot{border-top:1px solid var(--line);background:var(--surface);margin-top:44px}
.foot-in{max-width:1120px;margin:0 auto;padding:22px 32px 40px;font-size:12.5px;color:var(--ink-3);display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px}
@media(max-width:720px){.nav-in,main,.wrap,.foot-in{padding-left:18px;padding-right:18px} h1{font-size:27px}}
"""

def nav(base, active):
    L = [("Overview", base + "index.html", "home"),
         ("Report", base + "report.html", "report"),
         ("Modules", base + "modules/index.html", "modules")]
    links = "".join(f"<a href='{h}'{' class=on' if k==active else ''}>{t}</a>" for t, h, k in L)
    return (f"<nav class='nav'><div class='nav-in'>"
            f"<a class='brand' href='{base}index.html'>FIPS&nbsp;140&#8209;3</a>"
            f"{links}</div></nav>")

def foot():
    return ("<footer class='foot'><div class='foot-in'>"
            f"<span>FIPS 140-3 validated-module corpus &nbsp;·&nbsp; n={N} &nbsp;·&nbsp; ref {esc(REF)}</span>"
            "<span>Deterministic extraction from public CMVP + NVD</span></div></footer>")

def page(title, base, active, body):
    css = CSS + validation_charts.CSS if active == "home" else CSS
    return ("<!doctype html><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{esc(title)}</title><style>{css}</style>"
            f"{nav(base, active)}{body}{foot()}")

def tagp(p): return f"<span class='tag {PRI_CLS.get(p,'t-med')}'>{esc(p)} review</span>"

# ---- landing ---------------------------------------------------------------
def build_index(entries):
    lc = S["lifecycle"]; rc = S["recertification"]
    win = lc["exposure_window_months (validation->sunset)"]["median"]
    no_update = N - rc["modules_with_updates"]
    interim = S["assurance"]["type_dist"].get("Interim (2-yr)", 0)
    upstream = len({m["cert"] for m in json.load(open("drift.json"))}) if os.path.exists("drift.json") else 0
    # version completeness is an extraction-dependent metric (metadata-only records do
    # not carry parsed version fields), so it is scoped to the full-extraction subset.
    NF = S.get("n_full_extraction", N)
    have_ver = 0
    for path in sorted(Path("corpus140_3/records").glob("*.json")):
        rec = json.loads(path.read_text(encoding="utf-8"))
        c = rec.get("certificate") or {}
        if (rec.get("extraction") or {}).get("level") == "metadata+text":
            continue
        if (c.get("softwareVersions") or c.get("firmwareVersions")):
            have_ver += 1

    # Each statistic carries a one-sentence reading of why it matters, so the
    # numbers are interpreted rather than left to speak for themselves.
    obs = [
        (f"{N}", "FIPS 140-3 modules",
         "A near-census of the FIPS 140-3 modules validated in this certificate-number window, enough to show "
         "how the certified state ages across the population rather than in a small sample."),
        (f"{no_update}", "no recorded update",
         "If the vendor ships a newer build, look for a successor certificate or ask how the change was handled."),
        (f"{win:.0f} mo", "median active window",
         "Five years is a long time to keep running the same build. Check what the vendor patched and which build the certificate names."),
        (f"{interim}", f"interim validations ({round(100*interim/max(1,N))}%)",
         "Identified authoritatively from the CMVP caveat, a large share came through the backlog-reduction "
         "path, which relies more on the test lab with less CMVP review depth, so two certificates do not "
         "always carry the same assurance."),
        (f"{have_ver}", f"record a version ({round(100*have_ver/max(1,NF))}% of full-extraction)",
         "Among modules with full Security-Policy extraction, many still pin no software or firmware version, "
         "so you cannot check whether your deployed build is the one that was validated."),
    ]
    th = "".join(f"<div class='obs-row'><div class='obs-k'><div class='obs-v'>{esc(v)}</div>"
                 f"<div class='obs-l'>{esc(l)}</div></div><div class='obs-why'>{esc(w)}</div></div>"
                 for v, l, w in obs)

    # Estimated validation timeline (elapsed time, not hard benchmark). The post-submission
    # phases are anchored to KeyPair's 2024 public analysis; everything else is an industry estimate.
    TL = [
        ("Module scoping", "Define the cryptographic boundary, embodiment, operational environment, security level, algorithm set, versioning, and approved-mode model.", "2 to 8 weeks", "estimate"),
        ("Product remediation", "Before formal testing, fix gaps in self-tests, approved-mode behavior, services, key management, and build and version alignment.", "1 to 6+ months", "estimate"),
        ("Algorithm &amp; entropy prerequisites", "Complete CAVP algorithm validation, entropy-source evidence, RNG documentation, and dependency mapping.", "1 to 4+ months", "estimate"),
        ("CSTL testing &amp; package prep", "The accredited lab tests the module, prepares evidence, reviews the Security Policy, and assembles the submission.", "3 to 9 months", "estimate"),
        ("Fees &amp; intake", "The CMVP cost-recovery fee is paid, the submission is received, and early package defects are resolved before it reaches the review queue.", "weeks to a few months", "estimate"),
        ("Pending &amp; CMVP review", "The submission waits for CMVP review resources, then undergoes document review.", "~12 months (366-day avg)", "benchmark"),
        ("Coordination &amp; finalization", "CMVP comments are resolved through lab and vendor; documents are revised; the certificate is finalized and posted.", "~7 months (213-day avg)", "benchmark"),
        ("Total post-submission", "From CMVP receipt of the validation report to certificate issuance.", "~19 months (579-day avg)", "benchmark"),
        ("Total end-to-end", "Vendor preparation, remediation, lab testing, CMVP review, comment resolution, and finalization.", "~24 to 36+ months", "estimate"),
    ]
    trows = ""
    for ph, what, tm, conf in TL:
        top = " style='border-top:2px solid var(--line)'" if ph.startswith("Total") else ""
        cls = "ok" if conf == "benchmark" else "na"
        trows += (f"<tr{top}><td><b>{ph}</b></td><td class='muted'>{what}</td>"
                  f"<td style='white-space:nowrap'>{tm}</td><td><span class='pill {cls}'>{conf}</span></td></tr>")

    # inline, theme-aware diagram: the product's functionality as feature blocks, then
    # the scope narrowing twice into the module and into the approved functions.
    # TCB-related product functions (the update, network, OS, and admin paths the
    # module's security leans on) get a teal DASHED outline — dashed because these
    # surfaces sit OUTSIDE the validated boundary, versus the solid-teal validated box.
    feats = [("User interface", 36, 58, False), ("Networking", 189, 58, True), ("Storage", 342, 58, False), ("Logging", 495, 58, False),
             ("Config / updates", 36, 110, True), ("Business logic", 189, 110, False), ("OS / runtime", 342, 110, True), ("Admin &amp; APIs", 495, 110, True)]
    fcells = "".join(
        (f"<rect x='{x}' y='{y}' width='143' height='44' rx='8' fill='var(--surface)' stroke='var(--accent)' stroke-width='1.5' stroke-dasharray='4 3'/>"
         if tcb else
         f"<rect x='{x}' y='{y}' width='143' height='44' rx='8' fill='var(--surface)' stroke='var(--line)'/>")
        + f"<text x='{x+71}' y='{y+27}' text-anchor='middle' font-size='12' fill='{'var(--accent-2)' if tcb else 'var(--ink-2)'}'>{lbl}</text>"
        for lbl, x, y, tcb in feats)
    boundary_svg = (
        "<svg viewBox='0 0 676 290' role='img' style='width:100%;height:auto;margin:10px 0;font-family:var(--sans)' "
        "aria-label='The validated scope is a single small box, the FIPS-approved functions, inside the full-width "
        "cryptographic module, itself a small part of the product. The product functions in a teal dashed outline "
        "(networking, updates, OS/runtime, admin) are the trusted-computing-base surfaces the module depends on, "
        "which sit outside the validated boundary.'>"
        "<text x='22' y='32' font-size='11' letter-spacing='1.4' fill='var(--ink-3)'>A PRODUCT AND ALL OF ITS FUNCTIONALITY</text>"
        "<rect x='18' y='44' width='640' height='236' rx='14' fill='var(--surface-2)' stroke='var(--line)'/>"
        + fcells +
        "<rect x='36' y='170' width='602' height='94' rx='10' fill='var(--surface)' stroke='var(--ink-3)' stroke-width='1.5'/>"
        "<text x='52' y='196' font-size='12.5' font-weight='600' fill='var(--ink)'>Cryptographic module</text>"
        "<text x='52' y='214' font-size='10.5' fill='var(--ink-3)'>non-approved functions here are out of scope</text>"
        "<rect x='489' y='184' width='133' height='64' rx='8' fill='var(--accent-wash)' stroke='var(--accent)' stroke-width='2'/>"
        "<text x='555' y='206' text-anchor='middle' font-size='10' font-weight='600' fill='var(--accent-2)'>FIPS-approved functions</text>"
        "<text x='555' y='221' text-anchor='middle' font-size='8.5' fill='var(--accent-2)'>in approved mode</text>"
        "<text x='555' y='239' text-anchor='middle' font-size='9' font-style='italic' fill='var(--accent-2)'>the validated scope</text>"
        "</svg>")

    body = (
        "<main>"
        "<div class='eyebrow'>CMVP · Cryptographic Module Validation Program</div>"
        "<h1>What is FIPS 140-3 validation?</h1>"
        "<p class='dek'>If you’re buying an HSM or picking a crypto library, the FIPS logo on "
        "the product page gets you only so far. Pull the certificate. Which version did they test? "
        "What can it do in approved mode? Is that the version you can actually buy or deploy? "
        "The public record can get you surprisingly far if you know where to look.</p>"

        f"{validation_charts.render(RECS, entries)}"
        "<h2>What FIPS 140-3 validates</h2>"
        "<p>CMVP validates a specific module, at a specific version and in a defined configuration. "
        "NIST and the Canadian Centre for Cyber Security run the program together. The evaluation covers how the module "
        "enters its approved mode, handles keys and runs its self-tests. The diagram shows where that "
        "boundary sits inside the thing you actually deploy.</p>"
        "<div class='panel' style='padding:18px 20px'>" + boundary_svg +
        "<p class='muted' style='font-size:12.5px;margin-top:2px'>The <span style='color:var(--accent-2);font-weight:600'>"
        "teal dashed</span> product functions, networking, updates, OS and runtime, admin, are the trusted-computing-base "
        "surfaces the module's security leans on. The dashed edge marks that they sit <b>outside</b> the validated boundary, "
        "which is why a review has to look past the certificate to reach them.</p>"
        "<p class='muted' style='margin-top:6px'>The scope narrows twice. A validation covers only the "
        "<b>cryptographic module</b>, a small boundary inside the product; and within that, only the "
        "<b>FIPS-approved functions operated in the approved mode</b>. Non-approved algorithms can sit inside the same "
        "module and are not part of the validation, and everything the product does outside the module is not covered "
        "at all. That is why a product can be built around a validated module and still run cryptography that was "
        "largely unvalidated.</p>"
        "<p class='muted' style='font-size:13px'>For example, the same module operated outside approved mode "
        "might seed a key from a non-approved source, such as the C library's <code>rand()</code>, which is fast but "
        "predictable and nothing like the validated DRBG and entropy path. The certificate says nothing about that "
        "mode.</p></div>"
        "<p class='muted'>The vendor draws the boundary. They decide what sits "
        "inside it, and can draw it wider to bring more of the product under validation, at the cost of a larger and "
        "more expensive evaluation. And what is examined inside the boundary is <b>more than the algorithms</b>. The "
        "validation grades the module across roughly a dozen requirement areas, and as the security level rises the "
        "scope expands outward from the mathematics into physical protection, tamper detection and response, and the "
        "controls around the keys, the areas the levels below describe.</p>"
        "<p class='muted'>The four security levels roughly escalate from “the cryptography is implemented correctly” to "
        "increasingly strong physical protection.</p>"
        "<div class='tw'><table><thead><tr><th>level</th><th>roughly</th><th>what it adds</th></tr></thead><tbody>"
        "<tr><td><b>Level 1</b></td><td>Implementation correct</td><td>Approved algorithms, correctly implemented. No "
        "physical security required. Software modules live here.</td></tr>"
        "<tr><td><b>Level 2</b></td><td>Tamper-evident</td><td>Tamper-evidence (you can tell if the module was opened) "
        "and role-based authentication.</td></tr>"
        "<tr><td><b>Level 3</b></td><td>Tamper-resistant</td><td>Tamper detection and response (the module zeroizes its "
        "keys on intrusion) and identity-based authentication.</td></tr>"
        "<tr><td><b>Level 4</b></td><td>Tamper-resistant, hardened</td><td>A complete protection envelope that also "
        "detects and responds to environmental attacks.</td></tr>"
        "</tbody></table></div>"

        "<h2>Why buyers ask for it</h2>"
        "<p>FIPS validation is a <b>procurement</b> instrument. US federal agencies are required to use validated "
        "cryptography, so a certificate is largely the gate for selling cryptographic products into government, and "
        "into the regulated industries that inherit the requirement. It was designed as a purchasing bar and a "
        "point-in-time assurance record, not as a vulnerability-hunting tool. That origin explains much of its shape, "
        "and much of what people get wrong about it.</p>"

        "<h2>Where people misread the certificate</h2>"
        "<div class='cols3'>"
        "<div class='panel'><h3>“FIPS certified” means the module, not the product</h3><p>A product can embed a validated "
        "module and still run cryptography <b>outside</b> the validated boundary or outside approved mode. Both "
        "<a href='https://wiki.openssl.org/index.php/FIPS_Warnings_and_Cautions' target='_blank' rel='noopener'>OpenSSL"
        "</a> and <a href='https://web.archive.org/web/20220724205359/https://firefox-source-docs.mozilla.org/security/nss/legacy/fips_mode_-_an_explanation/index.html' target='_blank' rel='noopener'>Mozilla NSS</a> "
        "document this explicitly.</p></div>"
        "<div class='panel'><h3>Validation strength varies widely</h3><p>Level, embodiment, and assurance type differ "
        "materially, and the <b>overall level is the lowest of the per-area levels</b>, so one part of a module can be "
        "Level 4 while another is Level 1. Two modules can share an overall level and still offer different protections. The level is "
        "the minimum each module met in its evaluation. An interim validation relies more on the "
        "test lab with less CMVP review depth than a full one.</p></div>"
        "<div class='panel'><h3>A certificate is a snapshot</h3><p>It attests a version, configuration, and approved "
        "mode at one moment. It does not, by itself, establish that a product shipping today still runs that same "
        "validated state, which is where the public record starts to leave questions.</p></div>"
        "</div>"
        "<p class='muted'>I’ve written more about this in "
        "<a href='https://unmitigatedrisk.com/?p=991' target='_blank' rel='noopener'>TPMs, TEEs, and Everything In "
        "Between</a> and <a href='https://unmitigatedrisk.com/?p=877' "
        "target='_blank' rel='noopener'>HSMs Largely Protect Keys from Theft Rather Than Abuse</a>.</p>"

        "<h2>What it costs</h2>"
        "<p>Validation is a multi-year, multi-party process, and much of the elapsed time is spent <b>before</b> a "
        "package reaches the review queue and <b>after</b> CMVP returns comments, not only in the government queue. "
        "There’s a useful public benchmark for what happens after submission. "
        "<a href='https://keypair.us/2024/02/fips-140-3-validation-times/' target='_blank' rel='noopener'>KeyPair's "
        "2024 analysis</a> found an average of <b>579 days</b> from CMVP receipt of the validation report to "
        "certificate issuance, roughly 366 days of review plus 213 of coordination. The phases below are best read as "
        "<b>estimated elapsed time</b>. The post-submission rows use that benchmark.</p>"
        "<div class='tw'><table><thead><tr><th>phase</th><th>what happens</th><th>estimated elapsed</th>"
        f"<th>basis</th></tr></thead><tbody>{trows}</tbody></table></div>"
        "<p class='muted'>The controllable areas are pre-submission readiness, documentation quality, evidence "
        "traceability, and how quickly you answer comments. You have less control over how long the package sits in the CMVP queue. "
        "NIST's <a href='https://csrc.nist.gov/projects/cryptographic-module-validation-program/modules-in-process' "
        "target='_blank' rel='noopener'>Modules in Process</a> status definitions describe the same states, where the "
        "current action may sit with NIST, the lab, or the vendor. Costs start well before the certificate is posted. Add accredited-lab fees to the "
        "engineering time to scope the module, fix gaps and document the work."
        "</p>"
        "<p>This lag is now a live constraint on the post-quantum transition. Google has said it wants to be "
        "post-quantum ready by 2029, and a recent White House executive order set a 2030 federal target, five years "
        "earlier than the prior goal. Module validations for post-quantum signing are already appearing. "
        "In the December 2026 corpus, I found ML-DSA signature generation on six Level 3 HSM certificates. They cover "
        "<a href='modules/5282.html'>Kryptus ASI-HSM (#5282)</a>, <a href='modules/5450.html'>Thales Luna T7 (#5450)</a>, "
        "<a href='modules/5497.html'>Crypto4A QASM (#5497)</a>, <a href='modules/5503.html'>Sansec HSM (#5503)</a>, "
        "<a href='modules/5567.html'>TASS Crypto Engine (#5567)</a>, and <a href='modules/5588.html'>Marvell LS2 (#5588)</a>.</p>"

        "<h2>Certified once, attacked continuously</h2>"
        "<p>The certificate can stay the same for years while the software around it changes. For decades Patch Tuesday has delivered a "
        "steady stream of fixes, and the pace only accelerates as automated and AI-assisted discovery lowers the cost "
        "of finding bugs. The number of vulnerabilities disclosed each year keeps "
        "<a href='https://www.cve.org/about/Metrics' target='_blank' rel='noopener'>climbing</a>, and attackers do not "
        "care whether a module holds a FIPS certificate. They care whether they can get into the system you deployed. A "
        "certificate frozen at a 2024 version says nothing about the patches that shipped after it.</p>"
        "<p>The public CVE count also understates the churn. A single CVE can cover many distinct issues, and many "
        "issues are fixed quietly, in a release or a firmware update, with no CVE ever assigned. So “no CVEs against "
        "the certified version” is not the same as “nothing changed that a reviewer should reconcile.”</p>"
        "<p>The code under that pressure is rarely memory-safe. These modules, including the parts that parse messages "
        "from the outside world, are typically written in C, so a single mistake in handling a malformed input can put "
        "an attacker inside the security perimeter. Parsers are a classic way in. So are "
        "<a href='https://blog.randomoracle.io/2015/08/13/safenet-hsm-key-extraction-vulnerability-part-i/' "
        "target='_blank' rel='noopener'>forgotten capabilities left enabled and never tightened down</a>. The larger "
        "and more complicated the module's inner workings, the more surface there is for one of these to hide in.</p>"
        "<p>The modules where this matters most are often the hardest to inspect. Much of the assurance around HSMs "
        "is hard to check independently. Firmware is obfuscated, binaries and documentation sit behind "
        "paywalls and support licenses, and access to the devices is gated by cost. Independent review is difficult, "
        "which is part of why the public CMVP record, what this corpus reads, is often all an outsider has to work "
        "with.</p>"
        "<p>Under the hood, many of these devices are Linux servers with PCIe cryptographic cards. In that setup, "
        "only a small surface of that card sits inside the validated envelope. The certificate covers that envelope. "
        "The operating system, the drivers, the management plane, and everything else around it are not what was "
        "validated, which is exactly the boundary shown above.</p>"

        "<h2>What an HSM buys you</h2>"
        "<p>When I’m looking at an HSM, I want to know who can get it to use a key and what they can ask it to do. "
        "I’m usually more worried about a compromised caller than someone walking out of a datacenter with the HSM. "
        "The datacenter’s access controls and monitoring matter. With a smart card or a hardware wallet, "
        "someone can just put it in their pocket.</p>"
        "<p>An HSM keeps the key out of the application’s process. It can also put a different set of operators in "
        "charge of the keys, with their own roles and authentication. That buys you separation of duties. It still "
        "leaves a practical question. Can a compromised application send the HSM anything it wants signed? If so, "
        "an attacker can get what they came for while the key stays in the box. In the "
        "<a href='https://www.enisa.europa.eu/sites/default/files/all_files/Operation_Black_Tulip_v2.pdf' "
        "target='_blank' rel='noopener'>DigiNotar</a> compromise, reportedly the work of Iran-affiliated attackers "
        "targeting dissidents, the intruder used a certificate authority's signing capability to mint hundreds of "
        "fraudulent, publicly trusted certificates and, according to Fox-IT's investigation, intercept the encrypted "
        "traffic of Iranian internet users, simply by asking the device to sign.</p>"
        "<p>Stronger designs move production of the signed object inside the device and constrain what it will do. That gives you a "
        "single-purpose transaction model rather than a general oracle. Cryptocurrency hardware wallets are the "
        "clearest example. A sign-transaction API where the device enforces the amount, the destination address, and "
        "other parameters means an online attacker cannot pull out arbitrary signatures, which the oracle model cannot "
        "prevent. A FIPS certificate speaks to the module's cryptography and physical protection, not to which of these "
        "usage models it implements, and that choice is often where the real security lives.</p>"

        "<h2>Read the certificate before you buy</h2>"
        "<p>Read enough Security Policies and you start to see where vendors put the boundary, "
        "what they keep inside it, and what they leave to the customer. Start with an algorithm or a module "
        "type, then open the policies for the certificates you’d actually consider.</p>"
        "<div class='cards'>"
        f"<a class='card' href='modules/index.html'><h3>Browse all {N} modules</h3>"
        "<p>Find a certificate by module type, algorithm, or validation status.</p></a>"
        "<a class='card' href='report.html'><h3>Read the corpus findings</h3>"
        "<p>See how often certificates are updated and what the public record can tell you about the build.</p></a>"
        "</div>"

        "<div class='panel' style='padding:18px 22px'>"
        "<h3 style='margin-bottom:12px'>Reading a certificate in practice</h3>"
        "<ul class='chk'>"
        "<li>Start from the full <b>Security Policy</b>, not the one-line certificate summary.</li>"
        "<li>Confirm the exact <b>module version</b>, the <b>operational environments</b> listed, and that your "
        "configuration is an <b>approved-mode</b> service the certificate actually covers.</li>"
        "<li>Once you know which operations the module supports, check which key sizes and algorithms fit your "
        "jurisdiction and how long the data needs protection. Goodkey’s "
        "<a href='https://keylength.goodkey.co/'>Key Length and PQC Transition</a> guide links each "
        "recommendation to its source and covers cryptoperiods and migration deadlines.</li>"
        "<li>Ask how often the vendor ships patches and whether those fixes show up as "
        "revalidations or quietly outside the boundary. Absence of a listed successor does not prove the module is "
        "unmaintained, only that the public record is silent.</li>"
        "<li>For high-assurance use such as CAs and key management, prefer <b>Level 3 or above</b> hardware, "
        "<b>constrained</b> signing services over general-purpose oracles, and evidence of how the key-handling TCB is "
        "protected.</li>"
        "<li>Treat <b>no known CVEs</b> against the certified version as necessary, not sufficient, and reconcile it "
        "against the vendor's full change and disclosure history.</li>"
        "</ul>"
        "<p class='muted' style='font-size:13px;margin-top:6px'>You can look up the public record through NIST’s "
        "<a href='https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules/search' "
        "target='_blank' rel='noopener'>Validated Modules</a> search, "
        "<a href='https://csrc.nist.gov/projects/cryptographic-module-validation-program/modules-in-process' "
        "target='_blank' rel='noopener'>Modules in Process</a>, the "
        "<a href='https://csrc.nist.gov/projects/cryptographic-module-validation-program/fips-140-3-standards' "
        "target='_blank' rel='noopener'>CMVP standards and Implementation Guidance</a>, and "
        "<a href='https://csrc.nist.gov/pubs/fips/140-3/final' target='_blank' rel='noopener'>FIPS 140-3</a> itself.</p>"
        "</div>"

        "<h2>What we observed across the corpus</h2>"
        f"<p class='muted'>We looked at the public FIPS 140-3 records in certificate range {esc(S['coverage']['cert_number_span'])}. "
        "That covers most of the corpus. If you don’t see an update or a successor, check with the vendor.</p>"
        f"<div class='obs'>{th}</div>"
        "<p class='muted' style='font-size:13px;margin-top:18px'>The timeline is estimated elapsed time, strongest for "
        "the post-submission phases and industry-estimate elsewhere. Corpus figures are deterministic extractions from "
        "public CMVP and NVD data; they are review prompts, not vulnerability findings.</p>"
        "</main>")
    return page("FIPS 140-3 validation, in practice", "", "home", body)

# ---- module index ----------------------------------------------------------
MODULES_JS = """<script>
(function(){
 var tb=document.querySelector('tbody'), rows=[].slice.call(tb.querySelectorAll('tr'));
 var q=document.getElementById('q'),fa=document.getElementById('fa'),fl=document.getElementById('fl'),fe=document.getElementById('fe');
 var clr=document.getElementById('clearf');
 var shown=document.getElementById('shown'),none=document.getElementById('noresult'),N=rows.length,dir={};
 var selects=['kind','status','algo','year'].map(function(key){return document.getElementById(key);});
 var params=new URLSearchParams(location.hash.slice(1)||location.search);
 selects.forEach(function(select){
  var value=params.get(select.id);
  if(Array.from(select.options).some(function(option){return option.value===value;}))select.value=value;
  select.addEventListener('change',apply);
 });
 function chosen(bar,attr){var s=new Set();bar.querySelectorAll('.chipf.on').forEach(function(c){s.add(c.dataset[attr]);});return s;}
 function apply(){
  var s=q.value.trim().toLowerCase(),aA=chosen(fa,'arch'),aL=chosen(fl,'level'),e=fe.value,n=0;
  rows.forEach(function(r){
   var d=r.dataset, ok=(!s||d.search.indexOf(s)>=0)&&(aA.size===0||aA.has(d.arch))&&(aL.size===0||aL.has(d.level))&&(!e||d.full===e)&&selects.every(function(select){
    return !select.value||(select.id==='algo'
      ?d.algo.split(' ').includes(select.value):d[select.id]===select.value);
   });
   r.style.display=ok?'':'none'; if(ok)n++;
  });
  shown.textContent=(n===N?'All '+N:n+' of '+N);
  none.style.display=n?'none':'';
  if(clr) clr.hidden=!(s||aA.size||aL.size||e||selects.some(function(select){return select.value;}));
  var filters=new URLSearchParams();
  selects.forEach(function(select){if(select.value)filters.set(select.id,select.value);});
  var url=new URL(location.href);
  if(selects.some(function(select){return select.value;})) {
   if(url.protocol==='file:')url.hash=filters.toString();
   else url.search=filters.toString();
  } else if(url.protocol==='file:') {
   // A fragment can override query defaults without navigating away from a local preview.
   url.hash='all';
  } else {
   url.search='';
  }
  if(url.href!==location.href)history.replaceState(null,'',url.href);
 }
 q.addEventListener('input',apply); fe.addEventListener('change',apply);
 [fa,fl].forEach(function(bar){bar.querySelectorAll('.chipf').forEach(function(c){
  c.addEventListener('click',function(){var on=c.classList.toggle('on');c.setAttribute('aria-pressed',on?'true':'false');apply();});
 });});
 if(clr) clr.addEventListener('click',function(){
  q.value='';fe.value='';selects.forEach(function(select){select.value='';});
  document.querySelectorAll('.chipf.on').forEach(function(c){c.classList.remove('on');c.setAttribute('aria-pressed','false');});
  apply();
 });
 function sortBy(th){
  var k=th.dataset.k,num=(k==='cert'||k==='surfaces'||k==='stale'),d=dir[k]=-(dir[k]||1);
  rows.sort(function(x,y){var xv=x.dataset[k],yv=y.dataset[k];
   if(num)return (parseFloat(xv)-parseFloat(yv))*d; return xv<yv?-d:xv>yv?d:0;});
  rows.forEach(function(r){tb.appendChild(r);});
  document.querySelectorAll('th[data-k]').forEach(function(t){t.removeAttribute('aria-sort');});
  th.setAttribute('aria-sort',d>0?'ascending':'descending');
 }
 document.querySelectorAll('th[data-k]').forEach(function(th){
  th.setAttribute('tabindex','0'); th.setAttribute('role','button');
  th.addEventListener('click',function(){sortBy(th);});
  th.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();sortBy(th);}});
 });
 rows.forEach(function(r){r.addEventListener('click',function(e){if(e.target.closest('a'))return;location.href=r.dataset.href;});});
 apply();
})();
</script>"""

def module_select(key, label, options):
    choices = "".join(f"<option value='{esc(value)}'>{esc(title)}</option>"
                      for value, title in options)
    return (f"<select id='{key}' aria-label='{label}'>"
            f"<option value=''>All {label.lower()}</option>{choices}</select>")


def build_modules_index(entries):
    rows = sorted(RECS, key=lambda r: -(r.get("months_since_last_validation") or 0))
    archs = sorted({r.get("archetype") for r in RECS if r.get("archetype")})
    levels = sorted({str(r.get("level")) for r in RECS if r.get("level") not in (None, "")})
    tr = ""
    for r in rows:
        entry = entries[r["cert"]]
        year = r["last_validation"][0] if r["last_validation"] else ""
        details = []
        for key, family in (("mlkem", "ML-KEM"), ("mldsa", "ML-DSA")):
            if key in entry["flags"]:
                parameters = ", ".join(p for p in entry["params"] if p.startswith(family))
                details.append(parameters or f"{family} · parameters not captured")
        parameter_cell = "<br>".join(esc(detail) for detail in details) or ""
        expires = entry["expiration"]
        status = validation_charts.STATUS[entry["status"]]
        surfaces = len(r.get("motifs") or [])
        stale = r.get("months_since_last_validation")
        full = bool(r.get("full_extraction"))
        srch = f"#{r['cert']} {r.get('module') or ''} {r.get('vendor') or ''} {r.get('archetype') or ''}".lower()
        # TCB surfaces are only computed for full-extraction records; mark the rest n/a
        surf_cell = (str(surfaces) if surfaces else "") if full else "<span class='muted'>n/a</span>"
        tr += (f"<tr data-href='{r['cert']}.html' data-cert='{r['cert']}' "
               f"data-module=\"{esc((r.get('module') or '').lower())}\" data-vendor=\"{esc((r.get('vendor') or '').lower())}\" "
               f"data-arch=\"{esc(r.get('archetype') or '')}\" data-level=\"{esc(str(r.get('level') or ''))}\" "
               f"data-surfaces='{surfaces}' data-stale='{stale if stale is not None else -1}' "
               f"data-kind='{esc(entry['type'])}' data-status='{entry['status']}' data-year='{year}' "
               f"data-algo='{' '.join(sorted(entry['flags']))}' "
               f"data-full='{'1' if full else '0'}' data-search=\"{esc(srch)}\">"
               f"<td><span class='cn'><a href='{r['cert']}.html'>#{r['cert']}</a></span></td>"
               f"<td>{esc(r['module'])}</td><td class='muted' data-label='Vendor'>{esc(r['vendor'])}</td>"
               f"<td data-label='Module type'>{esc(entry['type'])}</td><td data-label='Archetype'>{esc(r['archetype'])}</td>"
               f"<td data-label='CMVP status' title='{esc(status)}'>{esc(entry['cmvp'])}"
               f"{'<br><small>Expired in snapshot</small>' if entry['status'] == 'past' else ''}"
               f"{'<br><small>Ends ' + esc(expires) + '</small>' if expires else ''}</td>"
               f"<td data-label='PQ parameters'>{parameter_cell}</td>"
               f"<td data-label='TCB surfaces'>{surf_cell}</td>"
               f"<td data-label='Since last validation'>{esc(stale)}{' mo' if stale is not None else ''}</td></tr>")
    # Multi-select toggle chips: click several archetypes / levels to combine them
    # (empty = all). The extraction tier stays a simple two-way dropdown.
    arch_chips = "".join(f"<button type='button' class='chipf' data-arch=\"{esc(a)}\" aria-pressed='false'>{esc(a)}</button>" for a in archs)
    lvl_chips = "".join(f"<button type='button' class='chipf' data-level='{esc(l)}' aria-pressed='false'>Level {esc(l)}</button>" for l in levels)
    years = sorted({str(r["last_validation"][0]) for r in RECS if r["last_validation"]}, reverse=True)
    controls = (
        "<div class='mbar'>"
        "<input id='q' type='search' placeholder='Search module, vendor, or cert #…' aria-label='Search modules'>"
        "<select id='fe' aria-label='Filter by extraction'><option value=''>All records</option>"
        "<option value='1'>Full SP extraction</option><option value='0'>Metadata + text</option></select>"
        "<button type='button' id='clearf' class='chipf clear' hidden>Clear filters</button>"
        "</div>"
        "<div class='mbar'>"
        + module_select("kind", "Module types", ((typ, typ) for typ in validation_charts.TYPES))
        + module_select("status", "Certificate statuses", validation_charts.STATUS.items())
        + module_select("algo", "Algorithms", validation_charts.ALGORITHMS.items())
        + module_select("year", "Validation years", ((year, year) for year in years))
        + "</div>"
        f"<div class='chipbar' id='fa'><span class='chip-lbl'>Archetype</span>{arch_chips}</div>"
        f"<div class='chipbar' id='fl'><span class='chip-lbl'>Level</span>{lvl_chips}</div>")
    body = ("<main>"
            "<p class='crumb'><a href='../index.html'>Overview</a> &nbsp;/&nbsp; Modules</p>"
            f"<h1><span id='shown'>All {N}</span> modules</h1>"
            "<p class='dek'>Looking for a software implementation of ML-DSA? Choose Software, ML-DSA, "
            "and Active and unexpired. Open a certificate to check the approved operations and versions.</p>"
            + controls +
            "<div class='tw module-list'><table><thead><tr>"
            "<th data-k='cert'>cert</th><th data-k='module'>module</th><th data-k='vendor'>vendor</th>"
            "<th data-k='kind'>module type</th><th data-k='arch'>archetype</th>"
            "<th data-k='status'>CMVP status</th><th>PQ parameters</th><th data-k='surfaces'>TCB surfaces</th>"
            "<th data-k='stale'>since last val.</th></tr></thead>"
            f"<tbody>{tr}</tbody></table></div>"
            "<p class='muted' id='noresult' style='display:none;padding:16px 2px'>No modules match those filters.</p>"
            "</main>" + MODULES_JS)
    return page(f"All {N} modules", "../", "modules", body)

# ---- per-module Security-Policy document view (render_html, re-skinned) -----
# Remap render_html's own CSS variables to the site tokens (light + dark) and drop
# in the site nav, so the document reconstruction reads as part of the site.
POLICY_SKIN = (
    "<style>"
    ":root{--navy:#0a5a5a;--accent:#0e6e6e;--ink:#0f1720;--muted:#47535f;--line:#e2e7ec;--line-soft:#eef1f4;--bg:#f4f6f8;--card:#fff;--pill:#f8fafb}"
    "@media(prefers-color-scheme:dark){:root{--navy:#5fc9bf;--accent:#43b9af;--ink:#e6ecf1;--muted:#a6b2bc;--line:#243039;--line-soft:#1b242c;--bg:#0d1216;--card:#141b21;--pill:#101820}}"
    ":root[data-theme=light]{--navy:#0a5a5a;--accent:#0e6e6e;--ink:#0f1720;--muted:#47535f;--line:#e2e7ec;--line-soft:#eef1f4;--bg:#f4f6f8;--card:#fff;--pill:#f8fafb}"
    ":root[data-theme=dark]{--navy:#5fc9bf;--accent:#43b9af;--ink:#e6ecf1;--muted:#a6b2bc;--line:#243039;--line-soft:#1b242c;--bg:#0d1216;--card:#141b21;--pill:#101820}"
    "html,body{background:var(--bg)}"
    # match the native pages: ~15.5px body text, full-width nav, a 900px centered content column
    "html{font-size:17.2px}"
    "body{font-family:ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:none!important;margin:0!important;padding:0!important}"
    ".docwrap{max-width:900px;margin:0 auto;padding:22px 32px 56px}"
    "h1,.masthead h1{font-family:'Iowan Old Style','Palatino Linotype',Palatino,'Book Antiqua',Georgia,serif}"
    ".sitenav{border-bottom:1px solid var(--line);background:var(--card)}"
    ".sitenav-in{max-width:1120px;margin:0 auto;padding:12px 32px;display:flex;align-items:baseline;gap:22px}"
    ".sitenav .brand{font:600 14px/1 ui-monospace,'SF Mono','JetBrains Mono',Menlo,Consolas,monospace;letter-spacing:.02em;color:var(--ink);text-decoration:none;white-space:nowrap}"
    ".sitenav a{font:500 13.5px/1 ui-sans-serif,system-ui,sans-serif;color:var(--muted);text-decoration:none;padding:4px 0}.sitenav a:hover{color:var(--ink)}.sitenav a.on{color:var(--accent)}"
    ".sitenav .sp{flex:1}.backbar{margin:0 0 8px;padding:0;font-size:13px}"
    # render_html hardcodes light zebra/header backgrounds; theme them so dark mode is readable
    "table tbody tr:nth-child(even) td{background:var(--pill)!important}"
    "table thead th{background:var(--pill)!important}"
    # the typed-table first column used the bright accent for the whole cell; make it
    # readable ink so only the standard links stay teal
    ".typed td:first-child{color:var(--ink)}"
    "</style>")

def _placeholder_fig(fig):
    lbl = re.sub(r"<[^>]+>", "", str(fig.get("label") or "Figure"))[:60]
    svg = ("<svg xmlns='http://www.w3.org/2000/svg' width='480' height='120'>"
           "<rect width='100%' height='100%' fill='none' stroke='#9aa4b0' stroke-dasharray='5 4' rx='8'/>"
           f"<text x='50%' y='44%' fill='#9aa4b0' font-family='sans-serif' font-size='13' text-anchor='middle'>{esc(lbl)}</text>"
           f"<text x='50%' y='66%' fill='#b6bec9' font-family='sans-serif' font-size='11' text-anchor='middle'>"
           f"diagram on Security Policy page {esc(fig.get('page'))}, not extracted</text></svg>")
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()

# The module page IS the full Security-Policy document reconstruction (render_html),
# re-skinned to the site, with the analysis signals folded into its masthead.
def build_module(r):
    cert = r["cert"]
    raw = json.load(open(f"corpus140_3/records/{cert}.json", encoding="utf-8"))
    # embed figure images where we have them; a clear placeholder otherwise
    for fig in (raw.get("securityPolicy") or {}).get("figures", []):
        fp = os.path.join("figs", fig.get("imageFile", ""))
        if fig.get("imageFile") and os.path.exists(fp):
            fig["_dataUri"] = "data:image/png;base64," + base64.b64encode(open(fp, "rb").read()).decode()
        else:
            fig["_dataUri"] = _placeholder_fig(fig)
    ptf = f"sp_text/{cert}.txt"
    page_texts = open(ptf, encoding="utf-8", errors="replace").read().split("\f") if os.path.exists(ptf) else []
    doc = render_html.render(raw, page_texts)

    # fold the analysis signals into the document as one review strip under the masthead
    prio = r["review_priority"]; surfaces = r.get("motifs") or []
    dr = DRIFT.get(cert); stale = r.get("months_since_last_validation")
    sep = " &nbsp;·&nbsp; "
    bits = [f"<b>{esc(prio)}</b> review priority"]
    bits.append(f"exposes {esc(', '.join(surfaces))}" if surfaces else "no TCB surface named")
    if dr:
        bits.append(f"<b>{esc(dr['component'])}</b> upstream has published {esc(dr['cves_in_component_since_cert'])} "
                    f"CVEs since this module's initial validation")
    if stale is not None:
        bits.append(f"last validated {esc(stale)} months ago")
    strip = (f"<div style='max-width:100%;margin:14px 0;padding:12px 16px;border:1px solid var(--line);"
             f"border-left:3px solid var(--accent);border-radius:0 10px 10px 0;background:var(--pill);font-size:14px'>"
             f"{sep.join(bits)}. "
             f"<a href='../report.html' style='color:var(--accent)'>How this is derived &#8594;</a></div>")
    doc = doc.replace("</header>", "</header>" + strip, 1)

    navbar = ("<nav class='sitenav'><div class='sitenav-in'>"
              "<a class='brand' href='../index.html'>FIPS&nbsp;140&#8209;3</a>"
              "<a href='../index.html'>Overview</a><a href='../report.html'>Report</a>"
              "<a href='index.html' class='on'>Modules</a><span class='sp'></span></div></nav>")
    backbar = "<div class='backbar'>&#8592; <a href='index.html'>All modules</a></div>"
    doc = doc.replace("</head>", POLICY_SKIN + "</head>", 1)
    # full-width nav bar, then a 900px centered content column (matches the native pages)
    doc = doc.replace("<body>", "<body>" + navbar + "<div class='docwrap'>" + backbar, 1)
    doc = doc.replace("</body>", "</div></body>", 1)
    return doc

# ---- report (wrap the standalone report with the site nav) -----------------
def build_report():
    h = open("corpus_report.html", encoding="utf-8").read()
    navcss = (".sitenav{border-bottom:1px solid var(--line);background:var(--surface)}"
              ".sitenav-in{max-width:1120px;margin:0 auto;padding:12px 32px;display:flex;align-items:baseline;gap:22px}"
              ".sitenav .brand{font:600 14px/1 var(--mono);letter-spacing:.02em;color:var(--ink);border:0;white-space:nowrap}"
              ".sitenav a{font:500 13.5px/1 var(--sans);color:var(--ink-2);border:0;padding:4px 0}.sitenav a:hover{color:var(--ink)}"
              ".sitenav a.on{color:var(--accent)}.sitenav .sp{flex:1}")
    navhtml = ("<nav class='sitenav'><div class='sitenav-in'>"
               "<a class='brand' href='index.html'>FIPS&nbsp;140&#8209;3</a>"
               "<a href='index.html'>Overview</a><a href='report.html' class='on'>Report</a>"
               "<a href='modules/index.html'>Modules</a><span class='sp'></span></div></nav>")
    h = h.replace("</style>", navcss + "</style>", 1)
    h = h.replace("<header class='mast'>", navhtml + "<header class='mast'>", 1)
    return h

# ---- emit ------------------------------------------------------------------
os.makedirs("docs/modules", exist_ok=True)
entries = {}
for record in RECS:
    path = Path("corpus140_3/records") / f"{record['cert']}.json"
    entries[record["cert"]] = validation_charts.evidence(json.loads(path.read_text(encoding="utf-8")))
open("docs/index.html", "w").write(build_index(entries))
open("docs/report.html", "w").write(build_report())
open("docs/modules/index.html", "w").write(build_modules_index(entries))
for r in RECS:
    open(f"docs/modules/{r['cert']}.html", "w").write(build_module(r))
open("docs/.nojekyll", "w").write("")
print(f"wrote docs/ site: index + report + modules/index + {len(RECS)} full module pages")
