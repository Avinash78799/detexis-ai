"""Build a standalone Netlify page and optional single-file offline copy."""
import argparse
import base64
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "netlify-site"
APP = ROOT / "backend/app"


def digest(value):
    return base64.b64encode(sha256(value.encode()).digest()).decode()


def render(offline=False):
    static = APP / "static"
    catalog = (static / "file-indicators.json").read_text(encoding="utf8")
    if sha256(catalog.encode()).hexdigest() != "1c0b33896335a59af2efee94a205fbcd89825ec9220f596d9eada0f33f2c9845":
        raise ValueError("Review the normalized catalog before rebuilding")
    data = json.loads(catalog)
    hashes = data["sha256"]
    if not all(re.fullmatch("[a-f0-9]{64}", s) for s in hashes):
        raise ValueError("Bad fingerprint")
    license_text = escape((static / "eset-license.txt").read_text(encoding="utf8"))
    template = (APP / "templates/analyze.html").read_text(encoding="utf8")
    start = template.index('<section id="local-file"')
    card = template[start:template.index("</section>", start)+10]
    card = re.sub(r' data-catalog="[^"]+"', "", card)
    card = card.replace("<h2 ", "<h1 ").replace("</h2>", "</h1>")
    card = card.replace("Only the catalog is downloaded.", f"The {len(hashes):,} hashes are included in this page.")
    card = card.replace('<a href="/static/eset-license.txt" target="_blank" rel="noopener noreferrer">License</a>',
                        '<a href="#license">License</a>')
    if data["revision"] not in card or "{{" in card:
        raise ValueError("Template no longer matches snapshot")
    source = (static / "local-file.js").read_text(encoding="utf8")
    source = source.replace('  const version = byId("local-file").dataset.catalog;\n', '')
    a, b = source.index("  async function indicators()"), source.index("  function update()")
    script = source[:a] + """  async function indicators() {
    if (!catalog) catalog = new Set(""" + json.dumps(hashes, separators=(",", ":")) + """);
    return catalog;
  }
""" + source[b:]
    if "fetch(" in script or "</script" in script.lower():
        raise ValueError("Standalone checker cannot fetch data")
    css = (SITE/"file-check.css").read_text(encoding="utf8")
    version = sha256(script.encode()).hexdigest()[:12]
    assets = f'<link rel="stylesheet" href="/file-check.css?v={sha256(css.encode()).hexdigest()[:12]}"><script src="/file-check.js?v={version}" defer></script>'
    link = '<a href="/">Back to Shield</a>'
    if offline:
        assets = f"""<meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'none'; script-src 'sha256-{digest(script)}'; style-src 'sha256-{digest(css)}'; base-uri 'none'; form-action 'none'"><style>{css}</style>"""
        link = "Offline edition"
    closing = f"<script>{script}</script>" if offline else ""
    html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><title>Local file check · Detexis Shield</title>
{assets}</head>
<body><header><strong>detexis<span>shield</span></strong><small>● Browser only</small></header>
<main>{card}</main>
<footer>{link}<details id="license"><summary>ESET data license</summary><pre>{license_text}</pre></details></footer>
{closing}</body></html>
"""
    return html, script


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", type=Path)
    args = parser.parse_args()
    html, script = render()
    (SITE/"file-check.html").write_bytes(html.encode())
    (SITE/"file-check.js").write_bytes(script.encode())
    if args.offline:
        args.offline.write_bytes(render(True)[0].encode())
