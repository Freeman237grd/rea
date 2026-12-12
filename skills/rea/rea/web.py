"""Analyze a public website: tech stack, scripts, forms, links, API calls, meta."""
import re
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from .detect import text_indicators

UA = "Mozilla/5.0 (compatible; REA/1.0)"

TECH_SIGNATURES = {
    "React": [r"react(?:\.production|-dom)", r"data-reactroot", r"__REACT_DEVTOOLS"],
    "Next.js": [r"/_next/", r"__NEXT_DATA__"],
    "Vue": [r"vue(?:\.runtime)?(?:\.min)?\.js", r"data-v-[0-9a-f]{6,}", r"__VUE__"],
    "Nuxt": [r"/_nuxt/", r"__NUXT__"],
    "Angular": [r"ng-version=", r"angular(?:\.min)?\.js"],
    "Svelte": [r"svelte-[a-z0-9]{5,}"],
    "jQuery": [r"jquery(?:-\d[\d.]*)?(?:\.min)?\.js"],
    "Bootstrap": [r"bootstrap(?:\.min)?\.(?:css|js)"],
    "Tailwind CSS": [r"tailwind"],
    "WordPress": [r"wp-content/", r"wp-includes/"],
    "Shopify": [r"cdn\.shopify\.com", r"Shopify\.theme"],
    "Wix": [r"static\.wixstatic\.com"],
    "Squarespace": [r"squarespace"],
    "Webflow": [r"webflow"],
    "Google Analytics / GTM": [r"googletagmanager\.com", r"google-analytics\.com"],
    "Stripe": [r"js\.stripe\.com"],
    "Cloudflare": [r"cdnjs\.cloudflare\.com", r"cf-ray", r"__cf_bm"],
    "Vite": [r"/@vite/"],
    "Gatsby": [r"___gatsby"],
    "Astro": [r"astro-island", r"/_astro/"],
}
FETCH_RE = re.compile(r"(?:fetch|axios\.(?:get|post|put|delete)|\.ajax)\(\s*[\"'`]([^\"'`]+)")


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title, self._in_title = "", False
        self.meta, self.scripts, self.styles, self.links = {}, [], [], []
        self.forms, self._form, self.inline_js = [], None, []
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "meta" and (a.get("name") or a.get("property")):
            self.meta[a.get("name") or a.get("property")] = a.get("content", "")
        elif tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
            else:
                self._in_script = True
        elif tag == "link" and "stylesheet" in (a.get("rel") or ""):
            self.styles.append(a.get("href", ""))
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(), "fields": []}
        elif tag in ("input", "select", "textarea") and self._form is not None:
            self._form["fields"].append({"name": a.get("name"), "type": a.get("type", tag)})

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "script":
            self._in_script = False
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif self._in_script and data.strip():
            self.inline_js.append(data)


def fetch(url, limit=3_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read(limit).decode(r.headers.get_content_charset() or "utf-8", "replace"), dict(r.headers), r.geturl()


def analyze_url(url, max_scripts=15):
    html, headers, final = fetch(url)
    p = PageParser()
    p.feed(html)
    host = urlparse(final).netloc

    js_text = "\n".join(p.inline_js)
    scripts = [urljoin(final, s) for s in p.scripts]
    fetched = []
    for s in scripts[:max_scripts]:
        if urlparse(s).netloc == host:
            try:
                body, _, _ = fetch(s, 2_000_000)
                js_text += "\n" + body
                fetched.append({"url": s, "bytes": len(body)})
            except Exception as e:  # noqa: BLE001
                fetched.append({"url": s, "error": str(e)[:100]})

    haystack = html + "\n" + js_text + "\n" + "\n".join(f"{k}: {v}" for k, v in headers.items())
    tech = sorted(t for t, pats in TECH_SIGNATURES.items() if any(re.search(x, haystack, re.I) for x in pats))
    links = sorted({urljoin(final, l) for l in p.links if not l.startswith(("#", "javascript:", "mailto:"))})
    internal = [l for l in links if urlparse(l).netloc == host]
    external = sorted({urlparse(l).netloc for l in links if urlparse(l).netloc and urlparse(l).netloc != host})
    ind = text_indicators(js_text)

    interesting_headers = {k: v for k, v in headers.items() if k.lower() in {
        "server", "x-powered-by", "content-security-policy", "strict-transport-security",
        "x-frame-options", "via", "x-vercel-id", "x-amz-cf-id", "cf-ray", "x-served-by"}}

    return {
        "kind": "website",
        "url": final,
        "title": p.title.strip(),
        "meta": p.meta,
        "server_headers": interesting_headers,
        "technologies": tech,
        "scripts": scripts,
        "scripts_analyzed": fetched,
        "stylesheets": [urljoin(final, s) for s in p.styles],
        "forms": p.forms,
        "internal_pages": internal[:100],
        "external_domains": external[:100],
        "api_calls_in_js": sorted(set(FETCH_RE.findall(js_text)))[:100],
        "api_paths": ind.get("api_paths", []),
        "urls_in_js": ind.get("urls", [])[:60],
        "html_bytes": len(html),
    }
