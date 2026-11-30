"""ShipGrade: passive launch-readiness grader for vibe-coded apps.
Reads only public pages a browser would load. No probing, no logins, no fuzzing."""
import json, re, sys, time, urllib.request, urllib.parse, ssl, datetime, pathlib, html

UA = "ShipGradeBot/1.0 (+https://github.com/BryanTegomoh/shipgrade; passive public-page check)"
ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "docs" / "data.json"
SITES = ROOT / "sites.txt"

SECRET_PATTERNS = {
    "Stripe secret key": r"sk_live_[0-9a-zA-Z]{20,}",
    "OpenAI key": r"sk-(?:proj-)?[A-Za-z0-9_\-]{32,}",
    "Anthropic key": r"sk-ant-[A-Za-z0-9_\-]{30,}",
    "Supabase service_role JWT": r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]*c2VydmljZV9yb2xl[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]+",
    "AWS access key": r"AKIA[0-9A-Z]{16}",
    "GitHub token": r"gh[pousr]_[A-Za-z0-9]{36}",
}

def get(url, limit=1_500_000):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=15, context=ssl.create_default_context()) as r:
            return r.status, r.read(limit).decode("utf-8", "ignore"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, "", url
    except Exception:
        return 0, "", url

def scan(url):
    if not url.startswith("http"):
        url = "https://" + url
    base = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(url))
    status, body, final = get(url)
    checks = []
    def add(name, ok, fix, weight=1):
        checks.append({"name": name, "ok": bool(ok), "fix": fix, "weight": weight})
    add("Site loads", status == 200, "Homepage did not return 200.", 2)
    add("HTTPS", final.startswith("https://"), "Serve the site over HTTPS and redirect http to https.", 2)
    low = body.lower()
    add("Title tag", re.search(r"<title>[^<]{3,}</title>", low), "Add a descriptive <title>.")
    add("Meta description", 'name="description"' in low or "name='description'" in low, "Add a meta description (150 chars).")
    add("Mobile viewport", 'name="viewport"' in low, "Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">.")
    add("Open Graph tags", 'property="og:title"' in low and 'property="og:image"' in low, "Add og:title, og:description and og:image so links preview on X.")
    add("Structured data (JSON-LD)", "application/ld+json" in low, "Add JSON-LD schema (Organization / SoftwareApplication).")
    add("Canonical URL", 'rel="canonical"' in low, "Add <link rel=\"canonical\">.")
    s, robots, _ = get(base + "/robots.txt", 50_000)
    add("robots.txt", s == 200 and ("user-agent" in robots.lower()), "Add /robots.txt with a Sitemap line.")
    s, sm, _ = get(base + "/sitemap.xml", 50_000)
    add("sitemap.xml", s == 200 and ("<urlset" in sm or "<sitemapindex" in sm), "Publish /sitemap.xml.")
    s, llms, _ = get(base + "/llms.txt", 50_000)
    add("llms.txt (AI search)", s == 200 and len(llms.strip()) > 20 and "<html" not in llms.lower(), "Add /llms.txt so ChatGPT, Perplexity and Claude can read you.")
    # passive secret check: homepage HTML + same-origin JS bundles it already loads
    blobs = [body]
    for src in re.findall(r'<script[^>]+src="([^"]+)"', body)[:8]:
        js = urllib.parse.urljoin(final, src)
        if urllib.parse.urlparse(js).netloc == urllib.parse.urlparse(final).netloc:
            blobs.append(get(js, 3_000_000)[1])
    leaks = sorted({k for k, p in SECRET_PATTERNS.items() for b in blobs if re.search(p, b)})
    add("No secret keys in public code", not leaks, "Secret-looking key shipped to the browser ({}). Rotate it now and move it server-side.".format(", ".join(leaks) or "-"), 3)
    total = sum(c["weight"] for c in checks)
    got = sum(c["weight"] for c in checks if c["ok"])
    pct = round(100 * got / total)
    grade = "A" if pct >= 90 else "B" if pct >= 80 else "C" if pct >= 70 else "D" if pct >= 60 else "F"
    if leaks: grade = "F"
    return {"url": base, "score": pct, "grade": grade, "checks": checks,
            "scanned_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}

def main():
    urls = [l.strip() for l in SITES.read_text().splitlines() if l.strip() and not l.startswith("#")]
    urls += [u for u in sys.argv[1:]]
    old = json.loads(DATA.read_text()) if DATA.exists() else {"sites": {}, "runs": []}
    for u in dict.fromkeys(urls):
        r = scan(u)
        old["sites"][r["url"]] = r
        print(r["grade"], r["score"], r["url"])
        time.sleep(1)
    old["runs"] = ([{"at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "scanned": len(urls)}] + old["runs"])[:50]
    DATA.write_text(json.dumps(old, indent=1))

if __name__ == "__main__":
    main()
