#!/usr/bin/env python3
"""Conservative, read-only storefront SEO audit (Python standard library)."""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import gzip
import http.client
from html.parser import HTMLParser
import io
import json
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import xml.etree.ElementTree as ET

VERSION = "0.1.0"
USER_AGENT = f"StorefrontSEOAuditor/{VERSION}"
MAX_BODY = 2_000_000
CRAWLERS = ("Googlebot", "Bingbot", "OAI-SearchBot", "Claude-SearchBot")

def url(value: str, base: str = "") -> str:
    if not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("empty or invalid URL")
    p = urlsplit(urljoin(base, value) if base else value)
    if p.scheme.lower() not in ("http", "https") or not p.hostname or p.username or p.password:
        raise ValueError("use an absolute HTTP(S) URL without credentials")
    if "\\" in p.netloc or any(c.isspace() for c in p.netloc):
        raise ValueError("invalid hostname")
    # Accessing port validates invalid values.
    port = p.port
    host = p.hostname.encode("idna").decode("ascii").lower()
    if ":" in host:
        host = "[" + host + "]"
    scheme = p.scheme.lower()
    if port and not (scheme == "https" and port == 443 or scheme == "http" and port == 80):
        host += ":" + str(port)
    return urlunsplit((scheme, host, p.path or "/", p.query, ""))

def origin(value: str) -> str:
    p = urlsplit(url(value))
    return f"{p.scheme}://{p.netloc}"

def target_path(value: str) -> str:
    p = urlsplit(value)
    return (p.path or "/") + ("?" + p.query if p.query else "")

def safe_link(value: str, base: str, allowed: str) -> str | None:
    try:
        result = url(value, base)
        return result if origin(result) == allowed else None
    except (ValueError, UnicodeError):
        return None

def crawl_candidate(value: str) -> bool:
    """Avoid obvious application actions, authenticated areas, and private queries."""
    p = urlsplit(value)
    path = p.path.lower()
    if re.search(r"/(?:cart|checkout|account|accounts|login|logout|sign-in|signin|register|signup|wishlist|admin|orders|order-success|api|delete|remove)(?:/|$)", path):
        return False
    if p.query and re.search(r"(?:^|&)(?:token|code|key|password|secret|session|auth|delete|remove|action|add-to-cart)=", p.query, re.I):
        return False
    return True

@dataclass
class Response:
    url: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    error: str = ""

    def text(self) -> str:
        match = re.search(r"charset=([\w.-]+)", self.headers.get("content-type", ""), re.I)
        try:
            return self.body.decode(match.group(1) if match else "utf-8", "replace")
        except LookupError:
            return self.body.decode("utf-8", "replace")

class SameOriginRedirect(HTTPRedirectHandler):
    max_redirections = 4
    max_repeats = 1

    def __init__(self, allowed: str):
        self.allowed = allowed
        self.policy = lambda _: True

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirect = safe_link(newurl, req.full_url, self.allowed)
        if not redirect:
            raise HTTPError(req.full_url, code, "Cross-origin redirect not followed", headers, fp)
        if not crawl_candidate(redirect) or not self.policy(redirect):
            raise HTTPError(req.full_url, code, "Redirect to excluded or robots-disallowed URL not followed", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, redirect)

class Fetcher:
    """One read-only request per unique URL; bounded data and no retries."""
    def __init__(self, allowed: str, timeout: float = 12, delay: float = .3):
        self.redirect = SameOriginRedirect(allowed)
        self.opener = build_opener(self.redirect)
        self.allowed = allowed
        self.timeout = timeout
        self.delay = delay
        self.cache: dict[str, Response] = {}
        self.last_request = 0.0
        self.rate_limited = False

    def set_policy(self, policy):
        self.redirect.policy = policy

    def __call__(self, value: str) -> Response:
        value = url(value)
        if origin(value) != self.allowed:
            return Response(value, error="Off-site URL intentionally skipped")
        if value in self.cache:
            return self.cache[value]
        if self.rate_limited:
            return Response(value, error="Skipped after HTTP 429; no retry attempted")
        time.sleep(max(0.0, self.delay - (time.monotonic() - self.last_request)))
        self.last_request = time.monotonic()
        request = Request(value, headers={"User-Agent": USER_AGENT, "Accept": "*/*",
                                          "Accept-Encoding": "identity"})
        try:
            with self.opener.open(request, timeout=self.timeout) as res:
                body = res.read(MAX_BODY + 1)
                headers = {k.lower(): v for k, v in res.headers.items()}
                if len(body) > MAX_BODY:
                    result = Response(res.geturl(), res.status, headers, error="Body exceeds 2 MB limit")
                else:
                    if headers.get("content-encoding", "").lower() == "gzip" or body[:2] == b"\x1f\x8b":
                        with gzip.GzipFile(fileobj=io.BytesIO(body)) as gz:
                            body = gz.read(MAX_BODY + 1)
                        if len(body) > MAX_BODY:
                            result = Response(res.geturl(), res.status, headers, error="Decompressed body exceeds limit")
                        else:
                            result = Response(res.geturl(), res.status, headers, body)
                    else:
                        result = Response(res.geturl(), res.status, headers, body)
        except HTTPError as exc:
            if exc.code == 429:
                self.rate_limited = True
            result = Response(value, exc.code, {k.lower(): v for k, v in exc.headers.items()},
                              error=str(exc.reason))
            exc.close()
        except (URLError, TimeoutError, OSError, ValueError, http.client.HTTPException, EOFError) as exc:
            result = Response(value, error=str(exc))
        self.cache[value] = result
        return result

@dataclass
class Rule:
    allow: bool
    pattern: str

@dataclass
class Robots:
    groups: list[tuple[list[str], list[Rule]]] = field(default_factory=list)
    sitemaps: list[str] = field(default_factory=list)

    @classmethod
    def parse(cls, text: str) -> "Robots":
        result = cls()
        agents, rules = [], []
        saw_rules = False
        for raw in text.lstrip("\ufeff").splitlines():
            line = raw.split("#", 1)[0].strip()
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            key, value = key.strip().lower(), value.strip()
            if key == "sitemap" and value:
                result.sitemaps.append(value)
            elif key == "user-agent" and value:
                if agents and saw_rules:
                    result.groups.append((agents, rules))
                    agents, rules, saw_rules = [], [], False
                agents.append(value.lower())
            elif key in ("allow", "disallow") and agents:
                saw_rules = True
                if value:
                    rules.append(Rule(key == "allow", value))
        if agents:
            result.groups.append((agents, rules))
        return result

    def allowed(self, value: str, agent: str) -> bool:
        """Common robots wildcard and end-anchor rules; most specific match wins."""
        agent = agent.lower()
        candidates = []
        for names, rules in self.groups:
            matches = [len(n) for n in names if n != "*" and agent.startswith(n)]
            if matches:
                candidates.append((max(matches), rules))
            elif "*" in names:
                candidates.append((0, rules))
        if not candidates:
            return True
        best_group = max(n for n, _ in candidates)
        path = target_path(value)
        matched = []
        for specificity, rules in candidates:
            if specificity != best_group:
                continue
            for rule in rules:
                ends = rule.pattern.endswith("$")
                raw = rule.pattern[:-1] if ends else rule.pattern
                # Split and escape literals; wildcard may match zero characters.
                expression = "^" + ".*".join(re.escape(part) for part in raw.split("*")) + ("$" if ends else "")
                if re.search(expression, path):
                    matched.append((len(raw.replace("*", "")), rule.allow))
        return max(matched)[1] if matched else True

class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.description = ""
        self.robots: list[str] = []
        self.canonicals: list[str] = []
        self.links: list[str] = []
        self.h1 = 0
        self._in_title = False
        self._in_head = True

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "body":
            self._in_head = False
        if tag == "title":
            self._in_title = True
        elif tag == "h1":
            self.h1 += 1
        elif tag == "meta" and self._in_head:
            name = (a.get("name") or "").lower()
            content = a.get("content") or ""
            if name == "description" and not self.description:
                self.description = content.strip()
            elif name in ("robots", "googlebot", "bingbot"):
                self.robots.append(f"{name}: {content.strip()}")
        elif tag == "link" and self._in_head and "canonical" in (a.get("rel") or "").lower().split():
            if a.get("href"):
                self.canonicals.append(a["href"])
        elif tag == "a" and a.get("href") and not a["href"].startswith("#"):
            self.links.append(a["href"])

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag == "head":
            self._in_head = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data

def sitemap_parse(body: bytes) -> tuple[str, list[str]]:
    """Parse standard XML sitemap/index; DTDs and entities aren't supported."""
    if re.search(br"<!\s*(DOCTYPE|ENTITY)", body, re.I):
        raise ValueError("DTD or entity declarations are not supported")
    root = ET.fromstring(body)
    local = lambda n: n.rsplit("}", 1)[-1]
    kind = local(root.tag)
    if kind not in ("sitemapindex", "urlset"):
        raise ValueError(f"unexpected root element: {kind}")
    child = "sitemap" if kind == "sitemapindex" else "url"
    locs = []
    for item in root:
        if local(item.tag) != child:
            continue
        for tag in item:
            if local(tag.tag) == "loc" and tag.text and tag.text.strip():
                locs.append(tag.text.strip())
                break
    return kind, locs

@dataclass
class Finding:
    severity: str
    code: str
    url: str
    detail: str

@dataclass
class Report:
    target: str
    user_agent: str = USER_AGENT
    findings: list[Finding] = field(default_factory=list)
    requests: list[dict] = field(default_factory=list)
    crawler_policy: dict[str, str] = field(default_factory=dict)
    pages: list[dict] = field(default_factory=list)
    sitemap_urls: int = 0
    sampled_links: int = 0

    def add(self, severity, code, value, detail):
        self.findings.append(Finding(severity, code, value, detail))

    def result(self) -> dict:
        result = asdict(self)
        result["counts"] = {level: sum(f.severity == level for f in self.findings)
                            for level in ("error", "warning", "info")}
        return result

class Auditor:
    def __init__(self, target: str, fetch, page_limit: int = 10, sitemap_limit: int = 4,
                 link_limit: int = 10):
        self.target = url(target)
        self.origin = origin(self.target)
        self.fetch = fetch
        self.page_limit = page_limit
        self.sitemap_limit = sitemap_limit
        self.link_limit = link_limit
        self.report = Report(self.target)
        self.responses = {}
        self.robots: Robots | None = None
        self.robots_known = False

    def request(self, value: str, kind: str) -> Response:
        if value not in self.responses:
            r = self.fetch(value)
            self.responses[value] = r
            self.report.requests.append({"url": value, "final_url": r.url,
                "kind": kind, "status": r.status, "error": r.error})
        return self.responses[value]

    def allowed(self, value: str) -> bool:
        return self.robots_known and (self.robots is None or self.robots.allowed(value, "StorefrontSEOAuditor"))

    def check_robots(self):
        value = self.origin + "/robots.txt"
        r = self.request(value, "robots")
        if r.status == 200 and not r.error:
            if "text/html" in r.headers.get("content-type", "").lower():
                self.report.add("warning", "robots_html", value, "robots.txt returned HTML; crawl rules unknown. Further page requests skipped.")
            else:
                self.robots = Robots.parse(r.text())
                self.robots_known = True
        elif r.status in (404, 410):
            self.robots_known = True
            self.report.add("info", "robots_missing", value, "No robots.txt found.")
        else:
            self.report.add("error", "robots_unavailable", value, f"HTTP {r.status if r.status is not None else 'unavailable'}: {r.error}. Further page requests skipped.")
        for agent in CRAWLERS:
            state = "unknown" if not self.robots_known else (
                "allowed by robots.txt" if self.robots is None or self.robots.allowed(self.target, agent)
                else "disallowed by robots.txt")
            self.report.crawler_policy[agent] = state
            if state == "disallowed by robots.txt":
                self.report.add("warning", "crawler_disallowed", self.target, agent + " is disallowed by the published rules.")

    def sitemap_pages(self) -> list[str]:
        pending = self.robots.sitemaps[:] if self.robots and self.robots.sitemaps else [self.origin + "/sitemap.xml"]
        seen, pages = set(), set()
        ordered = []
        while pending and len(seen) < self.sitemap_limit:
            source = pending.pop(0)
            value = safe_link(source, self.target, self.origin)
            if not value:
                self.report.add("info", "external_sitemap_skipped", self.target, "A cross-origin or invalid sitemap URL was skipped.")
                continue
            if value in seen:
                continue
            seen.add(value)
            if not self.allowed(value):
                self.report.add("warning", "robots_sitemap_skip", value, "Auditor not permitted to fetch this sitemap.")
                continue
            r = self.request(value, "sitemap")
            if r.status != 200 or r.error:
                level = "error" if r.status == 403 or r.status is None or (r.status and r.status >= 500) else "warning"
                self.report.add(level, "sitemap_unavailable", value, f"HTTP {r.status if r.status is not None else 'unavailable'}: {r.error}")
                continue
            try:
                kind, locs = sitemap_parse(r.body)
            except (ValueError, ET.ParseError) as exc:
                self.report.add("error", "sitemap_invalid", value, str(exc))
                continue
            if kind == "sitemapindex":
                if len(locs) > 1000:
                    self.report.add("info", "sitemap_index_truncated", value, "Only the first 1000 index entries are considered.")
                pending.extend(locs[:1000])
            else:
                for loc in locs:
                    page = safe_link(loc, value, self.origin)
                    if page and page not in pages and crawl_candidate(page):
                        pages.add(page)
                        ordered.append(page)
                if not locs:
                    self.report.add("warning", "sitemap_empty", value, "This sitemap has no URL entries.")
        if pending:
            self.report.add("info", "sitemap_limit", self.target, "Sitemap crawl budget reached; counts represent sampled XML files.")
        self.report.sitemap_urls = len(ordered)
        return ordered

    def check_page(self, value: str, source: str = "page") -> PageParser | None:
        if not crawl_candidate(value):
            self.report.add("warning", "excluded_page", value, "Skipped an account, checkout, API or action-like URL.")
            return None
        if not self.allowed(value):
            self.report.add("warning", "robots_page_skip", value, "Skipped by auditor because robots rules prohibit or cannot be verified.")
            return None
        r = self.request(value, source)
        if r.status is None or r.status >= 400 or r.error:
            severity = "error" if r.status is None or r.status == 403 or (r.status and r.status >= 500) or source == "link" else "warning"
            self.report.add(severity, "url_unavailable", value, f"HTTP {r.status if r.status is not None else 'unavailable'}: {r.error}")
            return None
        if r.status < 200 or r.status >= 300:
            self.report.add("warning", "url_non_success", value, f"HTTP {r.status}; not treated as a successful page.")
            return None
        if r.url != value:
            self.report.add("info", "redirect", value, "Redirected to " + r.url)
        mime = r.headers.get("content-type", "").lower()
        if "text/html" not in mime and "application/xhtml+xml" not in mime:
            self.report.add("info", "not_html", value, "Page returned non-HTML content; metadata checks skipped.")
            return None
        parser = PageParser()
        parser.feed(r.text())
        title = " ".join(parser.title.split())
        canon = [urljoin(r.url, x) for x in parser.canonicals]
        header = r.headers.get("x-robots-tag", "")
        robots_text = " | ".join(parser.robots + ([f"X-Robots-Tag: {header}"] if header else []))
        self.report.pages.append({"url": value, "final_url": r.url, "title": title,
            "description": parser.description, "canonical": canon, "robots": robots_text, "h1_count": parser.h1})
        if not title:
            self.report.add("warning", "title_missing", value, "No title in raw HTML.")
        if not parser.description:
            self.report.add("warning", "description_missing", value, "No meta description in raw HTML.")
        if not canon:
            self.report.add("info", "canonical_missing", value, "No canonical link in raw HTML.")
        if len(canon) > 1:
            self.report.add("warning", "canonical_multiple", value, "Multiple canonical links found.")
        for part in canon:
            if not safe_link(part, r.url, self.origin):
                self.report.add("warning", "canonical_offsite", value, "Canonical points to another origin or invalid URL.")
        if re.search(r"(?:^|[\s:,;|])(?:noindex|none)(?:$|[\s;,|])", robots_text, re.I):
            self.report.add("warning", "noindex", value, "Found noindex/none in robots metadata or header. Review if intentional.")
        if parser.h1 == 0:
            self.report.add("info", "h1_missing", value, "No H1 in raw HTML (may be client-rendered).")
        return parser

    def run(self) -> Report:
        self.check_robots()
        if not self.robots_known:
            return self.report
        if hasattr(self.fetch, "set_policy"):
            self.fetch.set_policy(self.allowed)
        first = self.check_page(self.target)
        candidates = self.sitemap_pages()
        seen = {self.target}
        for value in candidates:
            if len(seen) >= self.page_limit:
                break
            if value not in seen:
                seen.add(value)
                self.check_page(value, "sitemap_page")
        if first:
            base = self.responses[self.target].url
            for href in first.links:
                value = safe_link(href, base, self.origin)
                if not value or value in seen or not crawl_candidate(value):
                    continue
                if self.report.sampled_links >= self.link_limit:
                    break
                seen.add(value)
                self.report.sampled_links += 1
                self.check_page(value, "link")
        self.report.add("info", "limitations", self.target,
                        "Raw HTTP/HTML only. No JS rendering, robot impersonation, search-engine verification, or ranking guarantee.")
        return self.report

def print_report(report: Report):
    counts = report.result()["counts"]
    print(f"Storefront SEO Auditor {VERSION}\nTarget: {report.target}")
    print(f"Requests: {len(report.requests)} | sitemap URLs observed: {report.sitemap_urls} | sampled page links: {report.sampled_links}")
    for agent, policy in report.crawler_policy.items():
        print(f"  {agent}: {policy}")
    for f in report.findings:
        print(f"[{f.severity.upper()}] {f.code}: {f.url}\n  {f.detail}")
    print(f"Summary: {counts['error']} errors, {counts['warning']} warnings, {counts['info']} notes.")

def bounded_int(lo: int, hi: int):
    def parse(value):
        number = int(value)
        if not lo <= number <= hi:
            raise argparse.ArgumentTypeError(f"choose a number from {lo} to {hi}")
        return number
    return parse

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("url", help="Website or page URL, including https://")
    p.add_argument("--pages", type=bounded_int(1, 50), default=10, help="maximum sitemap/page samples including starting page")
    p.add_argument("--sitemaps", type=bounded_int(1, 10), default=4, help="maximum sitemap files")
    p.add_argument("--links", type=bounded_int(0, 50), default=10, help="maximum additional links from starting page")
    p.add_argument("--timeout", type=bounded_int(1, 60), default=12, help="HTTP timeout seconds")
    p.add_argument("--json", action="store_true", help="write machine-readable JSON instead of console summary")
    p.add_argument("--version", action="version", version=VERSION)
    a = p.parse_args(argv)
    try:
        target = url(a.url)
    except (ValueError, UnicodeError) as exc:
        p.error(str(exc))
    report = Auditor(target, Fetcher(origin(target), a.timeout), a.pages, a.sitemaps, a.links).run()
    if a.json:
        print(json.dumps(report.result(), indent=2, ensure_ascii=False))
    else:
        print_report(report)
    return 1 if any(f.severity == "error" for f in report.findings) else 0

if __name__ == "__main__":
    sys.exit(main())
