import contextlib
import http.server
import io
import json
import threading
import subprocess
import sys
from pathlib import Path
import unittest

from audit import Auditor, Fetcher, Robots, Response, crawl_candidate, main, origin, sitemap_parse, url

BASE = "https://example.test"
HTML = b"""<!doctype html><html><head>
<title>Example Store</title><meta name="description" content="A store">
<link rel="canonical" href="/">
</head><body><h1>Welcome</h1><a href="/product/a">A</a>
<a href="/broken">Missing</a><a href="/checkout">Checkout</a>
<a href="https://another.test/">External</a></body></html>"""
XML = b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.test/product/a</loc></url></urlset>'

class Mock:
    def __init__(self, mapping):
        self.mapping = mapping
        self.called = []

    def __call__(self, value):
        self.called.append(value)
        return self.mapping.get(value, Response(value, 404))

def response(path, body, content_type="text/html", code=200, **headers):
    return Response(BASE + path, code, {"content-type":content_type, **headers}, body)

class UnitTests(unittest.TestCase):
    def test_url(self):
        self.assertEqual(url("https://EXAMPLE.test:443#anchor"), BASE + "/")
        self.assertEqual(origin(BASE + "/abc"), BASE)
        for invalid in ("file:///tmp/x", "https://user:pass@example.test", "https://example.test:bad", "https://exa mple.test"):
            with self.assertRaises(ValueError):
                url(invalid)

    def test_robots_specificity(self):
        r = Robots.parse("User-agent: *\nDisallow: /private*\nAllow: /private/public$\nUser-agent: Googlebot\nDisallow: /product\nSitemap: https://example.test/sitemap.xml")
        self.assertTrue(r.allowed(BASE + "/private/public", "StorefrontSEOAuditor"))
        self.assertFalse(r.allowed(BASE + "/private/public/x", "StorefrontSEOAuditor"))
        self.assertFalse(r.allowed(BASE + "/product/a", "Googlebot"))
        self.assertTrue(r.allowed(BASE + "/product/a", "Bingbot"))
        self.assertEqual(r.sitemaps, [BASE + "/sitemap.xml"])

    def test_robots_tie_and_group(self):
        r = Robots.parse("User-agent: *\nDisallow: /a\nAllow: /a\nUser-agent: Azurebot\nUser-agent: Bingbot\nDisallow: /")
        self.assertTrue(r.allowed(BASE + "/a", "Auditor"))
        self.assertFalse(r.allowed(BASE + "/a", "Bingbot"))

    def test_sitemap(self):
        self.assertEqual(sitemap_parse(XML), ("urlset", [BASE + "/product/a"]))
        with self.assertRaises(ValueError):
            sitemap_parse(b"<html/>")
        with self.assertRaises(ValueError):
            sitemap_parse(b"<!DOCTYPE a><urlset/>")

    def test_scope_and_findings(self):
        mock = Mock({
            BASE+"/robots.txt": response("/robots.txt", b"User-agent: *\nDisallow: /checkout\n", "text/plain"),
            BASE+"/": response("/", HTML),
            BASE+"/sitemap.xml": response("/sitemap.xml", XML, "application/xml"),
            BASE+"/product/a": response("/product/a", b"<html><head><title>A</title><meta name='robots' content='noindex'></head></html>"),
        })
        report = Auditor(BASE, mock).run()
        self.assertEqual(report.sitemap_urls, 1)
        self.assertEqual(report.sampled_links, 1)
        self.assertNotIn(BASE+"/checkout", mock.called)
        self.assertNotIn("https://another.test/", mock.called)
        self.assertEqual(mock.called.count(BASE+"/product/a"), 1)
        codes = {f.code for f in report.findings}
        self.assertIn("noindex", codes)
        self.assertIn("url_unavailable", codes)
        self.assertIn("description_missing", codes)

    def test_403_sitemap(self):
        mock = Mock({BASE+"/robots.txt":response("/robots.txt",b"User-agent: *\n", "text/plain"),
                     BASE+"/":response("/",HTML),
                     BASE+"/sitemap.xml":response("/sitemap.xml",b"",code=403)})
        report = Auditor(BASE,mock,link_limit=0).run()
        self.assertIn("sitemap_unavailable",[f.code for f in report.findings])
        self.assertEqual(report.sitemap_urls, 0)
        self.assertTrue(any(f.severity=="error" and "HTTP 403" in f.detail for f in report.findings))

    def test_robot_403_stops(self):
        mock = Mock({BASE+"/robots.txt":response("/robots.txt",b"",code=403)})
        report = Auditor(BASE,mock).run()
        self.assertEqual(mock.called,[BASE+"/robots.txt"])
        self.assertEqual(report.crawler_policy["Googlebot"], "unknown")

    def test_auditor_disallowed(self):
        mock = Mock({BASE+"/robots.txt":response("/robots.txt",b"User-agent: StorefrontSEOAuditor\nDisallow: /", "text/plain")})
        report = Auditor(BASE,mock).run()
        self.assertEqual(mock.called,[BASE+"/robots.txt"])
        self.assertIn("robots_page_skip",[f.code for f in report.findings])

    def test_sitemap_index_bounded(self):
        index = b'<sitemapindex><sitemap><loc>https://example.test/child.xml</loc></sitemap><sitemap><loc>https://other.test/no.xml</loc></sitemap></sitemapindex>'
        mock = Mock({BASE+"/robots.txt":response("/robots.txt",b"", "text/plain"),
                     BASE+"/":response("/",HTML),
                     BASE+"/sitemap.xml":response("/sitemap.xml",index,"application/xml"),
                     BASE+"/child.xml":response("/child.xml",XML,"application/xml"),
                     BASE+"/product/a":response("/product/a",HTML)})
        report = Auditor(BASE,mock,link_limit=0).run()
        self.assertEqual(report.sitemap_urls,1)
        self.assertNotIn("https://other.test/no.xml", mock.called)

    def test_skip_sensitive_links(self):
        self.assertFalse(crawl_candidate(BASE+"/cart/add"))
        self.assertFalse(crawl_candidate(BASE+"/content?token=123"))
        self.assertTrue(crawl_candidate(BASE+"/product/shirt"))

class Fixture(http.server.BaseHTTPRequestHandler):
    visited = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.visited.append((self.path,self.headers.get("User-Agent")))
        data = {
            "/robots.txt": (200,"text/plain",b"User-agent: *\nDisallow: /private/"),
            "/": (200,"text/html",b'<html><head><title>Fixture Shop</title><meta name="description" content="A test"><link rel="canonical" href="/"></head><body><h1>Test</h1><a href="/bad">Bad</a><a href="/private/x">Skip</a></body></html>'),
            "/sitemap.xml": (200,"application/xml",b"<urlset/>"),
            "/bad": (404,"text/plain",b"not found"),
        }
        if self.path in ("/redirect", "/same-redirect"):
            self.send_response(302)
            self.send_header("Location", "https://example.test/" if self.path == "/redirect" else "/private/x")
            self.end_headers()
            return
        if self.path == "/rate-limit":
            self.send_response(429)
            self.end_headers()
            return
        status,kind,body = data.get(self.path,(404,"text/plain",b"not found"))
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.end_headers()
        self.wfile.write(body)

class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1",0),Fixture)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def test_cli_json(self):
        Fixture.visited.clear()
        stream=io.StringIO()
        with contextlib.redirect_stdout(stream):
            result=main([self.base,"--json","--pages","2","--links","3"])
        body=json.loads(stream.getvalue())
        self.assertEqual(result,1)
        self.assertEqual(body["target"],self.base+"/")
        self.assertEqual(body["pages"][0]["title"],"Fixture Shop")
        self.assertNotIn("/private/x",[x[0] for x in Fixture.visited])
        self.assertTrue(all(ua.startswith("StorefrontSEOAuditor/") for _,ua in Fixture.visited))

    def test_cli_process(self):
        proc = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / "audit.py"), self.base, "--json", "--pages", "1", "--links", "0"], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["pages"][0]["title"], "Fixture Shop")

    def test_rate_limit_stops_later_requests(self):
        Fixture.visited.clear()
        fetch = Fetcher(self.base,delay=0)
        self.assertEqual(fetch(self.base+"/rate-limit").status, 429)
        self.assertIn("Skipped after HTTP 429", fetch(self.base+"/").error)
        self.assertEqual([p for p,_ in Fixture.visited], ["/rate-limit"])

    def test_redirect_respects_policy(self):
        Fixture.visited.clear()
        fetch = Fetcher(self.base,delay=0)
        fetch.set_policy(lambda target: "/private/" not in target)
        self.assertEqual(fetch(self.base+"/same-redirect").status,302)
        self.assertNotIn("/private/x",[p for p,_ in Fixture.visited])

    def test_redirect_stays_on_site(self):
        fetch=Fetcher(self.base,delay=0)
        r=fetch(self.base+"/redirect")
        self.assertEqual(r.status,302)
        self.assertIn("Cross-origin",r.error)

if __name__=="__main__":
    unittest.main()
