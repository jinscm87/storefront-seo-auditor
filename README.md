# Storefront SEO Auditor

A small, transparent, read-only SEO diagnostic tool for online stores and other public websites. It helps owners distinguish a broken sitemap, robots.txt restrictions, missing page metadata, and broken internal links **before** they spend time on ads or submissions to search engines.

**Status:** v0.1.0, initial working prototype. Feedback and reproducible test cases are welcome.

## Quick start

Requires Python 3.10 or newer. No API keys, third-party Python packages, or accounts are required. Run it only on websites you own or have permission to audit.

```sh
python audit.py https://example.com/ --pages 5 --links 10
python audit.py https://example.com/ --pages 5 --links 10 --json > report.json
```

On some systems use `python3` instead of `python`.

### What the tool checks

| Check | Evidence |
|---|---|
| Access | HTTP statuses, network failures, same-origin redirects |
| robots.txt | Fetch status and published allow/disallow rules |
| Crawler policies | Estimated rules for Googlebot, Bingbot, OAI-SearchBot and Claude-SearchBot |
| Sitemaps | XML validation, sitemap indexes, number of observed unique same-origin URLs |
| Raw HTML | Title, description, H1 count, canonical URLs and noindex directives |
| Links | A bounded sample of first-page, same-origin links and their HTTP responses |

Reports offer severity, a stable finding code, relevant URL and detail. JSON includes requests, parsed metadata and counts so users can compare runs or build integrations. Exit codes: `0` no error-level findings; `1` at least one error-level finding; `2` invalid CLI arguments.

## Usage

```
python audit.py --help
python audit.py https://example.com/products --pages 3 --sitemaps 2 --links 5 --timeout 10
```

- `--pages`: maximum sampled target and sitemap pages (default 10).
- `--sitemaps`: maximum distinct sitemap documents (default 4).
- `--links`: maximum additional unique internal links from the starting page (default 10).
- `--timeout`: timeout for individual HTTP operations, seconds (default 12).
- `--json`: machine-readable report to stdout.

The tool uses the clearly identified `StorefrontSEOAuditor/0.1.0` user agent, waits between requests, caches responses, stops after rate limiting, limits compressed and decompressed data to 2 MB, and never tries another identity to get around an error. It stays on the specified origin; cross-origin redirects and sitemaps are skipped. It follows published robots rules, does not execute JavaScript, never logs in, and skips obvious account, checkout, API and action URLs. It is a CLI for trusted local operators, **not** a hardened multi-tenant web crawling service.

A 403 result means that this auditor's request was forbidden; it does not prove that Googlebot, Bingbot or another verified crawler encountered the same result. A robots rule being allowed also does not mean the crawler can access or index a page. Check the actual search-engine webmaster dashboards for that.

### What it does not do

No search engine impersonation, CAPTCHA solving, access-control bypass, automated search submission, credential handling, rating or ranking manipulation, or guaranteed indexing. It reads raw HTML so scripts that render metadata after page load may create incomplete findings; verify them in a normal browser. The robots parser handles common groups, wildcards and end anchors, not all percent-encoding and search-provider-specific edge cases.

### Privacy

Reports can include page URLs, query strings, and published meta content. Do not audit URLs with API keys, session tokens, or personal data; remove sensitive values before sharing reports. Do not publish logs or customer data from a real store.

## Testing

```sh
python -m unittest discover -s tests -v
```

The suite uses controlled fixtures and a short-lived local HTTP server; no outside websites are used in automated tests. It verifies restrictive robots behaviour, sitemap errors, noindex reporting, broken links, scoped redirects, and application-path exclusions.

## Proposed roadmap

- Compare two JSON reports to identify newly introduced errors.
- Add HTML report export and a mobile-friendly summary.
- Improve robots percent-encoding handling and add more structured-data diagnostics.
- Invite maintainers of small storefronts to report real issues and contribute test cases.

## Contributions and license

Released under the MIT License. See `LICENSE` for the terms and `CONTRIBUTING.md` for contribution guidelines.
