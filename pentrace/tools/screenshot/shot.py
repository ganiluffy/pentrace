"""Built-in screenshot: headless Chromium via Playwright, every request scope-checked.

Run by PENTRACE as a job (python -m pentrace.tools.screenshot.shot --url URL --output FILE).
Playwright does not route redirect hops the browser follows by itself, so this fetches each
request with redirects off, checks the Location against scope.json, and feeds the browser
either the final in-scope response or a block page. Service workers are blocked so nothing
bypasses the router.
"""

import argparse
import html
import sys
from pathlib import Path
from urllib.parse import urljoin

from playwright.sync_api import Route, sync_playwright

from pentrace.tools.httpsec.scopefile import Scope

MAX_REDIRECTS = 5


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="screenshot")
    ap.add_argument("--url", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args(argv)
    scope = Scope()
    blocked: list[str] = []

    def guard(route: Route) -> None:
        url = route.request.url
        if url.startswith(("data:", "blob:")):
            route.continue_()
            return
        for _ in range(MAX_REDIRECTS + 1):
            d = scope.check(url)
            if not d.allowed:
                blocked.append(url)
                print(f"BLOCKED {url} - {d.reason}", flush=True)
                if route.request.is_navigation_request():
                    body = f"<h1>Blocked by PENTRACE</h1><p>{html.escape(url)} is out of scope.</p>"
                    route.fulfill(status=403, content_type="text/html", body=body)
                else:
                    route.abort("blockedbyclient")
                return
            resp = route.fetch(url=url, max_redirects=0)
            loc = resp.headers.get("location")
            if not (300 <= resp.status < 400 and loc):
                route.fulfill(response=resp)
                return
            url = urljoin(url, loc)
            if route.request.is_navigation_request() and scope.check(url).allowed:
                # a real navigation, so relative links resolve against the new URL and the
                # next request comes back through this router
                refresh = f'<meta http-equiv="refresh" content="0;url={html.escape(url)}">'
                route.fulfill(status=200, content_type="text/html", body=refresh)
                return
        route.abort("blockedbyclient")  # redirect loop

    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(ignore_https_errors=True, service_workers="block")
        ctx.route("**/*", guard)
        page = ctx.new_page()
        try:
            page.goto(args.url, wait_until="load", timeout=30_000)
            page.wait_for_timeout(1500)  # let the meta-refresh hop and late scripts settle
        except Exception as e:  # noqa: BLE001 - a partial page is still worth capturing
            print(f"WARNING {e}", flush=True)
        page.screenshot(path=args.output, full_page=True)
        print(f"FOUND {page.url} -> {Path(args.output).name}", flush=True)
        browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
