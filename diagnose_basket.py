"""
diagnose_basket.py — Dump the RAW, unfiltered browser_network_requests
listing around an Add-to-Basket click.

Why: the full scan shows "Add to Basket" being clicked repeatedly and
the explorer later viewing a non-empty /basket page, but ZERO basket-
related network traffic anywhere in the ingested payloads — not even
in the raw listing we'd otherwise filter. Rather than keep guessing
from log text (does the click not fire a real request at all? does it
fire but get lost before we parse it? is it a timing issue?), this
calls browser._call("browser_network_requests", {}) directly — the
exact same internal method dump_schema.py used earlier in this project
to settle an equivalent uncertainty — to see precisely what Playwright
observed, with none of our own parsing/filtering in the way.
"""

import asyncio
from mcp_client import PlaywrightMCPClient


async def main():
    async with PlaywrightMCPClient(headless=False) as browser:
        await browser.navigate("http://localhost:3000")
        await browser.wait_for_load()

        # Best-effort dismiss of the welcome dialog / cookie banner —
        # not trying to be clever here, just clearing the way.
        try:
            await browser.evaluate_js("""
                (() => {
                    document.querySelectorAll('button').forEach(b => {
                        const t = (b.textContent || '').toLowerCase();
                        if (t.includes('dismiss') || t.includes('ok')) b.click();
                    });
                })()
            """)
        except Exception:
            pass
        await browser.wait_for_load()

        print("=== BEFORE click: raw network listing ===")
        before = await browser._call("browser_network_requests", {})
        print(before)
        print()

        # Click the first visible "Add to Basket" button directly via
        # JS, bypassing our own ref-resolution entirely — we only care
        # what network traffic THIS action produces, not whether our
        # own click() wrapper can locate the element correctly.
        clicked = await browser.evaluate_js("""
            (() => {
                const btn = [...document.querySelectorAll('button')]
                    .find(b => (b.getAttribute('aria-label') || '')
                        .toLowerCase().includes('add to basket'));
                if (btn) { btn.click(); return true; }
                return false;
            })()
        """)
        print("Clicked Add to Basket:", clicked)
        await browser.wait_for_load(timeout_ms=3000)

        print()
        print("=== AFTER click: raw network listing ===")
        after = await browser._call("browser_network_requests", {})
        print(after)

        print()
        print("=== Current cookies (is there a session at all?) ===")
        print(await browser.get_cookies())


asyncio.run(main())