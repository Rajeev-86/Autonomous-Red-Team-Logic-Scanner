"""
agents/explorer.py — The Explorer Agent (Planner)

Responsibility:
  Passively map the target application by navigating it like a real user.
  For every view it visits, it:
    1. Captures an accessibility-tree snapshot (200-400 tokens per page)
    2. Uses Gemini to summarise the page and identify interactive elements
    3. Logs the view as a node in the StateGraph
    4. Captures any API traffic and stores payloads in the VectorStore
    5. Follows links / clicks buttons to explore deeper

This is the "happy-path" phase — no attacks are launched here.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from typing import Optional
from urllib.parse import urlsplit

# Common labels for first-load overlay dismiss buttons (onboarding dialogs,
# cookie banners, newsletter popups). A full-page modal backdrop can block
# EVERY other element's clickability until it's gone, so this is handled
# deterministically rather than left entirely to LLM judgement.
_OVERLAY_DISMISS_KEYWORDS = (
    "dismiss", "close", "got it", "accept", "i agree", "continue",
    "skip", "no thanks", "ok", "me want it",
)
_OVERLAY_DISMISS_RE = re.compile(
    r"\b(" + "|".join(re.escape(k) for k in _OVERLAY_DISMISS_KEYWORDS) + r")\b",
    re.IGNORECASE,
)

# After filling in several fields on a page, prioritize finding a button
# like one of these to actually COMPLETE the flow and trigger a real
# request — visiting a form without ever submitting it produces no API
# traffic for the Mutator to work with at all.
_SUBMIT_KEYWORDS = (
    "register", "submit", "sign in", "log in", "login", "confirm",
    "checkout", "save", "update", "proceed", "create account",
)

from agents.base_agent import BaseAgent
from memory.state_graph import StateGraph, ViewNode, ActionEdge
from memory.vector_store import VectorStore
from mcp_client import PlaywrightMCPClient

logger = logging.getLogger("Explorer")


# ── Prompt templates ──────────────────────────────────────────────────────────

_SUMMARISE_PAGE_PROMPT = """
You are a QA engineer cataloguing the functionality of a web application
you have permission to test.
Below is the accessibility tree snapshot of a web page.
Respond with ONLY a JSON object (no markdown):

{{
  "page_summary": "<1-2 sentences describing the page's purpose>",
  "is_authenticated": <true|false>,
  "interactive_elements": [
    {{
      "ref":    "<accessibility ref, e.g. e12>",
      "type":   "button|link|input|select|form",
      "label":  "<human-readable label>",
      "value":  "<current value if input, else null>",
      "priority": <1-5, where 5 = most interesting to test next>
    }}
  ],
  "notes": "<anything noteworthy about this page's functionality>"
}}

Accessibility tree:
{snapshot}
"""

_PICK_NEXT_ACTION_PROMPT = """
You are cataloguing the functionality of a web application you have
permission to test, by clicking through it like a QA engineer would.
You have already visited these URLs:
{visited_urls}
{feedback}
Current page summary: {page_summary}
Available interactive elements:
{elements}

Pick the SINGLE most useful next action to cover functionality you
haven't explored yet.
Respond with ONLY a JSON object:
{{
  "action":    "click|type|navigate|done",
  "ref":       "<element ref, if click/type>",
  "text":      "<text to type, if action is type>",
  "url":       "<URL to navigate to, if action is navigate>",
  "reasoning": "<one-sentence justification>"
}}
Return {{"action": "done"}} ONLY after thoroughly exploring key user flows
(browsing products, adding an item to the basket, registration, login, feedback)
or when reaching the step limit.
"""


class ExplorerAgent(BaseAgent):
    """
    Phase 1: Passive application mapping.

    Navigates the target, builds the state graph, and populates
    the vector store with intercepted API payloads.
    """

    def __init__(
        self,
        browser: PlaywrightMCPClient,
        state_graph: StateGraph,
        vector_store: VectorStore,
    ):
        super().__init__()
        self.browser      = browser
        self.state_graph  = state_graph
        self.vector_store = vector_store
        self._visited_urls: set[str] = set()
        self._current_node_id: Optional[str] = None
        self._failed_refs: dict[str, int] = {}     # ref -> consecutive no-op count
        self._blacklisted_refs: set[str] = set()   # refs given up on entirely
        self._last_action_feedback: str = ""       # fed into the next prompt
        self._filled_refs_this_page: set[str] = set()  # 'type' targets on current page
        self._last_url: Optional[str] = None
        # Every text input seen, grouped by page, for Phase 4 (XSS/SQLi
        # testing) to use afterwards — independent of vector_store/
        # state_graph, so it can't interact with or contaminate either.
        # Keyed by URL; a later (non-empty) capture of the same URL
        # overwrites the earlier one, so a transient bad extraction on a
        # repeat visit can't wipe out a previously-good one.
        self.page_inputs: dict[str, list[dict]] = {}

    # ── Main exploration loop ──────────────────────────────────────────────────

    async def map_application(self, target_url: str, max_steps: int = 50) -> None:
        """
        Entry point: navigate *target_url* and explore up to *max_steps* actions.

        Populates self.state_graph and self.vector_store as side-effects.
        """
        logger.info("Starting exploration of %s (max %d steps)", target_url, max_steps)

        # Anything the LLM clicks can legitimately navigate off-target —
        # confirmed live: a "Login with Google" button led straight to
        # accounts.google.com's real production sign-in flow, a system
        # we have no authorisation to touch at all, let alone fuzz. The
        # model's own reasoning caught that one and navigated back
        # immediately, but that's a judgment call we shouldn't depend on
        # — a different response could have gone further. This has to be
        # enforced after every action, not guessed at before one, since
        # an OAuth button is only one of many ways a click can leave the
        # target (arbitrary external links, ads, etc.).
        self._target_origin = urlsplit(target_url).netloc

        await self.browser.navigate(target_url)
        await self.browser.wait_for_load()

        # Confirmed live (diagnose_basket.py): basket actions are gated
        # entirely client-side on having an authenticated session — the
        # app fires GET /rest/basket/NaN on load for an anonymous user
        # (NaN because there's no user ID to compute it from), and
        # clicking "Add to Basket" while anonymous produces ZERO network
        # traffic at all, not even a failed/401 attempt. Every run so
        # far has explored entirely anonymously because nothing forces
        # login/registration to happen early enough to matter within
        # the step budget, despite both being nominally "interesting"
        # elements the LLM could pick. This doesn't consume step budget
        # (runs before the loop starts) and doesn't try to fill out the
        # registration form itself — it only guarantees the explorer
        # actually LANDS there early, while there's still plenty of
        # budget left to complete it and still explore the basket
        # afterwards. The existing field-filling + deterministic-submit
        # machinery (already proven on other forms) handles the rest.
        await self.browser.navigate(target_url.rstrip("/") + "/#/register")
        await self.browser.wait_for_load()

        for step in range(max_steps):
            current_url = await self.browser.get_current_url()
            logger.debug("[Step %d] URL: %s", step + 1, current_url)

            if current_url != self._last_url:
                self._filled_refs_this_page.clear()
                self._last_url = current_url

            # ── Snapshot & analyse current view ───────────────────────────
            snapshot   = await self.browser.snapshot()
            page_data  = await self._analyse_page(snapshot)

            if not page_data:
                logger.warning("Gemini returned no page data — skipping step.")
                continue

            # ── Capture network traffic ────────────────────────────────────
            network_requests = await self.browser.get_network_requests()
            await self._ingest_network_requests(network_requests, snapshot)

            # ── Add / update node in state graph ───────────────────────────
            fingerprint = hashlib.sha256(snapshot.encode()).hexdigest()[:16]
            node = ViewNode(
                url=current_url,
                dom_summary=page_data.get("page_summary", ""),
                session_state={"is_authenticated": page_data.get("is_authenticated")},
                structural_fingerprint=fingerprint,
            )
            new_node_id = self.state_graph.add_node(node)

            self._visited_urls.add(current_url)
            self._current_node_id = new_node_id

            # ── Decide next action ─────────────────────────────────────────
            elements = page_data.get("interactive_elements", [])

            # A missing/empty label usually means Gemini caught the
            # element before it was fully revealed/interactive (e.g. a
            # search box still in its collapsed icon-only state, before
            # its "open" toggle was clicked). Earlier this was filtered
            # out entirely, on the theory that an unlabeled candidate
            # can't produce a representative test — but that just made
            # the one real, known vulnerability here (search-box XSS)
            # untestable on every run where exploration happened to
            # leave it collapsed, with no way to recover. Phase 4 now
            # handles this case by clicking the element first to try to
            # reveal it, so these are worth tracking again rather than
            # discarding at the source.
            text_inputs = [
                {"ref": e.get("ref"), "label": e.get("label", "")}
                for e in elements
                if e.get("type") == "input" and e.get("ref")
            ]
            if text_inputs:
                self.page_inputs[current_url] = text_inputs
            logger.debug(
                "[Step %d] %d elements extracted: %s",
                step + 1, len(elements),
                [(e.get("ref"), e.get("label"), e.get("priority")) for e in elements],
            )

            overlay_candidate = self._find_overlay_dismiss_candidate(
                elements, self._blacklisted_refs
            )
            submit_candidate = (
                self._find_submit_candidate(elements, self._blacklisted_refs)
                if len(self._filled_refs_this_page) >= 2 else None
            )

            if overlay_candidate:
                action = {
                    "action": "click",
                    "ref": overlay_candidate.get("ref"),
                    "reasoning": f"Deterministic overlay dismiss: {overlay_candidate.get('label')!r}",
                }
                logger.info(
                    "Pre-empting LLM choice: likely overlay/dismiss button "
                    "detected (ref=%s, label=%r) — clicking it directly "
                    "instead of spending an LLM call on this decision.",
                    overlay_candidate.get("ref"), overlay_candidate.get("label"),
                )
            elif submit_candidate:
                action = {
                    "action": "click",
                    "ref": submit_candidate.get("ref"),
                    "reasoning": (
                        f"Deterministic submit: {submit_candidate.get('label')!r} "
                        f"({len(self._filled_refs_this_page)} field(s) filled on this page)"
                    ),
                }
                logger.info(
                    "Pre-empting LLM choice: %d field(s) filled on this page — "
                    "completing the flow via likely submit button (ref=%s, "
                    "label=%r) instead of navigating away from it.",
                    len(self._filled_refs_this_page),
                    submit_candidate.get("ref"), submit_candidate.get("label"),
                )
            else:
                action = await self._pick_next_action(
                    page_summary=page_data.get("page_summary", ""),
                    elements=elements,
                )

            if not action or action.get("action") == "done":
                if step + 1 < min(30, max_steps):
                    fallback_candidates = [
                        e for e in elements
                        if e.get("priority", 0) >= 2 and e.get("ref") not in self._blacklisted_refs
                    ]
                    if fallback_candidates:
                        action = {
                            "action": "click",
                            "ref": fallback_candidates[0].get("ref"),
                            "reasoning": "Continuing exploration despite early done signal to ensure full coverage",
                        }
                    else:
                        action = {
                            "action": "navigate",
                            "url": target_url,
                            "reasoning": "Navigating back to homepage to explore additional branches",
                        }
                else:
                    logger.info("Explorer: done signal at step %d.", step + 1)
                    break

            logger.debug(
                "[Step %d] action=%s ref=%s text=%s url=%s reasoning=%s",
                step + 1, action.get("action"), action.get("ref"),
                action.get("text"), action.get("url"), action.get("reasoning"),
            )

            prev_node_id = new_node_id
            await self._execute_action(action, elements)
            if action.get("action") == "type" and action.get("ref"):
                self._filled_refs_this_page.add(action["ref"])
            await self.browser.wait_for_load(timeout_ms=2000)

            # Include same-URL structural changes such as SPA dialogs.
            new_url = await self.browser.get_current_url()

            new_netloc = urlsplit(new_url).netloc
            if new_netloc and new_netloc != self._target_origin:
                logger.warning(
                    "Action navigated off-target to %s — this scanner is "
                    "only authorised to test %s. Not following it "
                    "further (e.g. not exploring or interacting with a "
                    "third-party OAuth provider or external link) — "
                    "navigating back immediately.",
                    new_url, target_url,
                )
                await self.browser.navigate(target_url)
                await self.browser.wait_for_load()
                new_url = await self.browser.get_current_url()

            new_snapshot = await self.browser.snapshot()
            new_fingerprint = hashlib.sha256(new_snapshot.encode()).hexdigest()[:16]
            target_node = ViewNode(
                url=new_url,
                dom_summary="",
                session_state={},
                structural_fingerprint=new_fingerprint,
            )
            target_id = self.state_graph.add_node(target_node)

            ref = action.get("ref", "")

            if target_id != prev_node_id:
                edge = ActionEdge(
                    source_id=prev_node_id,
                    target_id=target_id,
                    action_type=action.get("action", "click"),
                    action_ref=ref or action.get("url", ""),
                    payload={},
                )
                try:
                    self.state_graph.add_edge(edge)
                except ValueError:
                    pass  # nodes not in graph yet — skip

                if ref:
                    self._failed_refs.pop(ref, None)
                self._last_action_feedback = ""

            elif ref:
                # Action produced a bare browser-level result but caused no
                # detectable change in the page at all — most likely the
                # target was hidden, disabled, or covered by something else
                # (e.g. a modal sitting on top of it). This is exactly what
                # was happening with the cookie banner being stuck behind
                # the welcome dialog: the click "succeeded" at the protocol
                # level but never reached its target.
                fail_count = self._failed_refs.get(ref, 0) + 1
                self._failed_refs[ref] = fail_count
                logger.warning(
                    "Action on ref=%s had NO visible effect (%d consecutive "
                    "time(s)) — it may be hidden, disabled, or covered by "
                    "another element (e.g. a modal on top of it).",
                    ref, fail_count,
                )
                self._last_action_feedback = (
                    f"IMPORTANT: Your last action ({action.get('action')} on "
                    f"ref={ref}) did NOT change the page at all. That element "
                    f"may be hidden, disabled, or covered by another element "
                    f"(like a modal dialog on top of it) — if there's another "
                    f"dialog or overlay visible, dismiss THAT one first. "
                    f"Try a DIFFERENT element this time — do not repeat "
                    f"ref={ref}."
                )
                if fail_count >= 3:
                    self._blacklisted_refs.add(ref)
                    logger.warning(
                        "ref=%s failed %d times in a row — blacklisting it "
                        "for the rest of this run.", ref, fail_count,
                    )
            else:
                self._last_action_feedback = ""

        logger.info(
            "Exploration complete. %s", self.state_graph.summary()
        )

    @staticmethod
    def _truncate_preserving_dialogs(snapshot: str, limit: int) -> str:
        """
        Truncate the snapshot to `limit` chars, but guarantee any 'dialog'
        block survives regardless of where the cutoff lands.

        Proven root cause of the stuck-on-Welcome-dialog issue: the old
        flat snapshot[:6000] cutoff landed mid-way through a 16-item
        product catalog, hundreds of characters before the Welcome dialog
        (which appears LAST in DOM order here) was ever reached — so
        Gemini never saw it across dozens of exploration steps, even
        though the dialog was blocking every other click at the browser
        level the whole time. Raising the limit alone isn't a durable fix
        (a bigger catalog could do the same thing again); explicitly
        preserving dialog blocks is.
        """
        if len(snapshot) <= limit:
            return snapshot

        lines = snapshot.splitlines()
        dialog_blocks: list[str] = []
        i = 0
        while i < len(lines):
            stripped = lines[i].lstrip()
            if stripped.startswith("- dialog"):
                indent = len(lines[i]) - len(stripped)
                block = [lines[i]]
                i += 1
                while i < len(lines):
                    nxt_stripped = lines[i].lstrip()
                    nxt_indent = len(lines[i]) - len(nxt_stripped)
                    if nxt_stripped and nxt_indent <= indent:
                        break
                    block.append(lines[i])
                    i += 1
                dialog_blocks.append("\n".join(block))
            else:
                i += 1

        truncated = snapshot[:limit]
        missing = [b for b in dialog_blocks if b not in truncated]
        if missing:
            truncated += (
                "\n\n# [dialog(s) present further down the page, included "
                "here so truncation doesn't hide them]\n" + "\n".join(missing)
            )
        return truncated

    @staticmethod
    def _find_overlay_dismiss_candidate(
        elements: list[dict], blacklisted: set[str],
    ) -> Optional[dict]:
        """
        Look for a likely dismiss/close/accept button among the elements
        Gemini already extracted, matching on label text directly rather
        than relying on Gemini's own prioritisation. A first-load overlay
        (onboarding dialog, cookie banner, newsletter popup) is common
        enough — and blocking enough, since its backdrop can intercept
        clicks across the WHOLE page — that it's worth short-circuiting
        straight to it instead of leaving the choice to chance.

        Skips already-blacklisted refs so that if there are TWO stacked
        overlays (e.g. a welcome dialog on top of a cookie banner — exactly
        what's visible in this target), losing the first one to the
        failure-tracking blacklist doesn't stop this from finding the next.
        """
        for e in elements:
            if e.get("ref") in blacklisted:
                continue
            label = str(e.get("label", ""))
            if _OVERLAY_DISMISS_RE.search(label):
                return e
        return None

    @staticmethod
    def _find_submit_candidate(
        elements: list[dict], blacklisted: set[str],
    ) -> Optional[dict]:
        """
        Look for a likely submit/register/login/checkout button once
        several fields have been filled in on the current page. Visiting
        a form's fields without ever clicking its submit button produces
        no mutating API traffic at all — the scanner's actual job needs
        real request/response round trips, not just visited pages, so
        this is worth completing deterministically once a form is clearly
        underway rather than leaving it to LLM judgement on whether to
        finish what it started or wander off to a new page.
        """
        for e in elements:
            if e.get("ref") in blacklisted:
                continue
            # Keyword-only matching false-positived on a form FIELD whose
            # descriptive label happened to contain a submit keyword:
            # "Field to confirm the password" (type=input) matched on
            # "confirm" and got clicked instead of the real submit button
            # — 3 timeouts, then permanently blacklisted, which then made
            # that required field unfillable for the rest of the run and
            # blocked registration from ever completing at all. A field
            # you type into is never the button that submits its own form.
            if e.get("type") in ("input", "select", "form"):
                continue
            label = str(e.get("label", "")).lower()
            if any(k in label for k in _SUBMIT_KEYWORDS):
                return e
        return None

    # ── LLM helpers ───────────────────────────────────────────────────────────

    async def _analyse_page(self, snapshot: str) -> Optional[dict]:
        """Use Gemini to summarise the current page and extract elements."""
        prompt = _SUMMARISE_PAGE_PROMPT.format(
            snapshot=self._truncate_preserving_dialogs(snapshot, limit=20000)
        )
        try:
            # _gemini_generate's default max_tokens (2048) is enough for a
            # typical page but not a busy one: the forgot-password page hit
            # it repeatedly (9 consecutive "Could not extract JSON" steps in
            # one run) because its interactive_elements list is long and
            # verbose, so the JSON gets cut off mid-array and never
            # balances its braces. Worse than just a wasted step — when
            # page_data is None, the loop `continue`s back to re-snapshot
            # the SAME page with no action taken, so a page that reliably
            # overflows the token budget can eat the rest of the step
            # budget in a retry loop instead of ever reaching unvisited
            # pages (e.g. product detail / basket, which is exactly what
            # was missing from this run's captured traffic).
            raw = await self._gemini_generate(
                prompt, model=self.config_model(), max_tokens=4096
            )
            return self._extract_json(raw)
        except Exception as exc:
            logger.error("Page analysis failed: %s", exc)
            return None

    async def _pick_next_action(
        self,
        page_summary: str,
        elements: list[dict],
    ) -> Optional[dict]:
        """Use Gemini to decide the next navigation action."""
        # Filter elements already explored, low priority, or repeatedly inert
        candidates = sorted(
            [
                e for e in elements
                if e.get("priority", 0) >= 2
                and e.get("ref") not in self._blacklisted_refs
            ],
            key=lambda e: -e.get("priority", 0),
        )[:10]

        feedback = f"\n{self._last_action_feedback}\n" if self._last_action_feedback else ""

        prompt = _PICK_NEXT_ACTION_PROMPT.format(
            visited_urls="\n".join(sorted(self._visited_urls)[-20:]),
            feedback=feedback,
            page_summary=page_summary,
            elements=str(candidates),
        )
        try:
            raw = await self._gemini_generate(prompt, model=self.config_model())
            return self._extract_json(raw)
        except Exception as exc:
            logger.error("Next-action selection failed: %s", exc)
            return None

    async def _execute_action(self, action: dict, elements: list[dict]):
        """Dispatch a parsed action dict to the MCP browser client."""
        atype = action.get("action")

        def _get_element_label(ref: str) -> str:
            for e in elements:
                if e.get("ref") == ref:
                    return e.get("label") or e.get("type") or ""
            return ""

        result = None
        if atype == "click":
            ref = action.get("ref", "")
            if ref:
                result = await self.browser.click(ref, _get_element_label(ref))

        elif atype == "type":
            ref  = action.get("ref", "")
            text = action.get("text", "")
            if ref and text:
                result = await self.browser.type_text(ref, text, _get_element_label(ref))

        elif atype == "navigate":
            url = action.get("url", "")
            if url:
                result = await self.browser.navigate(url)

        # Previously discarded entirely — this is the server's own account of
        # what happened (e.g. Playwright actionability errors like "element
        # is not visible because X intercepts pointer events"), which is
        # exactly the ground truth needed to diagnose a silently-inert click.
        logger.debug("Action result: %s", str(result)[:300])

        # Brief pause between actions to avoid overwhelming the app
        await asyncio.sleep(0.5)
        return result

    # ── Network ingestion ──────────────────────────────────────────────────────

    async def _ingest_network_requests(
        self,
        requests: list[dict],
        dom_context: str,
    ) -> None:
        """
        Parse intercepted network requests and store interesting API calls
        in the VectorStore for later Mutator analysis.

        Only stores JSON API calls (ignores static assets, images, etc.).
        """
        for req in requests:
            url     = req.get("url", "")
            method  = req.get("method", "GET")
            body    = req.get("requestBody") or req.get("body") or {}
            status  = req.get("status", 0)
            resp    = req.get("responseBody", "")

            # Skip non-API traffic (static assets, analytics, CDN, etc.)
            if not self._is_api_call(url, method, body):
                continue

            if isinstance(body, str):
                try:
                    import json
                    body = json.loads(body)
                except Exception:
                    body = {"raw": body}

            doc_id = self.vector_store.add_request(
                endpoint=url,
                method=method,
                request_body=body if isinstance(body, dict) else {},
                response_status=status,
                response_body=resp[:500] if isinstance(resp, str) else "",
                dom_context=dom_context[:300],
            )
            logger.debug("Ingested API payload → %s (%s)", url, doc_id)

    @staticmethod
    def _is_api_call(url: str, method: str, body: any) -> bool:
        """Heuristic: is this request an interesting JSON API call?"""
        # Skip static assets
        skip_extensions = (".js", ".css", ".png", ".jpg", ".ico", ".woff", ".svg")
        if any(url.endswith(ext) for ext in skip_extensions):
            return False
        # Skip analytics / CDN
        skip_domains = ("google-analytics", "hotjar", "cdn.", "fonts.", "sentry")
        if any(d in url for d in skip_domains):
            return False
        # Allow endpoints with resource IDs in the URL path (e.g. /rest/basket/1)
        if VectorStore._url_has_numeric_id(url) or VectorStore._url_has_uuid(url):
            return True
        # Prefer mutating methods or calls with a body
        return method in {"POST", "PUT", "PATCH", "DELETE"} or bool(body)

    @staticmethod
    def config_model() -> str:
        from config import config
        return config.EXPLORER_MODEL