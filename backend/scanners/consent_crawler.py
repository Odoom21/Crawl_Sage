"""Async Playwright crawler for CrawlSage privacy & consent evidence collection."""

from __future__ import annotations

import asyncio
import logging
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlsplit

from playwright.async_api import (
    Browser,
    BrowserContext,
    Error as PlaywrightError,
    Frame,
    Page,
    Request,
    Response,
    Route,
    TimeoutError as PlaywrightTimeoutError,
    async_playwright,
)

from scanners.filter_list import (
    FilterListClassifier,
    get_default_classifier,
    is_third_party_request,
)
from scanners.models import (
    ConsentActionResult,
    ConsentActionStatus,
    ConsentControlCandidate,
    CookieObservation,
    CrawlResult,
    DomEvidence,
    NetworkRequestObservation,
    PolicyDiscoveryResult,
    PolicyDiscoveryStatus,
    PolicyLinkCandidate,
    ScanStatus,
    ScenarioComparison,
    ScenarioResult,
    ScenarioStatus,
)
from scanners.url_security import (
    PRODUCTION_SSRF_POLICY,
    SSRFPolicy,
    UnsafeURLError,
    validate_outgoing_request_url_async,
    validate_target_url_async,
)

logger = logging.getLogger(__name__)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_DROP_HOP_HEADERS = frozenset({"host", "cookie", "connection", "content-length"})

_INTERACTIVE_SELECTOR = "button, [role='button'], input[type='button'], input[type='submit'], a"

_STRONG_MANAGE_PATTERNS = (
    "manage cookies",
    "manage consent",
    "manage preferences",
    "cookie preferences",
    "cookie settings",
    "privacy preferences",
    "privacy settings",
    "customize cookies",
    "customise cookies",
    "accept selected",
    "save preferences",
    "save settings",
    "confirm my choices",
    "confirm choices",
    "only selected",
)

_CONTEXTUAL_MANAGE_PATTERNS = (
    "manage",
    "preferences",
    "preference",
    "settings",
    "customize",
    "customise",
    "configure",
    "options",
)

_INFORMATIONAL_LINK_PATTERNS = (
    "learn more",
    "read more",
    "find out more",
    "more info",
    "more information",
    "cookie policy",
    "privacy policy",
)

_STRONG_REJECT_PATTERNS = (
    "reject all",
    "decline all",
    "refuse all",
    "deny all",
    "use necessary only",
    "necessary only",
    "essential only",
    "only necessary",
    "only essential",
    "continue without accepting",
    "do not accept",
    "opt out of all",
)

_WEAK_REJECT_PATTERNS = ("reject", "decline", "refuse", "deny", "disagree")

_STRONG_ACCEPT_PATTERNS = (
    "accept all",
    "allow all",
    "agree to all",
    "accept all cookies",
    "allow all cookies",
    "accept cookies",
    "allow cookies",
    "accept and continue",
    "agree and continue",
    "yes, i agree",
    "i agree",
    "i accept",
)

_WEAK_ACCEPT_PATTERNS = ("accept", "agree", "allow", "got it", "ok")

_KNOWN_ACCEPT_IDS = frozenset(
    {
        "onetrust-accept-btn-handler",
        "cybotcookiebotdialogbodylevelbuttonleveloptinallowall",
        "didomi-notice-agree-button",
    }
)

_KNOWN_REJECT_IDS = frozenset(
    {
        "onetrust-reject-all-handler",
        "cybotcookiebotdialogbodybuttondecline",
        "didomi-notice-disagree-button",
    }
)

_PRIVACY_TEXT_KEYWORDS: tuple[tuple[str, int], ...] = (
    ("privacy policy", 100),
    ("privacy notice", 95),
    ("privacy statement", 90),
    ("data protection policy", 90),
    ("data protection notice", 90),
    ("your privacy", 80),
    ("data protection", 70),
    ("privacy", 65),
    ("cookie policy", 40),
    ("gdpr", 35),
    ("personal data", 30),
)

_PRIVACY_HREF_PATTERNS: tuple[tuple[str, int], ...] = (
    ("privacy-policy", 95),
    ("privacy_policy", 95),
    ("privacypolicy", 95),
    ("privacy-notice", 90),
    ("data-protection", 85),
    ("/privacy", 80),
    ("privacy", 60),
    ("cookie-policy", 35),
    ("cookies", 20),
)


@dataclass(frozen=True)
class CrawlerConfig:
    """Configuration for timeouts and bounded evidence capture."""

    navigation_timeout_ms: int = 20000
    action_timeout_ms: int = 5000
    settle_wait_ms: int = 1200
    post_action_wait_ms: int = 1500
    max_network_response_bytes: int = 5_000_000
    max_captured_html_chars: int = 250_000
    max_captured_text_chars: int = 100_000
    max_recorded_requests: int = 500
    max_snippet_chars: int = 400
    max_policy_candidates: int = 10


@dataclass
class _EvaluatedCandidate:
    frame_index: int
    element_index: int
    candidate: ConsentControlCandidate
    confidence: int


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _truncate_text(value: str, limit: int) -> tuple[str, bool]:
    if len(value) <= limit:
        return value, False
    return value[:limit], True


def _sanitize_cookies(raw_cookies: list[dict[str, Any]]) -> list[CookieObservation]:
    """Convert Playwright cookies into sanitized observations without cookie values."""
    sanitized: list[CookieObservation] = []
    for cookie in raw_cookies:
        expires_raw = cookie.get("expires")
        expires_val: Optional[float] = (
            float(expires_raw)
            if isinstance(expires_raw, (int, float)) and expires_raw > 0
            else None
        )
        sanitized.append(
            CookieObservation(
                name=str(cookie.get("name", "")),
                domain=str(cookie.get("domain", "")),
                path=str(cookie.get("path", "/")),
                secure=bool(cookie.get("secure", False)),
                http_only=bool(cookie.get("httpOnly", False)),
                same_site=cookie.get("sameSite"),
                expires=expires_val,
                is_session=expires_val is None,
            )
        )
    return sanitized


def classify_consent_control(
    text: str,
    *,
    tag: str = "button",
    role: Optional[str] = None,
    in_consent_container: bool = False,
    elem_id: str = "",
) -> tuple[str, int]:
    """Classify a candidate UI element as accept/reject/manage/other and assign confidence."""
    normalized = re.sub(r"\s+", " ", (text or "").strip().lower())
    lowered_id = (elem_id or "").strip().lower()

    if lowered_id in _KNOWN_ACCEPT_IDS:
        return "accept", 100
    if lowered_id in _KNOWN_REJECT_IDS:
        return "reject", 100

    if not normalized or len(normalized) > 80:
        return "other", 0

    # Ordinary informational links ("Learn more", "Read more", "Find out more", "Privacy Policy")
    # must never be classified as consent-management controls or consent banners.
    if any(
        normalized == pat or (tag == "a" and pat in normalized)
        for pat in _INFORMATIONAL_LINK_PATTERNS
    ):
        return "other", 0

    # Manage/settings/partial choices must NEVER be misclassified as reject or accept.
    if any(pat in normalized for pat in _STRONG_MANAGE_PATTERNS):
        if in_consent_container or tag != "a" or role == "button":
            return "manage", 85 if in_consent_container else 70
        return "other", 0

    if in_consent_container and any(
        re.search(rf"\b{re.escape(pat)}\b", normalized) for pat in _CONTEXTUAL_MANAGE_PATTERNS
    ):
        if tag != "a" or role == "button":
            return "manage", 75
        return "other", 0

    if any(pat in normalized for pat in _STRONG_REJECT_PATTERNS):
        if in_consent_container or tag != "a" or role == "button":
            score = 95 if (in_consent_container or tag != "a") else 75
            return "reject", score
        return "other", 0

    if any(pat in normalized for pat in _STRONG_ACCEPT_PATTERNS):
        if in_consent_container or tag != "a" or role == "button":
            score = 95 if (in_consent_container or tag != "a") else 75
            return "accept", score
        return "other", 0

    if any(re.search(rf"\b{re.escape(pat)}\b", normalized) for pat in _WEAK_REJECT_PATTERNS):
        if in_consent_container or (tag in ("button", "input") and "cookie" in normalized):
            return "reject", 70 if in_consent_container else 55
        return "other", 0

    if any(re.search(rf"\b{re.escape(pat)}\b", normalized) for pat in _WEAK_ACCEPT_PATTERNS):
        if in_consent_container:
            return "accept", 70
        # Avoid clicking arbitrary page buttons/links labeled "OK" or "Allow" outside a consent UI.
        return "other", 0

    return "other", 0


async def _collect_consent_candidates(page: Page, snippet_limit: int) -> tuple[bool, list[_EvaluatedCandidate], Optional[str]]:
    """Inspect visible interactive elements across frames for consent controls."""
    evaluated: list[_EvaluatedCandidate] = []
    banner_detected = False
    banner_snippet: Optional[str] = None
    has_known_cmp_container = False

    js_script = """
    () => {
      const els = Array.from(document.querySelectorAll("button, [role='button'], input[type='button'], input[type='submit'], a"));
      const strongContainerHint = /cookie|consent|gdpr|onetrust|cookiebot|didomi|cmp|cookie-banner|cookie-notice|privacy-banner/i;
      const dialogTextHint = /cookie|consent|gdpr|tracking|personal data|accept|reject/i;
      let detectedCmp = false;
      let snippet = null;
      const items = els.map((el, index) => {
        const rect = el.getBoundingClientRect();
        const style = window.getComputedStyle(el);
        const visible = rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none';
        if (!visible) return null;

        let inConsentContainer = false;
        let cur = el;
        for (let depth = 0; depth < 7 && cur; depth++) {
          const idCls = `${cur.id || ''} ${typeof cur.className === 'string' ? cur.className : ''}`;
          const roleAttr = cur.getAttribute ? (cur.getAttribute('role') || '') : '';
          const ariaModal = cur.getAttribute ? (cur.getAttribute('aria-modal') || '') : '';
          const ariaLabel = cur.getAttribute ? (cur.getAttribute('aria-label') || '') : '';
          const isStrongContainer = strongContainerHint.test(idCls) || strongContainerHint.test(ariaLabel);
          const isDialog = roleAttr === 'dialog' || roleAttr === 'alertdialog' || ariaModal === 'true';
          if (isStrongContainer || (isDialog && dialogTextHint.test(cur.innerText || ''))) {
            if (dialogTextHint.test(cur.innerText || '') || isStrongContainer) {
              inConsentContainer = true;
              detectedCmp = true;
              if (!snippet && cur.innerText) {
                snippet = cur.innerText.replace(/\\s+/g, ' ').trim().slice(0, 400);
              }
              break;
            }
          }
          cur = cur.parentElement;
        }

        const text = (el.innerText || el.value || el.getAttribute('aria-label') || '').replace(/\\s+/g, ' ').trim();
        return {
          index,
          text,
          tag: el.tagName.toLowerCase(),
          role: el.getAttribute('role'),
          id: el.id || '',
          inConsentContainer
        };
      }).filter(Boolean);
      return { items, detectedCmp, snippet };
    }
    """

    for frame_index, frame in enumerate(page.frames):
        try:
            payload = await frame.evaluate(js_script)
        except Exception:
            continue

        if payload.get("detectedCmp"):
            has_known_cmp_container = True
        if not banner_snippet and payload.get("snippet"):
            banner_snippet, _ = _truncate_text(str(payload["snippet"]), snippet_limit)

        for item in payload.get("items", []):
            text = str(item.get("text", ""))
            tag = str(item.get("tag", "button"))
            role = item.get("role")
            elem_id = str(item.get("id", ""))
            in_container = bool(item.get("inConsentContainer", False))
            classification, confidence = classify_consent_control(
                text,
                tag=tag,
                role=role,
                in_consent_container=in_container,
                elem_id=elem_id,
            )
            if classification == "other":
                continue
            evaluated.append(
                _EvaluatedCandidate(
                    frame_index=frame_index,
                    element_index=int(item["index"]),
                    candidate=ConsentControlCandidate(
                        text=text[:120],
                        tag=tag,
                        role=role,
                        in_iframe=(frame_index > 0),
                        classification=classification,  # type: ignore[arg-type]
                    ),
                    confidence=confidence,
                )
            )

    has_accept_or_reject = any(
        c.candidate.classification in ("accept", "reject") for c in evaluated
    )
    has_contextual_manage = any(
        c.candidate.classification == "manage" and c.confidence >= 75 for c in evaluated
    )
    if has_accept_or_reject or (has_known_cmp_container and has_contextual_manage):
        banner_detected = True

    return banner_detected, evaluated, banner_snippet


async def _discover_privacy_links(page: Page, base_url: str, max_candidates: int) -> list[PolicyLinkCandidate]:
    """Find and rank candidate privacy/cookie policy links on the landing page."""
    js_links = """
    () => Array.from(document.querySelectorAll('a[href]')).map(a => ({
      href: (a.getAttribute('href') || '').trim(),
      text: (a.innerText || a.getAttribute('aria-label') || a.getAttribute('title') || '').replace(/\\s+/g, ' ').trim()
    }))
    """
    scored: dict[str, tuple[int, PolicyLinkCandidate]] = {}

    for frame in page.frames:
        try:
            raw_links = await frame.evaluate(js_links)
        except Exception:
            continue

        for entry in raw_links:
            href = str(entry.get("href", "")).strip()
            text = str(entry.get("text", "")).strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue

            resolved = urljoin(base_url, href)
            parsed = urlsplit(resolved)
            if parsed.scheme.lower() not in ("http", "https"):
                continue

            lowered_text = text.lower()
            lowered_href = href.lower()
            best_score = 0
            matched_via = ""

            for kw, score in _PRIVACY_TEXT_KEYWORDS:
                if kw in lowered_text:
                    if score > best_score:
                        best_score = score
                        matched_via = f"link_text:{kw}"
                    break

            for pat, score in _PRIVACY_HREF_PATTERNS:
                if pat in lowered_href:
                    if score > best_score:
                        best_score = score
                        matched_via = f"href:{pat}"
                    break

            if best_score == 0:
                continue

            candidate = PolicyLinkCandidate(
                url=resolved,
                text=text[:160],
                matched_via=matched_via,
            )
            prev = scored.get(resolved)
            if prev is None or best_score > prev[0]:
                scored[resolved] = (best_score, candidate)

    ranked = sorted(scored.values(), key=lambda pair: pair[0], reverse=True)
    return [item for _, item in ranked[:max_candidates]]


def _safe_log_url(raw_url: str) -> str:
    """Format a URL for INFO logs without credentials, query strings, or fragments."""
    if not raw_url:
        return ""
    try:
        parsed = urlsplit(raw_url)
        host = parsed.hostname or ""
        if parsed.port is not None and host:
            netloc = f"[{host}]:{parsed.port}" if ":" in host else f"{host}:{parsed.port}"
        else:
            netloc = f"[{host}]" if ":" in host else host
        return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", "", ""))
    except Exception:
        return raw_url.split("#", 1)[0].split("?", 1)[0]


def _loop_supports_subprocess() -> bool:
    """Return True if the active event loop supports async subprocess creation."""
    if sys.platform != "win32":
        return True
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return True
    return isinstance(loop, asyncio.ProactorEventLoop)


def _run_in_windows_proactor_loop(coro_fn: Callable[[], Any]) -> Any:
    """Run the complete async crawl inside an isolated Windows ProactorEventLoop."""
    return asyncio.run(coro_fn(), loop_factory=asyncio.ProactorEventLoop)


class PlaywrightConsentCrawler:
    """Isolated Playwright browser crawler for CrawlSage."""

    def __init__(
        self,
        *,
        config: Optional[CrawlerConfig] = None,
        security_policy: SSRFPolicy = PRODUCTION_SSRF_POLICY,
        classifier: Optional[FilterListClassifier] = None,
        playwright_factory: Callable[[], Any] = async_playwright,
    ) -> None:
        self.config = config or CrawlerConfig()
        self.security_policy = security_policy
        self.classifier = classifier or get_default_classifier()
        self._playwright_factory = playwright_factory

    async def _validate_url_cached(
        self,
        url: str,
        resource_type: str,
        ssrf_cache: dict[tuple[str, bool], Optional[str]],
    ) -> Optional[str]:
        """Validate URL against SSRFPolicy using a per-scan cache."""
        is_doc = resource_type == "document"
        parsed = urlsplit(url)
        cache_key = (f"{parsed.scheme.lower()}://{parsed.netloc.lower()}", is_doc)
        if cache_key in ssrf_cache:
            return ssrf_cache[cache_key]

        try:
            await validate_outgoing_request_url_async(
                url, resource_type, self.security_policy
            )
            err = None
        except UnsafeURLError as exc:
            err = str(exc)

        if parsed.scheme.lower() in ("http", "https"):
            ssrf_cache[cache_key] = err
        return err

    async def _attach_ssrf_router(
        self,
        context: BrowserContext,
        ssrf_cache: dict[tuple[str, bool], Optional[str]],
        blocked_urls: set[str],
        redirect_final_urls: dict[str, str],
        redirect_hops_log: list[NetworkRequestObservation],
        target_url_ref: list[str],
    ) -> None:
        """Validate every outgoing browser request and every redirect hop before egress."""

        async def _safe_abort(route: Route, code: str = "blockedbyclient") -> None:
            try:
                await route.abort(code)
            except Exception:
                pass

        async def handle_route(route: Route) -> None:
            req = route.request
            url = req.url
            lowered = url.lower()

            if lowered == "about:blank" or (
                lowered.startswith(("data:", "blob:")) and req.resource_type != "document"
            ):
                try:
                    await route.continue_()
                except Exception:
                    pass
                return

            err = await self._validate_url_cached(url, req.resource_type, ssrf_cache)
            if err is not None:
                logger.warning("Blocked unsafe outgoing browser request %s: %s", url, err)
                blocked_urls.add(url)
                await _safe_abort(route, "blockedbyclient")
                return

            # Fetch manually with max_redirects=0 so every HTTP redirect hop is SSRF-validated
            # before a connection is opened to the redirect destination.
            current_url = url
            current_method = req.method.upper()
            current_post_data: Optional[bytes] = req.post_data_buffer
            raw_req_headers = req.headers or {}
            visited: set[str] = {current_url}
            max_hops = 10

            try:
                resp = await route.fetch(
                    max_redirects=0,
                    timeout=self.config.navigation_timeout_ms,
                )
            except PlaywrightTimeoutError:
                await _safe_abort(route, "timedout")
                return
            except Exception as exc:
                logger.debug("Route fetch failed for %s: %s", current_url, exc)
                await _safe_abort(route, "failed")
                return

            try:
                hops = 0
                while resp.status in _REDIRECT_STATUSES:
                    location = resp.headers.get("location")
                    if not location:
                        break
                    hops += 1
                    if hops > max_hops:
                        logger.warning("Too many redirects (>%d) from %s", max_hops, url)
                        await resp.dispose()
                        await _safe_abort(route, "failed")
                        return

                    next_url = urljoin(current_url, location.strip())
                    if next_url in visited:
                        logger.warning("Redirect loop detected at %s", next_url)
                        await resp.dispose()
                        await _safe_abort(route, "failed")
                        return
                    visited.add(next_url)

                    # RFC 9110 method handling:
                    # 301, 302, 303 convert non-GET/HEAD (e.g. POST) to GET and drop body;
                    # 307, 308 preserve original HTTP method and request body.
                    if resp.status in (301, 302, 303) and current_method not in ("GET", "HEAD"):
                        current_method = "GET"
                        current_post_data = None

                    hop_err = await self._validate_url_cached(
                        next_url, req.resource_type, ssrf_cache
                    )
                    if hop_err is not None:
                        logger.warning(
                            "Blocked unsafe redirect hop %s -> %s: %s",
                            current_url,
                            next_url,
                            hop_err,
                        )
                        blocked_urls.add(url)
                        blocked_urls.add(next_url)
                        redirect_hops_log.append(
                            NetworkRequestObservation(
                                url=next_url,
                                method=current_method,
                                resource_type=req.resource_type,
                                is_third_party=is_third_party_request(next_url, target_url_ref[0]),
                                blocked_by_ssrf=True,
                                redirected_from=current_url,
                            )
                        )
                        await resp.dispose()
                        await _safe_abort(route, "blockedbyclient")
                        return

                    hop_obs = NetworkRequestObservation(
                        url=next_url,
                        method=current_method,
                        resource_type=req.resource_type,
                        status=None,
                        is_third_party=is_third_party_request(next_url, target_url_ref[0]),
                        blocked_by_ssrf=False,
                        redirected_from=current_url,
                    )
                    redirect_hops_log.append(hop_obs)
                    await resp.dispose()
                    current_url = next_url

                    hop_headers = {
                        k: v
                        for k, v in raw_req_headers.items()
                        if k.lower() not in _DROP_HOP_HEADERS
                        and not (current_post_data is None and k.lower() == "content-type")
                    }
                    fetch_kwargs: dict[str, Any] = {
                        "method": current_method,
                        "headers": hop_headers,
                        "max_redirects": 0,
                        "timeout": self.config.navigation_timeout_ms,
                    }
                    if current_post_data is not None:
                        fetch_kwargs["data"] = current_post_data

                    resp = await context.request.fetch(current_url, **fetch_kwargs)
                    hop_obs.status = resp.status

                if current_url != url and req.resource_type == "document":
                    redirect_final_urls[url] = current_url
                    target_url_ref[0] = current_url

                # Note: route.fetch / context.request.fetch buffers the HTTP response during fetch(),
                # so max_network_response_bytes enforces a post-fetch guard against forwarding
                # oversized responses (including chunked/un-lengthed responses) into the browser page.
                cl_header = resp.headers.get("content-length")
                if cl_header and cl_header.isdigit() and int(cl_header) > self.config.max_network_response_bytes:
                    logger.warning(
                        "Aborted response exceeding max_network_response_bytes (%s bytes) from %s",
                        cl_header,
                        current_url,
                    )
                    await resp.dispose()
                    await _safe_abort(route, "failed")
                    return

                body = await resp.body()
                if len(body) > self.config.max_network_response_bytes:
                    logger.warning(
                        "Aborted response body exceeding max_network_response_bytes (%d bytes) from %s",
                        len(body),
                        current_url,
                    )
                    await resp.dispose()
                    await _safe_abort(route, "failed")
                    return

                await route.fulfill(response=resp)
                await resp.dispose()
            except PlaywrightTimeoutError:
                await _safe_abort(route, "timedout")
            except Exception as exc:
                logger.debug("Route redirect/fulfill failed for %s: %s", current_url, exc)
                await _safe_abort(route, "failed")

        await context.route("**/*", handle_route)

    async def _new_isolated_context(
        self,
        browser: Browser,
        ssrf_cache: dict[tuple[str, bool], Optional[str]],
        blocked_urls: set[str],
        redirect_final_urls: dict[str, str],
        redirect_hops_log: list[NetworkRequestObservation],
        target_url_ref: list[str],
    ) -> BrowserContext:
        context = await browser.new_context(
            service_workers="block",
            accept_downloads=False,
            viewport={"width": 1280, "height": 800},
        )
        context.set_default_navigation_timeout(self.config.navigation_timeout_ms)
        context.set_default_timeout(self.config.action_timeout_ms)
        await self._attach_ssrf_router(
            context,
            ssrf_cache,
            blocked_urls,
            redirect_final_urls,
            redirect_hops_log,
            target_url_ref,
        )
        return context

    def _wire_network_listeners(
        self,
        page: Page,
        target_url: str,
        observations: list[NetworkRequestObservation],
        request_map: dict[int, NetworkRequestObservation],
        blocked_urls: set[str],
    ) -> None:
        def on_request(req: Request) -> None:
            redirected_from = req.redirected_from.url if req.redirected_from else None
            obs = NetworkRequestObservation(
                url=req.url,
                method=req.method,
                resource_type=req.resource_type,
                is_third_party=is_third_party_request(req.url, target_url),
                blocked_by_ssrf=(req.url in blocked_urls),
                redirected_from=redirected_from,
            )
            request_map[id(req)] = obs
            observations.append(obs)

        def on_response(resp: Response) -> None:
            obs = request_map.get(id(resp.request))
            if obs is None:
                return
            obs.status = resp.status
            cl_header = resp.headers.get("content-length")
            if cl_header and cl_header.isdigit():
                cl_val = int(cl_header)
                obs.content_length = cl_val
                if cl_val > self.config.max_network_response_bytes:
                    logger.info(
                        "Observed large response (%d bytes) from %s",
                        cl_val,
                        resp.url,
                    )

        def on_request_failed(req: Request) -> None:
            obs = request_map.get(id(req))
            if obs is None:
                return
            obs.failure_text = req.failure or "request_failed"
            if req.url in blocked_urls:
                obs.blocked_by_ssrf = True

        page.on("request", on_request)
        page.on("response", on_response)
        page.on("requestfailed", on_request_failed)

    async def _extract_dom_and_text(self, page: Page) -> tuple[str, str, bool, bool]:
        raw_html = await page.content()
        html_val, html_trunc = _truncate_text(raw_html, self.config.max_captured_html_chars)

        try:
            raw_text = await page.inner_text("body")
        except Exception:
            raw_text = ""
        text_val, text_trunc = _truncate_text(raw_text, self.config.max_captured_text_chars)
        return html_val, text_val, html_trunc, text_trunc

    async def _run_consent_scenario(
        self,
        browser: Browser,
        normalized_url: str,
        *,
        scenario_name: str,
        target_action: str,
        ssrf_cache: dict[tuple[str, bool], Optional[str]],
    ) -> tuple[ScenarioResult, Optional[DomEvidence], list[PolicyLinkCandidate]]:
        context: Optional[BrowserContext] = None
        page: Optional[Page] = None
        observations: list[NetworkRequestObservation] = []
        request_map: dict[int, NetworkRequestObservation] = {}
        blocked_urls: set[str] = set()
        redirect_final_urls: dict[str, str] = {}
        redirect_hops_log: list[NetworkRequestObservation] = []
        target_url_ref: list[str] = [normalized_url]
        dom_evidence: Optional[DomEvidence] = None
        policy_links: list[PolicyLinkCandidate] = []

        try:
            context = await self._new_isolated_context(
                browser,
                ssrf_cache,
                blocked_urls,
                redirect_final_urls,
                redirect_hops_log,
                target_url_ref,
            )
            page = await context.new_page()
            self._wire_network_listeners(
                page, normalized_url, observations, request_map, blocked_urls
            )

            main_response: Optional[Response] = None
            try:
                main_response = await page.goto(
                    normalized_url,
                    wait_until="domcontentloaded",
                    timeout=self.config.navigation_timeout_ms,
                )
            except PlaywrightTimeoutError as exc:
                return (
                    ScenarioResult(
                        name=scenario_name,
                        status=ScenarioStatus.TIMEOUT,
                        requests=(observations + redirect_hops_log)[: self.config.max_recorded_requests],
                        total_requests_observed=len(observations) + len(redirect_hops_log),
                        consent_action=ConsentActionResult(
                            target_action=target_action,  # type: ignore[arg-type]
                            status=ConsentActionStatus.NOT_ATTEMPTED,
                            detail=f"Navigation timed out: {exc}",
                        ),
                        error=f"Navigation timed out after {self.config.navigation_timeout_ms}ms",
                    ),
                    None,
                    [],
                )
            except PlaywrightError as exc:
                err_str = str(exc)
                status = (
                    ScenarioStatus.BLOCKED_SSRF
                    if blocked_urls or "ERR_BLOCKED_BY_CLIENT" in err_str
                    else ScenarioStatus.NAVIGATION_FAILED
                )
                all_obs = observations + redirect_hops_log
                return (
                    ScenarioResult(
                        name=scenario_name,
                        status=status,
                        requests=all_obs[: self.config.max_recorded_requests],
                        total_requests_observed=len(all_obs),
                        consent_action=ConsentActionResult(
                            target_action=target_action,  # type: ignore[arg-type]
                            status=ConsentActionStatus.NOT_ATTEMPTED,
                            detail=f"Navigation failed: {err_str}",
                        ),
                        error=err_str,
                    ),
                    None,
                    [],
                )

            # Defense-in-depth: verify post-redirect final URL (including manual redirect hops)
            final_url = redirect_final_urls.get(normalized_url) or page.url or normalized_url
            try:
                await validate_outgoing_request_url_async(final_url, "document", self.security_policy)
            except UnsafeURLError as exc:
                return (
                    ScenarioResult(
                        name=scenario_name,
                        status=ScenarioStatus.BLOCKED_SSRF,
                        final_url=final_url,
                        consent_action=ConsentActionResult(
                            target_action=target_action,  # type: ignore[arg-type]
                            status=ConsentActionStatus.NOT_ATTEMPTED,
                            detail=f"Blocked unsafe final redirect URL: {exc}",
                        ),
                        error=str(exc),
                    ),
                    None,
                    [],
                )

            await page.wait_for_timeout(self.config.settle_wait_ms)

            http_status = main_response.status if main_response else None
            logger.info(
                "Scenario '%s' navigated to %s (http_status=%s).",
                scenario_name,
                _safe_log_url(final_url),
                http_status,
            )
            headers: dict[str, str] = {}
            if main_response:
                try:
                    headers = await main_response.all_headers()
                except Exception as exc:
                    logger.debug("Could not extract response headers: %s", exc)

            # Recompute third-party status relative to final_url after any redirects.
            for obs in observations:
                obs.is_third_party = is_third_party_request(obs.url, final_url)
                if obs.url in blocked_urls:
                    obs.blocked_by_ssrf = True

            if scenario_name == "initial_visit":
                html_val, text_val, html_trunc, text_trunc = await self._extract_dom_and_text(page)
                dom_evidence = DomEvidence(
                    final_url=final_url,
                    html=html_val,
                    visible_text=text_val,
                    html_truncated=html_trunc,
                    text_truncated=text_trunc,
                )
                policy_links = await _discover_privacy_links(
                    page, final_url, self.config.max_policy_candidates
                )

            banner_detected, candidates, banner_snippet = await _collect_consent_candidates(
                page, self.config.max_snippet_chars
            )
            observed_controls = [c.candidate for c in candidates[:20]]

            cookies_before = _sanitize_cookies(await context.cookies())
            requests_before_count = len(observations)
            before_urls_set = {obs.url for obs in observations}
            before_cookie_names = {c.name for c in cookies_before}

            comparison: Optional[ScenarioComparison] = None
            if target_action == "none":
                consent_result = ConsentActionResult(
                    target_action="none",
                    banner_detected=banner_detected,
                    status=ConsentActionStatus.NOT_ATTEMPTED,
                    controls_observed=observed_controls,
                    banner_text_snippet=banner_snippet,
                    detail="Initial baseline visit completed without interacting with consent controls.",
                )
            else:
                matching = [c for c in candidates if c.candidate.classification == target_action]
                matching.sort(key=lambda c: c.confidence, reverse=True)

                if not matching:
                    consent_result = ConsentActionResult(
                        target_action=target_action,  # type: ignore[arg-type]
                        banner_detected=banner_detected,
                        status=ConsentActionStatus.NOT_FOUND,
                        controls_observed=observed_controls,
                        banner_text_snippet=banner_snippet,
                        detail=f"No credible '{target_action}' control found.",
                    )
                elif matching[0].confidence < 65:
                    consent_result = ConsentActionResult(
                        target_action=target_action,  # type: ignore[arg-type]
                        banner_detected=banner_detected,
                        status=ConsentActionStatus.AMBIGUOUS_SKIPPED,
                        controls_observed=observed_controls,
                        banner_text_snippet=banner_snippet,
                        detail=(
                            f"Candidate '{matching[0].candidate.text}' was too ambiguous "
                            f"(confidence={matching[0].confidence}); click skipped."
                        ),
                    )
                else:
                    chosen = matching[0]
                    try:
                        frame: Frame = page.frames[chosen.frame_index]
                        locator = frame.locator(_INTERACTIVE_SELECTOR).nth(chosen.element_index)
                        await locator.click(timeout=self.config.action_timeout_ms)
                        await page.wait_for_timeout(self.config.post_action_wait_ms)
                        consent_result = ConsentActionResult(
                            target_action=target_action,  # type: ignore[arg-type]
                            banner_detected=True,
                            status=ConsentActionStatus.CLICKED,
                            selected_text=chosen.candidate.text,
                            controls_observed=observed_controls,
                            banner_text_snippet=banner_snippet,
                            detail=f"Clicked '{chosen.candidate.text}' ({target_action}).",
                        )
                    except Exception as exc:
                        consent_result = ConsentActionResult(
                            target_action=target_action,  # type: ignore[arg-type]
                            banner_detected=banner_detected,
                            status=ConsentActionStatus.CLICK_FAILED,
                            selected_text=chosen.candidate.text,
                            controls_observed=observed_controls,
                            banner_text_snippet=banner_snippet,
                            detail=f"Failed to click '{chosen.candidate.text}': {exc}",
                        )

            cookies_after = _sanitize_cookies(await context.cookies())
            combined_observations = observations + redirect_hops_log
            for obs in combined_observations:
                obs.is_third_party = is_third_party_request(obs.url, final_url)
                if obs.url in blocked_urls:
                    obs.blocked_by_ssrf = True

            trackers = self.classifier.classify_requests(combined_observations)

            if target_action != "none":
                new_cookie_names = [c.name for c in cookies_after if c.name not in before_cookie_names]
                new_request_urls = [
                    obs.url for obs in observations[requests_before_count:] if obs.url not in before_urls_set
                ]
                new_tracker_urls = [
                    t.url for t in trackers if t.url not in before_urls_set
                ]
                comparison = ScenarioComparison(
                    cookies_before_count=len(cookies_before),
                    cookies_after_count=len(cookies_after),
                    new_cookie_names=new_cookie_names[:50],
                    requests_before_count=requests_before_count,
                    requests_after_count=len(combined_observations),
                    new_request_urls=new_request_urls[:100],
                    new_tracker_urls=new_tracker_urls[:100],
                )

            total_obs = len(combined_observations)
            req_truncated = total_obs > self.config.max_recorded_requests
            recorded_requests = combined_observations[: self.config.max_recorded_requests]

            logger.info(
                "Scenario '%s' finished (status=%s, banner_detected=%s, consent_action=%s, requests=%d, tracker_matches=%d, cookies=%d).",
                scenario_name,
                ScenarioStatus.COMPLETED.value,
                consent_result.banner_detected,
                consent_result.status.value,
                total_obs,
                len(trackers),
                len(cookies_after),
            )

            return (
                ScenarioResult(
                    name=scenario_name,
                    status=ScenarioStatus.COMPLETED,
                    final_url=final_url,
                    http_status=http_status,
                    is_https=final_url.lower().startswith("https://"),
                    response_headers=headers,
                    cookies=cookies_after,
                    requests=recorded_requests,
                    requests_truncated=req_truncated,
                    total_requests_observed=total_obs,
                    trackers=trackers,
                    consent_action=consent_result,
                    comparison=comparison,
                ),
                dom_evidence,
                policy_links,
            )
        finally:
            if page is not None:
                try:
                    await page.close()
                except Exception as exc:
                    logger.debug("Error closing page in %s: %s", scenario_name, exc)
            if context is not None:
                try:
                    await context.close()
                except Exception as exc:
                    logger.debug("Error closing context in %s: %s", scenario_name, exc)

    async def _crawl_privacy_policy(
        self,
        browser: Browser,
        discovered_links: list[PolicyLinkCandidate],
        ssrf_cache: dict[tuple[str, bool], Optional[str]],
    ) -> PolicyDiscoveryResult:
        """Fetch the primary discovered privacy policy in an isolated browser context."""
        if not discovered_links:
            logger.info(
                "Privacy policy discovery finished (status=%s, candidates=0).",
                PolicyDiscoveryStatus.NOT_FOUND.value,
            )
            return PolicyDiscoveryResult(status=PolicyDiscoveryStatus.NOT_FOUND)

        selected = discovered_links[0]
        try:
            await validate_target_url_async(selected.url, self.security_policy)
        except UnsafeURLError as exc:
            return PolicyDiscoveryResult(
                status=PolicyDiscoveryStatus.BLOCKED_SSRF,
                discovered_links=discovered_links,
                selected_url=selected.url,
                error=f"Policy URL blocked by SSRF policy: {exc}",
            )

        context: Optional[BrowserContext] = None
        page: Optional[Page] = None
        blocked_urls: set[str] = set()
        redirect_final_urls: dict[str, str] = {}
        redirect_hops_log: list[NetworkRequestObservation] = []
        target_url_ref: list[str] = [selected.url]

        try:
            context = await self._new_isolated_context(
                browser,
                ssrf_cache,
                blocked_urls,
                redirect_final_urls,
                redirect_hops_log,
                target_url_ref,
            )
            page = await context.new_page()
            response = await page.goto(
                selected.url,
                wait_until="domcontentloaded",
                timeout=self.config.navigation_timeout_ms,
            )
            final_url = redirect_final_urls.get(selected.url) or page.url or selected.url
            await validate_outgoing_request_url_async(final_url, "document", self.security_policy)
            await page.wait_for_timeout(self.config.settle_wait_ms)
            html_val, text_val, html_trunc, text_trunc = await self._extract_dom_and_text(page)
            policy_http_status = response.status if response else None
            logger.info(
                "Privacy policy discovery finished (status=%s, url=%s, http_status=%s, candidates=%d).",
                PolicyDiscoveryStatus.FOUND_AND_EXTRACTED.value,
                _safe_log_url(final_url),
                policy_http_status,
                len(discovered_links),
            )

            return PolicyDiscoveryResult(
                status=PolicyDiscoveryStatus.FOUND_AND_EXTRACTED,
                discovered_links=discovered_links,
                selected_url=selected.url,
                final_url=final_url,
                http_status=policy_http_status,
                html=html_val,
                visible_text=text_val,
                html_truncated=html_trunc,
                text_truncated=text_trunc,
            )
        except UnsafeURLError as exc:
            return PolicyDiscoveryResult(
                status=PolicyDiscoveryStatus.BLOCKED_SSRF,
                discovered_links=discovered_links,
                selected_url=selected.url,
                error=str(exc),
            )
        except PlaywrightTimeoutError:
            return PolicyDiscoveryResult(
                status=PolicyDiscoveryStatus.FOUND_BUT_FAILED,
                discovered_links=discovered_links,
                selected_url=selected.url,
                error=f"Privacy policy navigation timed out after {self.config.navigation_timeout_ms}ms.",
            )
        except PlaywrightError as exc:
            err_str = str(exc)
            if blocked_urls or "ERR_BLOCKED_BY_CLIENT" in err_str:
                return PolicyDiscoveryResult(
                    status=PolicyDiscoveryStatus.BLOCKED_SSRF,
                    discovered_links=discovered_links,
                    selected_url=selected.url,
                    error=f"Privacy policy redirect/request blocked by SSRF policy: {err_str}",
                )
            return PolicyDiscoveryResult(
                status=PolicyDiscoveryStatus.FOUND_BUT_FAILED,
                discovered_links=discovered_links,
                selected_url=selected.url,
                error=f"Privacy policy navigation failed: {err_str}",
            )
        finally:
            if page is not None:
                try:
                    await page.close()
                except Exception as exc:
                    logger.debug("Error closing privacy policy page: %s", exc)
            if context is not None:
                try:
                    await context.close()
                except Exception as exc:
                    logger.debug("Error closing privacy policy context: %s", exc)

    async def crawl(self, target: str) -> CrawlResult:
        """Run isolated initial, accept, reject, and privacy policy observations."""
        if not _loop_supports_subprocess():
            logger.warning(
                "Active Windows event loop (%s) does not support subprocesses; "
                "executing Playwright crawl in a dedicated ProactorEventLoop.",
                type(asyncio.get_running_loop()).__name__,
            )
            return await asyncio.to_thread(
                _run_in_windows_proactor_loop,
                lambda: self._crawl_impl(target),
            )
        return await self._crawl_impl(target)

    async def _crawl_impl(self, target: str) -> CrawlResult:
        started_at = _utc_now_iso()
        limitations = [
            "Playwright's basic response API does not expose full X.509 certificate chains; only HTTPS URL, status, headers, and navigation/TLS errors are recorded.",
            "Static filter lists (EasyPrivacy) cannot detect unknown, first-party disguised, or server-side trackers; zero tracker matches does not prove no tracking occurred.",
            "Automated consent detection relies on visible UI heuristics and may not match non-standard or custom shadow-DOM consent overlays.",
            "Captured HTML, visible text, and recorded request lists apply bounded storage caps; max_network_response_bytes rejects oversized bodies (including chunked/un-lengthed responses) post-fetch before browser rendering rather than performing a streaming pre-transfer TCP abort.",
            "Residual SSRF limitation: Python pre-flight DNS validation and Chromium's own DNS lookup remain subject to short-TTL DNS rebinding TOCTOU without a dedicated egress proxy.",
        ]

        try:
            normalized_url = await validate_target_url_async(target, self.security_policy)
        except UnsafeURLError as exc:
            return CrawlResult(
                input_target=target,
                normalized_url="",
                started_at=started_at,
                completed_at=_utc_now_iso(),
                status=ScanStatus.FAILED,
                filter_lists=self.classifier.status.to_dict(),
                errors=[str(exc)],
                limitations=limitations,
            )

        ssrf_cache: dict[tuple[str, bool], Optional[str]] = {}
        pw_cm = self._playwright_factory()
        pw = None
        browser: Optional[Browser] = None
        errors: list[str] = []
        scenarios: dict[str, ScenarioResult] = {}
        dom_evidence = DomEvidence()
        policy_result = PolicyDiscoveryResult(status=PolicyDiscoveryStatus.SKIPPED)

        safe_target = _safe_log_url(normalized_url)
        try:
            pw = await pw_cm.__aenter__()
            browser = await pw.chromium.launch(headless=True)
            logger.info(
                "Playwright initialized and headless Chromium launched for %s.",
                safe_target,
            )

            initial_res, initial_dom, policy_links = await self._run_consent_scenario(
                browser,
                normalized_url,
                scenario_name="initial_visit",
                target_action="none",
                ssrf_cache=ssrf_cache,
            )
            scenarios["initial_visit"] = initial_res
            if initial_dom is not None:
                dom_evidence = initial_dom
            if initial_res.error:
                errors.append(f"initial_visit: {initial_res.error}")

            # Only run accept/reject and policy crawl if initial navigation did not fail/timeout/block
            if initial_res.status == ScenarioStatus.COMPLETED:
                accept_res, _, _ = await self._run_consent_scenario(
                    browser,
                    normalized_url,
                    scenario_name="accept_consent",
                    target_action="accept",
                    ssrf_cache=ssrf_cache,
                )
                scenarios["accept_consent"] = accept_res
                if accept_res.error:
                    errors.append(f"accept_consent: {accept_res.error}")

                reject_res, _, _ = await self._run_consent_scenario(
                    browser,
                    normalized_url,
                    scenario_name="reject_consent",
                    target_action="reject",
                    ssrf_cache=ssrf_cache,
                )
                scenarios["reject_consent"] = reject_res
                if reject_res.error:
                    errors.append(f"reject_consent: {reject_res.error}")

                policy_result = await self._crawl_privacy_policy(
                    browser, policy_links, ssrf_cache
                )
                if policy_result.error:
                    errors.append(f"privacy_policy: {policy_result.error}")
            else:
                for name, action in (("accept_consent", "accept"), ("reject_consent", "reject")):
                    scenarios[name] = ScenarioResult(
                        name=name,
                        status=initial_res.status,
                        consent_action=ConsentActionResult(
                            target_action=action,  # type: ignore[arg-type]
                            status=ConsentActionStatus.NOT_ATTEMPTED,
                            detail="Skipped because initial_visit did not complete.",
                        ),
                        error=initial_res.error,
                    )

        except Exception as exc:
            logger.error("Playwright browser execution failed for %s: %s", normalized_url, exc, exc_info=True)
            errors.append(f"Browser execution failed: {exc}")
        finally:
            if browser is not None:
                try:
                    await browser.close()
                except Exception as exc:
                    logger.warning("Error closing Playwright browser: %s", exc)
            if pw is not None:
                try:
                    await pw_cm.__aexit__(None, None, None)
                except Exception as exc:
                    logger.warning("Error stopping Playwright runtime: %s", exc)

        completed_count = sum(1 for s in scenarios.values() if s.status == ScenarioStatus.COMPLETED)
        if completed_count == 3 and not errors:
            overall_status = ScanStatus.COMPLETED
        elif completed_count >= 1:
            overall_status = ScanStatus.PARTIAL
        else:
            overall_status = ScanStatus.FAILED

        logger.info(
            "Playwright evidence collection finished for %s (scan_status=%s, scenarios=%d, policy_status=%s, errors=%d).",
            safe_target,
            overall_status.value,
            len(scenarios),
            policy_result.status.value,
            len(errors),
        )

        return CrawlResult(
            input_target=target,
            normalized_url=normalized_url,
            started_at=started_at,
            completed_at=_utc_now_iso(),
            status=overall_status,
            scenarios=scenarios,
            dom=dom_evidence,
            privacy_policy=policy_result,
            filter_lists=self.classifier.status.to_dict(),
            errors=errors,
            limitations=limitations,
        )


async def crawl_with_consent(
    domain: str,
    *,
    config: Optional[CrawlerConfig] = None,
    security_policy: SSRFPolicy = PRODUCTION_SSRF_POLICY,
) -> CrawlResult:
    """Crawl a target URL across isolated consent scenarios using Playwright."""
    crawler = PlaywrightConsentCrawler(config=config, security_policy=security_policy)
    return await crawler.crawl(domain)
