"""Filter-list loading and post-collection tracker classification."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import urlsplit

from adblockparser import AdblockRules

from scanners.models import NetworkRequestObservation, TrackerObservation

logger = logging.getLogger(__name__)

_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
DEFAULT_EASYPRIVACY_PATH = _RULES_DIR / "easyprivacy.txt"
DEFAULT_FANBOY_PATH = _RULES_DIR / "fanboy-privacy.txt"


@dataclass
class FilterListStatus:
    """Tracks whether each filter list loaded cleanly."""

    easyprivacy_loaded: bool = False
    easyprivacy_rule_count: int = 0
    easyprivacy_error: Optional[str] = None
    fanboy_loaded: bool = False
    fanboy_rule_count: int = 0
    fanboy_error: Optional[str] = None

    def to_dict(self) -> dict[str, object]:
        return {
            "easyprivacy": {
                "loaded": self.easyprivacy_loaded,
                "rule_count": self.easyprivacy_rule_count,
                "error": self.easyprivacy_error,
            },
            "fanboy_privacy": {
                "loaded": self.fanboy_loaded,
                "rule_count": self.fanboy_rule_count,
                "error": self.fanboy_error,
            },
        }


@dataclass
class FilterListClassifier:
    """Post-collection URL classifier backed by EasyPrivacy and Fanboy filter lists."""

    easyprivacy_path: Path = DEFAULT_EASYPRIVACY_PATH
    fanboy_path: Path = DEFAULT_FANBOY_PATH
    load_fanboy: bool = True
    _easy_rules: Optional[AdblockRules] = field(default=None, init=False, repr=False)
    _fanboy_rules: Optional[AdblockRules] = field(default=None, init=False, repr=False)
    status: FilterListStatus = field(default_factory=FilterListStatus, init=False)

    def __post_init__(self) -> None:
        self._load_all()

    def _load_single_list(self, path: Path) -> tuple[Optional[AdblockRules], int, Optional[str]]:
        if not path.is_file():
            msg = f"Filter list file not found: {path}"
            logger.warning(msg)
            return None, 0, msg

        try:
            with path.open("r", encoding="utf-8", errors="ignore") as fh:
                lines = [
                    line.strip()
                    for line in fh
                    if line.strip() and not line.lstrip().startswith(("!", "["))
                ]
            rules = AdblockRules(lines)
            return rules, len(lines), None
        except Exception as exc:
            msg = f"Failed to load filter list '{path}': {exc}"
            logger.error(msg, exc_info=True)
            return None, 0, msg

    def _load_all(self) -> None:
        easy_rules, easy_count, easy_err = self._load_single_list(self.easyprivacy_path)
        self._easy_rules = easy_rules
        self.status.easyprivacy_loaded = easy_rules is not None
        self.status.easyprivacy_rule_count = easy_count
        self.status.easyprivacy_error = easy_err

        if self.load_fanboy:
            fanboy_rules, fanboy_count, fanboy_err = self._load_single_list(self.fanboy_path)
            self._fanboy_rules = fanboy_rules
            self.status.fanboy_loaded = fanboy_rules is not None
            self.status.fanboy_rule_count = fanboy_count
            self.status.fanboy_error = fanboy_err

    def classify_url(
        self,
        url: str,
        *,
        is_third_party: bool = False,
        resource_type: str = "other",
    ) -> Optional[TrackerObservation]:
        """Classify an observed request URL without blocking it.

        Third-party origin alone does not classify a request as a tracker; a
        request is only classified as a tracker if an active filter list matches.
        """
        if not url or not self._easy_rules:
            return None

        options: dict[str, bool] = {"third-party": is_third_party}
        if resource_type == "script":
            options["script"] = True
        elif resource_type in ("image", "imageset"):
            options["image"] = True
        elif resource_type == "stylesheet":
            options["stylesheet"] = True
        elif resource_type in ("xhr", "fetch"):
            options["xmlhttprequest"] = True
        elif resource_type == "sub_frame":
            options["subdocument"] = True

        try:
            if self._easy_rules.should_block(url, options=options):
                party_label = "third-party" if is_third_party else "first-party"
                return TrackerObservation(
                    url=url,
                    is_third_party=is_third_party,
                    matched_list="easyprivacy",
                    matched_rule=None,
                    reason=f"Matched EasyPrivacy filter list ({party_label} {resource_type} request).",
                    was_blocked=False,
                )
        except Exception as exc:
            logger.debug("Filter-list evaluation failed for URL %s: %s", url, exc)

        return None

    def matches_fanboy_element(self, url_or_selector: str, *, is_third_party: bool = True) -> bool:
        """Check whether a URL/selector matches Fanboy's annoyance/consent list."""
        if not self._fanboy_rules or not url_or_selector:
            return False
        try:
            return bool(self._fanboy_rules.should_block(url_or_selector, options={"third-party": is_third_party}))
        except Exception as exc:
            logger.debug("Fanboy list evaluation failed for %s: %s", url_or_selector, exc)
            return False

    def classify_requests(
        self,
        requests: Iterable[NetworkRequestObservation],
    ) -> list[TrackerObservation]:
        """Classify all observed requests after collection."""
        observations: list[TrackerObservation] = []
        seen_urls: set[str] = set()
        for req in requests:
            if req.url in seen_urls:
                continue
            obs = self.classify_url(
                req.url,
                is_third_party=req.is_third_party,
                resource_type=req.resource_type,
            )
            if obs is not None:
                seen_urls.add(req.url)
                observations.append(obs)
        return observations


def is_third_party_request(request_url: str, page_url: str) -> bool:
    """Determine if a request targets a different host/registrable domain than the page."""
    try:
        req_host = (urlsplit(request_url).hostname or "").lower().rstrip(".")
        page_host = (urlsplit(page_url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False

    if not req_host or not page_host:
        return False
    if req_host == page_host:
        return False

    req_parts = req_host.split(".")
    page_parts = page_host.split(".")
    if len(req_parts) >= 2 and len(page_parts) >= 2:
        # Simple same-site heuristic on last two labels (e.g. cdn.example.com vs example.com)
        if req_parts[-2:] == page_parts[-2:]:
            return False
    return True


_default_classifier: Optional[FilterListClassifier] = None


def get_default_classifier() -> FilterListClassifier:
    """Lazily initialize and return the process-wide filter-list classifier."""
    global _default_classifier
    if _default_classifier is None:
        _default_classifier = FilterListClassifier()
    return _default_classifier
