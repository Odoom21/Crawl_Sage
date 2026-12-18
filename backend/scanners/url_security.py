"""URL validation, normalization, and SSRF protection for CrawlSage."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket
from dataclasses import dataclass
from typing import FrozenSet, Optional
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger(__name__)

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_FORBIDDEN_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".arpa")
_FORBIDDEN_EXACT_HOSTS = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DISALLOWED_INLINE_SCHEMES = ("javascript:", "data:", "file:", "ftp:", "blob:", "about:", "vbscript:")


class UnsafeURLError(ValueError):
    """Raised when a target or outgoing URL fails validation or SSRF policy."""


@dataclass(frozen=True)
class SSRFPolicy:
    """Network security policy controlling allowed schemes, ports, and destinations.

    Production defaults disallow all private, loopback, link-local, metadata,
    multicast, reserved, and unspecified addresses. Local loopback testing is
    only permitted when a test harness explicitly passes a test-only policy.
    """

    allowed_schemes: FrozenSet[str] = frozenset({"http", "https"})
    allowed_ports: FrozenSet[int] = frozenset({80, 443})
    allow_loopback_for_tests: bool = False
    allowed_test_ports: FrozenSet[int] = frozenset()
    max_url_length: int = 2048


PRODUCTION_SSRF_POLICY = SSRFPolicy()


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _validate_hostname_syntax(hostname: str, policy: SSRFPolicy) -> None:
    if not hostname or len(hostname) > 253:
        raise UnsafeURLError("Target hostname is missing or exceeds maximum length.")

    if "%" in hostname:
        raise UnsafeURLError("Zone identifiers in hostnames are not allowed.")

    lowered = hostname.lower().rstrip(".")
    if not lowered:
        raise UnsafeURLError("Target hostname is invalid.")

    if _is_ip_literal(lowered):
        return

    if lowered in _FORBIDDEN_EXACT_HOSTS or any(lowered.endswith(sfx) for sfx in _FORBIDDEN_HOST_SUFFIXES):
        if policy.allow_loopback_for_tests and lowered == "localhost":
            return
        raise UnsafeURLError(f"Hostname '{hostname}' targets a restricted internal domain.")

    # Reject single-label hostnames (e.g. 'intranet', 'redis') and integer-encoded IPs
    labels = lowered.split(".")
    if len(labels) < 2:
        raise UnsafeURLError(f"Hostname '{hostname}' must be a fully qualified domain name.")

    if any(not _DOMAIN_LABEL_RE.match(label) for label in labels):
        raise UnsafeURLError(f"Hostname '{hostname}' contains invalid domain labels.")

    # Disallow all-numeric TLDs (catches obfuscated integer/hex/octal IPs)
    if labels[-1].isdigit():
        raise UnsafeURLError(f"Hostname '{hostname}' has an invalid numeric top-level domain.")


def validate_ip_address(ip_str: str, policy: SSRFPolicy) -> None:
    """Validate a resolved IP string against the SSRF policy."""
    if "%" in ip_str:
        raise UnsafeURLError("Scoped IPv6 addresses with zone IDs are not permitted.")

    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise UnsafeURLError(f"Invalid IP address '{ip_str}'.") from exc

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        validate_ip_address(str(ip_obj.ipv4_mapped), policy)
        return

    if policy.allow_loopback_for_tests and ip_obj.is_loopback:
        return

    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
        or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK)
    ):
        raise UnsafeURLError(f"Destination IP '{ip_str}' is restricted by network security policy.")


def _validate_port(port: Optional[int], scheme: str, policy: SSRFPolicy) -> int:
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if effective_port in policy.allowed_ports:
        return effective_port
    if policy.allow_loopback_for_tests and effective_port in policy.allowed_test_ports:
        return effective_port
    raise UnsafeURLError(f"Port {effective_port} is not permitted.")


def normalize_url_syntax(raw_input: str, policy: SSRFPolicy = PRODUCTION_SSRF_POLICY) -> str:
    """Normalize a user-supplied domain or URL and validate syntax, scheme, credentials, and port."""
    if not isinstance(raw_input, str):
        raise UnsafeURLError("Target URL must be a string.")

    cleaned = raw_input.strip()
    if not cleaned:
        raise UnsafeURLError("Domain or URL is required.")

    if len(cleaned) > policy.max_url_length:
        raise UnsafeURLError("Target URL exceeds maximum allowed length.")

    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise UnsafeURLError("Target URL contains invalid whitespace or control characters.")

    lowered = cleaned.lower()
    if "://" not in cleaned:
        if lowered.startswith(_DISALLOWED_INLINE_SCHEMES):
            raise UnsafeURLError("Unsupported URL scheme.")
        cleaned = f"https://{cleaned}"

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise UnsafeURLError(f"Malformed URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in policy.allowed_schemes:
        raise UnsafeURLError(f"URL scheme '{scheme}' is not allowed; only HTTP and HTTPS are supported.")

    if parsed.username is not None or parsed.password is not None:
        raise UnsafeURLError("Embedded credentials in URLs are not permitted.")

    if not parsed.netloc or not parsed.hostname:
        raise UnsafeURLError("Target URL is missing a valid host.")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise UnsafeURLError(f"Invalid port in URL: {exc}") from exc

    effective_port = _validate_port(explicit_port, scheme, policy)
    hostname = parsed.hostname.lower().rstrip(".")
    _validate_hostname_syntax(hostname, policy)

    # Check IP literal immediately before any DNS lookup
    if _is_ip_literal(hostname):
        validate_ip_address(hostname, policy)

    # Reconstruct canonical netloc omitting default ports
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    is_default_port = (scheme == "http" and effective_port == 80) or (scheme == "https" and effective_port == 443)
    netloc = host_part if is_default_port else f"{host_part}:{effective_port}"
    path = parsed.path or "/"

    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def _resolve_host_ips_sync(hostname: str, port: int) -> list[str]:
    if _is_ip_literal(hostname):
        return [hostname]

    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeURLError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    ips: list[str] = []
    for _, _, _, _, sockaddr in addr_info:
        if sockaddr and isinstance(sockaddr[0], str):
            ip_val = sockaddr[0]
            if ip_val not in ips:
                ips.append(ip_val)

    if not ips:
        raise UnsafeURLError(f"No IP addresses resolved for '{hostname}'.")
    return ips


async def validate_target_url_async(
    raw_input: str,
    policy: SSRFPolicy = PRODUCTION_SSRF_POLICY,
) -> str:
    """Validate URL syntax, resolve DNS asynchronously, and verify every resolved IP."""
    normalized = normalize_url_syntax(raw_input, policy)
    parsed = urlsplit(normalized)
    hostname = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if policy.allow_loopback_for_tests and hostname == "localhost":
        resolved_ips = ["127.0.0.1"]
    else:
        resolved_ips = await asyncio.to_thread(_resolve_host_ips_sync, hostname, port)

    for ip_str in resolved_ips:
        validate_ip_address(ip_str, policy)

    return normalized


async def validate_outgoing_request_url_async(
    url: str,
    resource_type: str,
    policy: SSRFPolicy = PRODUCTION_SSRF_POLICY,
) -> bool:
    """Validate every outgoing browser request (including redirects and subresources).

    Returns True if safe to proceed, or raises UnsafeURLError when blocked.
    """
    lowered = url.lower()
    if lowered == "about:blank":
        return True

    if lowered.startswith(("data:", "blob:")):
        if resource_type == "document":
            raise UnsafeURLError("Top-level navigation to data: or blob: URLs is blocked.")
        return True

    await validate_target_url_async(url, policy)
    return True
