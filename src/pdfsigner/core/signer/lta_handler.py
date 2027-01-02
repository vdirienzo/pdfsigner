"""
lta_handler.py - Long Term Archival (LTV) handler

Author: Homero Thompson del Lago del Terror

Manages the components necessary for PAdES-LTV signing:
- TSA Timestamp
- OCSP responses
- CRL lists
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import requests
from loguru import logger
from pyhanko.sign.timestamps import HTTPTimeStamper

from pdfsigner.config.settings import get_settings
from pdfsigner.exceptions import TSAConnectionError

_BLOCKED_TSA_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost"}


def validate_tsa_url(url: str) -> str:
    """Validate a caller-supplied TSA URL against SSRF and credential leaks.

    Only absolute ``http``/``https`` URLs with a host and without embedded
    userinfo are accepted. Loopback, private, link-local, reserved, multicast
    and unspecified literal IP hosts (and localhost names) are rejected so a
    request override cannot make the server probe internal services.

    Returns the stripped URL on success; raises ``ValueError`` otherwise.
    """
    if not isinstance(url, str):
        raise ValueError("TSA URL must be a string")
    value = url.strip()
    if not value:
        raise ValueError("TSA URL must not be empty")
    if len(value) > 2048:
        raise ValueError("TSA URL is too long")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError("TSA URL contains control characters")

    try:
        parsed = urlparse(value)
    except ValueError as exc:
        raise ValueError("TSA URL is malformed") from exc

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("TSA URL must use http or https")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("TSA URL must include a host")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("TSA URL must not include credentials")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("TSA URL has an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("TSA URL has an invalid port")

    host = parsed.hostname.lower().rstrip(".")
    if host in _BLOCKED_TSA_HOSTNAMES or host.endswith(".localhost"):
        raise ValueError("TSA URL host is not allowed")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    ):
        raise ValueError("TSA URL host is not allowed")
    return value


@dataclass
class TSAConfig:
    """Timestamp server configuration."""

    url: str
    username: str | None = None
    password: str | None = None
    timeout: int = 30


class LTAHandler:
    """
    Long Term Archival handler.

    Configures and manages the services necessary to
    create PAdES-LTV signatures with long-term validity.

    Use create_lta_handler_from_settings() to create from app configuration.
    """

    def __init__(self, tsa_config: TSAConfig):
        """
        Initializes the LTA handler.

        Args:
            tsa_config: TSA configuration (required).
                Use create_lta_handler_from_settings() to create from app settings.
        """
        self.tsa_config = tsa_config
        self._timestamper: HTTPTimeStamper | None = None

    @classmethod
    def from_settings(
        cls,
        settings: Any,
        *,
        validate_connection: bool = False,
        tsa_url_override: str | None = None,
    ) -> LTAHandler:
        """Build an LTAHandler from application settings.

        Args:
            settings: Settings-like object exposing ``tsa_url``,
                ``tsa_username`` and ``tsa_password``.
            validate_connection: When True, probe the configured TSA with an
                HTTP HEAD request (existing CLI/API behavior). Defaults to
                False so callers such as the GUI/API worker can construct the
                handler without network I/O and defer the connection attempt
                to signing time.
            tsa_url_override: Optional validated per-request TSA URL. When it
                differs from the configured ``tsa_url``, configured TSA
                credentials are deliberately withheld.

        Returns:
            Configured LTAHandler

        Raises:
            TSAConnectionError: If validation is requested and the TSA cannot
                be reached.
            ValueError: If an override URL is not an allowed public http(s)
                URL.
        """
        configured_url = getattr(settings, "tsa_url", "") or ""
        if not isinstance(configured_url, str):
            configured_url = str(configured_url)
        configured_url = configured_url.strip()

        password_setting = getattr(settings, "tsa_password", None)
        if password_setting is None:
            configured_password: str | None = None
        elif hasattr(password_setting, "get_secret_value"):
            configured_password = password_setting.get_secret_value()
        else:
            configured_password = str(password_setting)
        configured_username = getattr(settings, "tsa_username", None)

        override = None
        if tsa_url_override is not None:
            raw_override = str(tsa_url_override).strip()
            if raw_override:
                override = validate_tsa_url(raw_override)

        if override is not None:
            url = override
            if override == configured_url:
                username = configured_username
                password = configured_password
            else:
                # Never forward configured TSA credentials to a different host.
                username = None
                password = None
        else:
            url = configured_url
            username = configured_username
            password = configured_password

        if not url:
            logger.warning("TSA not configured, signatures will not include timestamp")
            return cls(TSAConfig(url=""))

        config = TSAConfig(
            url=url,
            username=username,
            password=password,
        )
        handler = cls(config)

        if validate_connection:
            try:
                handler.validate_tsa_connection()
            except TSAConnectionError:
                logger.error(f"Cannot connect to TSA: {url}")
                raise

        return handler

    def _primary_auth(self) -> requests.auth.HTTPBasicAuth | None:
        """Return HTTP basic auth for the primary TSA only."""
        username = self.tsa_config.username
        password = self.tsa_config.password
        if username and password:
            return requests.auth.HTTPBasicAuth(username, password)
        return None

    def validate_tsa_connection(self) -> bool:
        """
        Validates connection to the TSA server.

        Returns:
            True if the connection is valid

        Raises:
            TSAConnectionError: If connection cannot be established
        """
        if not self.tsa_config.url:
            raise TSAConnectionError("TSA URL not configured")

        try:
            # Verify URL is valid
            parsed = urlparse(self.tsa_config.url)
            if not parsed.scheme or not parsed.netloc:
                raise TSAConnectionError(f"Invalid URL: {self.tsa_config.url}")

            # Make test request (HEAD or GET)
            auth = None
            if self.tsa_config.username and self.tsa_config.password:
                auth = (self.tsa_config.username, self.tsa_config.password)

            response = requests.head(
                self.tsa_config.url,
                auth=auth,
                timeout=self.tsa_config.timeout,
                allow_redirects=True,
            )

            # TSA may return 405 (Method Not Allowed) for HEAD, that's ok
            if response.status_code not in (200, 405, 400):
                logger.warning(f"TSA responded with code: {response.status_code}")

            logger.info(f"TSA connection validated: {self.tsa_config.url}")
            return True

        except requests.exceptions.ConnectionError as e:
            raise TSAConnectionError(self.tsa_config.url) from e
        except requests.exceptions.Timeout as e:
            raise TSAConnectionError(f"Timeout connecting to TSA: {self.tsa_config.url}") from e

    def get_timestamper(self) -> HTTPTimeStamper:
        """
        Gets the configured timestamper.

        Returns:
            HTTPTimeStamper configured for the TSA

        Raises:
            TSAConnectionError: If TSA is not configured
        """
        if not self.tsa_config.url:
            raise TSAConnectionError("TSA URL not configured")

        if self._timestamper is None:
            self._timestamper = HTTPTimeStamper(
                url=self.tsa_config.url,
                timeout=self.tsa_config.timeout,
                auth=self._primary_auth(),
            )

        return self._timestamper

    def get_archive_timestampers(
        self,
        extra_urls: Iterable[str] | str | None = None,
    ) -> list[HTTPTimeStamper]:
        """Build archive timestampers for the primary TSA and fallback URLs.

        The primary configured TSA URL (if any) comes first and is the only
        timestamper that receives the configured TSA credentials. Additional
        fallback URLs get fresh HTTPTimeStamper instances without credentials;
        primary credentials are never forwarded to fallback hosts. Blank URLs
        and duplicates (including a fallback equal to the primary URL) are
        ignored, preserving order.

        Args:
            extra_urls: Optional fallback TSA URLs tried after the primary.

        Returns:
            Ordered list of HTTPTimeStamper instances. Empty when no URL is
            configured at all.
        """
        timestampers: list[HTTPTimeStamper] = []
        seen_urls: set[str] = set()

        primary_url = self.tsa_config.url.strip()
        if primary_url:
            timestampers.append(self.get_timestamper())
            seen_urls.add(primary_url)

        if extra_urls is None:
            raw_extra_urls: list[object] = []
        elif isinstance(extra_urls, str):
            raw_extra_urls = [extra_urls]
        else:
            raw_extra_urls = list(extra_urls)

        for raw_url in raw_extra_urls:
            if not isinstance(raw_url, str):
                continue
            url = raw_url.strip()
            if not url or url in seen_urls:
                continue
            seen_urls.add(url)
            timestampers.append(
                HTTPTimeStamper(
                    url=url,
                    timeout=self.tsa_config.timeout,
                    auth=None,
                )
            )

        return timestampers

    def get_validation_context_kwargs(self) -> dict:
        """
        Gets kwargs to configure LTV validation.

        Returns:
            Dict with configuration for ValidationContext
        """
        return {
            "revocation_mode": "require",
            "allow_fetching": True,
        }

    def get_signature_kwargs(self) -> dict:
        """
        Gets kwargs to configure PAdES-LTV signing.

        Returns:
            Dict with configuration for sign_pdf
        """
        kwargs = {}

        # Add timestamper if configured
        if self.tsa_config.url:
            kwargs["timestamper"] = self.get_timestamper()

        # Configure embedding of revocation information
        kwargs["embed_validation_info"] = True

        return kwargs

    @staticmethod
    def get_ltv_profile() -> str:
        """
        Gets the signature profile for PAdES-LTV.

        Returns:
            Signature profile name
        """
        return "PAdES-LTV"

    @staticmethod
    def get_subfilter() -> str:
        """
        Gets the subfilter for PAdES signature.

        Returns:
            SubFilter for the signature field
        """
        return "ETSI.CAdES.detached"


def create_lta_handler_from_settings() -> LTAHandler:
    """
    Creates an LTAHandler from configuration and validates the TSA connection.

    Kept as a backward-compatible wrapper around
    ``LTAHandler.from_settings(..., validate_connection=True)`` for CLI/API
    callers.

    Returns:
        Configured LTAHandler

    Raises:
        TSAConnectionError: If configuration is invalid or the TSA is unreachable
    """
    return LTAHandler.from_settings(get_settings(), validate_connection=True)
