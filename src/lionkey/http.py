"""An injectable HTTP boundary that never follows redirects."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .errors import CredentialActionError


@dataclass(frozen=True)
class HttpResponse:
    status_code: int
    body: bytes = b""


class CredentialHttpClient(Protocol):
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse: ...


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_NO_REDIRECT_OPENER = build_opener(_NoRedirect)


class UrllibCredentialHttpClient:
    """Bounded urllib client with a product-specific User-Agent."""

    def __init__(self, *, opener: Any = None, max_body_bytes: int = 1024 * 1024) -> None:
        if max_body_bytes < 1:
            raise ValueError("max_body_bytes must be positive")
        self.opener = opener or _NO_REDIRECT_OPENER.open
        self.max_body_bytes = max_body_bytes

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        merged = dict(headers)
        # Never inherit urllib's default or allow a caller to override it.
        merged["User-Agent"] = "lionkey/0.1"
        request = Request(url, data=body, headers=merged, method=method)
        try:
            with self.opener(request, timeout=timeout) as response:
                return HttpResponse(int(response.status), response.read(self.max_body_bytes + 1))
        except HTTPError as exc:
            try:
                payload = exc.read(self.max_body_bytes + 1)
            except OSError:
                payload = b""
            return HttpResponse(int(exc.code), payload)
        except (TimeoutError, URLError, OSError):
            raise CredentialActionError("credential_upstream_timeout") from None


__all__ = ["CredentialHttpClient", "HttpResponse", "UrllibCredentialHttpClient"]
