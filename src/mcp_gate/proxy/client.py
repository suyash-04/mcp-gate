"""Async HTTP forwarder for upstream MCP Streamable HTTP servers."""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass

import httpx

HOP_BY_HOP_REQUEST_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
    }
)

HOP_BY_HOP_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "content-encoding",
    }
)


class UpstreamTransportError(Exception):
    """Raised when forwarding a request to an upstream MCP server fails."""


@dataclass(slots=True)
class UpstreamBufferedResponse:
    """Non-streaming upstream HTTP response."""

    status_code: int
    headers: dict[str, str]
    body: bytes
    media_type: str | None


@dataclass(slots=True)
class UpstreamStreamingResponse:
    """Streaming (SSE) upstream HTTP response."""

    status_code: int
    headers: dict[str, str]
    media_type: str
    stream: AsyncIterator[bytes]


UpstreamResponse = UpstreamBufferedResponse | UpstreamStreamingResponse


def filter_request_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Filter hop-by-hop headers while preserving MCP protocol headers verbatim."""
    return {
        key: value
        for key, value in headers.items()
        if key.lower() not in HOP_BY_HOP_REQUEST_HEADERS
    }


def filter_response_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Filter hop-by-hop response headers while preserving Mcp-Session-Id and Content-Type."""
    return {
        key: value
        for key, value in headers.items()
        if key.lower() not in HOP_BY_HOP_RESPONSE_HEADERS
    }


async def _iter_and_close(response: httpx.Response) -> AsyncIterator[bytes]:
    """Yield upstream chunks and guarantee the upstream HTTP stream is closed."""
    try:
        async for chunk in response.aiter_bytes():
            if chunk:
                yield chunk
    finally:
        await response.aclose()


class UpstreamProxyClient:
    """Forwards Streamable HTTP MCP traffic to configured upstream servers."""

    def __init__(self, http_client: httpx.AsyncClient) -> None:
        self._http_client = http_client

    async def forward(
        self,
        *,
        method: str,
        upstream_url: str,
        headers: Mapping[str, str],
        body: bytes = b"",
    ) -> UpstreamResponse:
        """Forward an HTTP request to upstream_url, supporting both JSON and SSE responses."""
        outgoing_headers = filter_request_headers(headers)
        request = self._http_client.build_request(
            method=method,
            url=upstream_url,
            headers=outgoing_headers,
            content=body if body else None,
        )

        try:
            response = await self._http_client.send(request, stream=True)
        except httpx.HTTPError as exc:
            raise UpstreamTransportError(
                f"Failed to reach upstream MCP server at {upstream_url}: {exc}"
            ) from exc

        response_headers = filter_response_headers(response.headers)
        content_type = response.headers.get("content-type", "")
        media_type = content_type.split(";", maxsplit=1)[0].strip().lower() or None

        if media_type == "text/event-stream":
            return UpstreamStreamingResponse(
                status_code=response.status_code,
                headers=response_headers,
                media_type="text/event-stream",
                stream=_iter_and_close(response),
            )

        try:
            content = await response.aread()
        except httpx.HTTPError as exc:
            raise UpstreamTransportError(
                f"Error reading response from upstream MCP server at {upstream_url}: {exc}"
            ) from exc
        finally:
            await response.aclose()

        return UpstreamBufferedResponse(
            status_code=response.status_code,
            headers=response_headers,
            body=content,
            media_type=media_type,
        )
