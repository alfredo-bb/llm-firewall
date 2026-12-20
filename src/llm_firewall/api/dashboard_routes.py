"""Serves the dashboard: one HTML page and two static files, all bundled in the package.

The page itself needs no key, it holds no data. Everything it shows comes from /v1/admin/*,
which does. The Content-Security-Policy only lets the page load files and call APIs from this
same server, so even a bug that injected markup could not pull in a foreign script.
"""

from importlib.resources import files

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

router = APIRouter(include_in_schema=False)

_FILES = files("llm_firewall.api").joinpath("dashboard")
_STATIC = {
    "app.js": "text/javascript",
    "style.css": "text/css",
    "favicon.svg": "image/svg+xml",
}
_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


@router.get("/dashboard")
async def dashboard() -> Response:
    page = _FILES.joinpath("index.html").read_text("utf-8")
    return Response(page, media_type="text/html", headers=_HEADERS)


@router.get("/dashboard/static/{name}")
async def static(name: str) -> Response:
    # An allow-list, not a path: "../../config.py" cannot even be expressed.
    if name not in _STATIC:
        raise HTTPException(404, "Not found")
    return Response(
        _FILES.joinpath(name).read_text("utf-8"), media_type=_STATIC[name], headers=_HEADERS
    )
