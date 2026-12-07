"""Serve Swagger UI and its OAuth callback from the API origin."""

from __future__ import annotations

import json
from html import escape
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from platform_core.middleware import DEFAULT_CSP

_ASSETS = Path(__file__).with_name("swagger_assets")
_SCRIPT_CSP = f"{DEFAULT_CSP}; script-src 'self'"


def register_swagger_ui(app: FastAPI, *, enable_mock_auth: bool) -> None:
    app.mount("/docs-assets", StaticFiles(directory=_ASSETS), name="swagger-assets")
    connect_src = "'self'" if enable_mock_auth else "'self' https://login.microsoftonline.com"
    docs_csp = (
        f"{_SCRIPT_CSP}; connect-src {connect_src}; img-src 'self' data:; "
        "style-src 'self'; style-src-attr 'unsafe-inline'"
    )

    @app.get("/docs", include_in_schema=False)
    async def swagger_ui(request: Request) -> HTMLResponse:
        root_path = escape(request.scope.get("root_path", "").rstrip("/"), quote=True)
        oauth = escape(json.dumps(app.swagger_ui_init_oauth), quote=True)
        return HTMLResponse(
            f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Table Data API Swagger UI</title>
  <link rel="icon" href="{root_path}/docs-assets/favicon-32x32.png">
  <link rel="stylesheet" href="{root_path}/docs-assets/swagger-ui.css">
  <script defer src="{root_path}/docs-assets/swagger-ui-bundle.js"></script>
  <script defer src="{root_path}/docs-assets/swagger-init.js"></script>
</head>
<body>
  <div id="swagger-ui" data-openapi-url="{root_path}/openapi.json"
       data-oauth-redirect-url="{root_path}/docs/oauth2-redirect" data-oauth="{oauth}"></div>
</body>
</html>""",
            headers={"Content-Security-Policy": docs_csp},
        )

    @app.get("/docs/oauth2-redirect", include_in_schema=False)
    async def swagger_oauth_redirect(request: Request) -> HTMLResponse:
        root_path = escape(request.scope.get("root_path", "").rstrip("/"), quote=True)
        return HTMLResponse(
            f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Swagger UI OAuth callback</title></head>
<body><script defer src="{root_path}/docs-assets/oauth2-redirect.js"></script></body>
</html>""",
            headers={"Content-Security-Policy": _SCRIPT_CSP},
        )
