"""Entra ID authentication, JWKS rotation, OBO exchange, workload identity, and RBAC."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx
from fastapi import HTTPException, Request, status
from jose import JWTError, jwt

from src.config import Settings
from src.store import StateStore

logger = logging.getLogger("table_data_api.auth")

ALL_ADMIN_ROLES = frozenset(
    {
        "operations_viewer",
        "service_operator",
        "brand_administrator",
        "access_approver",
        "api_steward",
        "admin",
    }
)

READER_ADMIN_ROLES = ALL_ADMIN_ROLES
OPERATOR_ROLES = frozenset({"service_operator", "admin"})
STEWARD_APPROVER_ROLES = frozenset({"access_approver", "api_steward", "admin"})


@dataclass
class CallerIdentity:
    """Validated identity for a human delegated caller, managed workload, or admin."""

    caller_type: str  # "human" | "workload" | "admin"
    oid: str
    sub: str
    email: str
    name: str
    tenant_id: str
    uc_principal: str = ""
    app_id: str = ""
    scopes: tuple[str, ...] = ()
    app_roles: tuple[str, ...] = ()
    amr: tuple[str, ...] = ()
    admin_roles: tuple[str, ...] = ()
    is_mock: bool = False
    raw_token: str = field(default="", repr=False)

    @property
    def primary_role_label(self) -> str:
        if self.admin_roles:
            return ",".join(self.admin_roles)
        if self.caller_type == "workload":
            return "workload"
        return "human"

    def has_admin_role(self, allowed_roles: frozenset[str] | set[str]) -> bool:
        if "admin" in self.admin_roles:
            return True
        return any(role in allowed_roles for role in self.admin_roles)


class JWKSClient:
    """Async RS256 JWKS client with lock-guarded kid-miss refresh."""

    def __init__(
        self,
        jwks_uri: str,
        http_client: httpx.AsyncClient | None = None,
        cache_ttl_seconds: int = 3600,
    ) -> None:
        self.jwks_uri = jwks_uri
        self._http_client = http_client
        self._cache_ttl_seconds = cache_ttl_seconds
        self._lock = asyncio.Lock()
        self._keys_by_kid: dict[str, dict[str, Any]] = {}
        self._fetched_at: float = 0.0

    async def _fetch_jwks(self) -> dict[str, dict[str, Any]]:
        owns_client = self._http_client is None
        client = self._http_client or httpx.AsyncClient(timeout=10.0)
        try:
            resp = await client.get(self.jwks_uri)
            resp.raise_for_status()
            payload = resp.json()
            keys = payload.get("keys", [])
            return {k["kid"]: k for k in keys if isinstance(k, dict) and k.get("kid")}
        finally:
            if owns_client:
                await client.aclose()

    async def get_signing_key(self, kid: str) -> dict[str, Any]:
        now = time.monotonic()
        if (
            self._keys_by_kid
            and kid in self._keys_by_kid
            and (now - self._fetched_at) < self._cache_ttl_seconds
        ):
            return self._keys_by_kid[kid]

        async with self._lock:
            now = time.monotonic()
            if (
                self._keys_by_kid
                and kid in self._keys_by_kid
                and (now - self._fetched_at) < self._cache_ttl_seconds
            ):
                return self._keys_by_kid[kid]

            # Refresh JWKS on cold cache, expiry, or kid miss
            try:
                self._keys_by_kid = await self._fetch_jwks()
                self._fetched_at = time.monotonic()
            except Exception as exc:
                logger.warning("JWKS refresh failed: %s", type(exc).__name__)
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Unable to retrieve identity provider signing keys",
                ) from exc

            if kid not in self._keys_by_kid:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Token signing key (kid) is unknown",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            return self._keys_by_kid[kid]


class EntraOBOAdapter:
    """Exchanges caller assertions for short-lived Databricks-scoped tokens."""

    def __init__(
        self,
        settings: Settings,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self._http_client = http_client
        self._lock = asyncio.Lock()
        self._cache: dict[str, tuple[str, float]] = {}

    async def exchange_for_databricks(self, caller: CallerIdentity) -> str:
        """Obtain a Databricks-scoped token for the caller (OBO for humans, client creds for workloads)."""
        if caller.is_mock and self.settings.warehouse_backend == "synthetic":
            return f"synthetic-scoped-token:{caller.uc_principal or caller.oid}"

        if self.settings.warehouse_backend == "synthetic" and not self.settings.client_secret:
            return f"synthetic-scoped-token:{caller.uc_principal or caller.oid}"

        token_hash = hashlib.sha256(caller.raw_token.encode("utf-8")).hexdigest()[:16]
        cache_key = f"{caller.caller_type}:{caller.oid}:{token_hash}"
        now = time.monotonic()
        cached = self._cache.get(cache_key)
        if cached and cached[1] > now + 30:
            return cached[0]

        async with self._lock:
            cached = self._cache.get(cache_key)
            if cached and cached[1] > time.monotonic() + 30:
                return cached[0]

            if not self.settings.client_id or not self.settings.client_secret:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Credential exchange configuration missing for Databricks OBO",
                )

            databricks_scope = f"{self.settings.databricks_resource_id}/.default"
            if caller.caller_type == "workload":
                form_data = {
                    "grant_type": "client_credentials",
                    "client_id": self.settings.client_id,
                    "client_secret": self.settings.client_secret,
                    "scope": databricks_scope,
                }
            else:
                form_data = {
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "requested_token_use": "on_behalf_of",
                    "client_id": self.settings.client_id,
                    "client_secret": self.settings.client_secret,
                    "assertion": caller.raw_token,
                    "scope": databricks_scope,
                }

            owns_client = self._http_client is None
            client = self._http_client or httpx.AsyncClient(timeout=10.0)
            try:
                resp = await client.post(self.settings.obo_token_url, data=form_data)
                if resp.status_code != 200:
                    logger.warning("Entra token exchange rejected with status=%s", resp.status_code)
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Entra credential exchange for Databricks failed",
                    )
                payload = resp.json()
                access_token = payload.get("access_token")
                if not access_token:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Entra credential exchange returned no access_token",
                    )
                expires_in = int(payload.get("expires_in", 300))
                self._cache[cache_key] = (access_token, time.monotonic() + expires_in)
                return access_token
            except HTTPException:
                raise
            except Exception as exc:
                logger.warning("Entra token exchange error: %s", type(exc).__name__)
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Unable to exchange caller credential for Databricks",
                ) from exc
            finally:
                if owns_client:
                    await client.aclose()


_MOCK_CALLERS: dict[str, dict[str, Any]] = {
    "mock-human-finance": {
        "caller_type": "human",
        "oid": "oid-human-finance",
        "sub": "sub-human-finance",
        "email": "finance.analyst@contoso.com",
        "name": "Finance Analyst",
        "uc_principal": "finance_analysts",
        "scopes": ("TableData.Read",),
        "amr": ("mfa",),
        "admin_roles": (),
    },
    "mock-human-research": {
        "caller_type": "human",
        "oid": "oid-human-research",
        "sub": "sub-human-research",
        "email": "research.scientist@contoso.com",
        "name": "Research Scientist",
        "uc_principal": "research_analysts",
        "scopes": ("TableData.Read",),
        "amr": ("mfa",),
        "admin_roles": (),
    },
    "mock-human-denied": {
        "caller_type": "human",
        "oid": "oid-human-denied",
        "sub": "sub-human-denied",
        "email": "denied.user@contoso.com",
        "name": "Denied User",
        "uc_principal": "denied_principals",
        "scopes": ("TableData.Read",),
        "amr": ("mfa",),
        "admin_roles": (),
    },
    "mock-human-no-mfa": {
        "caller_type": "human",
        "oid": "oid-human-no-mfa",
        "sub": "sub-human-no-mfa",
        "email": "nomfa.analyst@contoso.com",
        "name": "No MFA Analyst",
        "uc_principal": "finance_analysts",
        "scopes": ("TableData.Read",),
        "amr": ("pwd",),
        "admin_roles": (),
    },
    "mock-workload-etl": {
        "caller_type": "workload",
        "oid": "oid-workload-etl",
        "sub": "oid-workload-etl",
        "app_id": "app-etl-001",
        "email": "svc-etl@contoso.com",
        "name": "Finance ETL Workload",
        "app_roles": ("TableData.Workload.Read",),
        "admin_roles": (),
    },
    "mock-workload-unmapped": {
        "caller_type": "workload",
        "oid": "oid-workload-unmapped",
        "sub": "oid-workload-unmapped",
        "app_id": "app-unmapped-999",
        "email": "svc-unmapped@contoso.com",
        "name": "Unmapped Workload",
        "app_roles": ("TableData.Workload.Read",),
        "admin_roles": (),
    },
    "mock-ops-viewer": {
        "caller_type": "admin",
        "oid": "oid-ops-viewer",
        "sub": "sub-ops-viewer",
        "email": "ops.viewer@contoso.com",
        "name": "Operations Viewer",
        "admin_roles": ("operations_viewer",),
    },
    "mock-service-operator": {
        "caller_type": "admin",
        "oid": "oid-service-operator",
        "sub": "sub-service-operator",
        "email": "service.operator@contoso.com",
        "name": "Service Operator",
        "admin_roles": ("service_operator",),
    },
    "mock-brand-admin": {
        "caller_type": "admin",
        "oid": "oid-brand-admin",
        "sub": "sub-brand-admin",
        "email": "brand.admin@contoso.com",
        "name": "Brand Administrator",
        "admin_roles": ("brand_administrator",),
    },
    "mock-access-approver": {
        "caller_type": "admin",
        "oid": "oid-access-approver",
        "sub": "sub-access-approver",
        "email": "access.approver@contoso.com",
        "name": "Access Approver",
        "admin_roles": ("access_approver",),
    },
    "mock-api-steward": {
        "caller_type": "admin",
        "oid": "oid-api-steward",
        "sub": "sub-api-steward",
        "email": "api.steward@contoso.com",
        "name": "API Steward",
        "admin_roles": ("api_steward",),
    },
    "mock-admin": {
        "caller_type": "admin",
        "oid": "oid-admin",
        "sub": "sub-admin",
        "email": "platform.admin@contoso.com",
        "name": "Platform Admin",
        "uc_principal": "admin_principals",
        "scopes": ("TableData.Read",),
        "amr": ("mfa",),
        "admin_roles": ("admin",),
    },
}


class Authenticator:
    """Authenticates and resolves Entra ID or dev-mock callers."""

    def __init__(
        self,
        settings: Settings,
        store: StateStore,
        jwks_client: JWKSClient | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.jwks_client = jwks_client or JWKSClient(settings.jwks_uri)

    def _extract_bearer_token(self, request: Request) -> str:
        auth_header = request.headers.get("Authorization", "")
        if not auth_header or not auth_header.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid Bearer Authorization header",
                headers={"WWW-Authenticate": "Bearer"},
            )
        token = auth_header[7:].strip()
        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Empty Bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return token

    def _authenticate_mock(self, token: str) -> CallerIdentity | None:
        if not self.settings.is_mock_auth_active:
            return None
        spec = _MOCK_CALLERS.get(token)
        if not spec:
            return None
        return CallerIdentity(
            caller_type=spec["caller_type"],
            oid=spec["oid"],
            sub=spec["sub"],
            email=spec["email"],
            name=spec["name"],
            tenant_id=self.settings.tenant_id or "00000000-0000-0000-0000-000000000000",
            uc_principal=spec.get("uc_principal", ""),
            app_id=spec.get("app_id", ""),
            scopes=spec.get("scopes", ()),
            app_roles=spec.get("app_roles", ()),
            amr=spec.get("amr", ()),
            admin_roles=spec.get("admin_roles", ()),
            is_mock=True,
            raw_token=token,
        )

    async def _decode_entra_jwt(self, token: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
        except JWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Malformed JWT header",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        if header.get("alg") != "RS256":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unsupported JWT signing algorithm; RS256 is required",
                headers={"WWW-Authenticate": "Bearer"},
            )

        kid = header.get("kid")
        if not kid:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing JWT key identifier (kid)",
                headers={"WWW-Authenticate": "Bearer"},
            )

        key_jwk = await self.jwks_client.get_signing_key(kid)
        try:
            claims = jwt.decode(
                token,
                key_jwk,
                algorithms=["RS256"],
                audience=self.settings.api_audience,
                options={
                    "verify_aud": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iss": False,
                },
            )
        except JWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired Entra access token",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        valid_issuers = {self.settings.entra_issuer_v2, self.settings.entra_issuer_v1}
        issuer = claims.get("iss")
        if issuer not in valid_issuers:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token issuer does not match configured Entra tenant",
                headers={"WWW-Authenticate": "Bearer"},
            )

        tid = claims.get("tid")
        if tid != self.settings.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token tenant does not match configured TENANT_ID",
                headers={"WWW-Authenticate": "Bearer"},
            )

        return claims

    def _claims_to_identity(self, claims: dict[str, Any], token: str) -> CallerIdentity:
        oid = str(claims.get("oid") or claims.get("sub") or "")
        if not oid:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token missing oid/sub identity claim",
                headers={"WWW-Authenticate": "Bearer"},
            )

        raw_scp = claims.get("scp", "")
        if isinstance(raw_scp, str):
            scopes = tuple(s for s in raw_scp.split() if s)
        elif isinstance(raw_scp, list):
            scopes = tuple(str(s) for s in raw_scp)
        else:
            scopes = ()

        raw_roles = claims.get("roles", [])
        roles = tuple(str(r) for r in raw_roles) if isinstance(raw_roles, list) else ()

        raw_amr = claims.get("amr", [])
        amr = tuple(str(a).lower() for a in raw_amr) if isinstance(raw_amr, list) else ()

        admin_roles = tuple(r for r in roles if r in ALL_ADMIN_ROLES)
        app_roles = tuple(r for r in roles if r not in ALL_ADMIN_ROLES)

        app_id = str(claims.get("azp") or claims.get("appid") or "")
        is_app_token = claims.get("idtyp") == "app" or (
            "TableData.Workload.Read" in app_roles and not scopes
        )

        if is_app_token:
            caller_type = "workload"
        elif admin_roles and "TableData.Read" not in scopes:
            caller_type = "admin"
        else:
            caller_type = "human"

        uc_principal = str(claims.get("uc_principal") or "")
        email = str(
            claims.get("preferred_username")
            or claims.get("upn")
            or claims.get("email")
            or f"{app_id or oid}@workload.entra.local"
        )
        name = str(claims.get("name") or email)

        return CallerIdentity(
            caller_type=caller_type,
            oid=oid,
            sub=str(claims.get("sub") or oid),
            email=email,
            name=name,
            tenant_id=str(claims.get("tid") or self.settings.tenant_id),
            uc_principal=uc_principal,
            app_id=app_id or oid,
            scopes=scopes,
            app_roles=app_roles,
            amr=amr,
            admin_roles=admin_roles,
            is_mock=False,
            raw_token=token,
        )

    async def authenticate(self, request: Request) -> CallerIdentity:
        token = self._extract_bearer_token(request)
        mock_identity = self._authenticate_mock(token)
        if mock_identity is not None:
            return mock_identity

        # Reject sentinel mock tokens if mock auth is disabled
        if token in _MOCK_CALLERS and not self.settings.is_mock_auth_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Mock tokens are disabled outside development mock mode",
                headers={"WWW-Authenticate": "Bearer"},
            )

        claims = await self._decode_entra_jwt(token)
        return self._claims_to_identity(claims, token)

    def enforce_data_caller(self, caller: CallerIdentity) -> CallerIdentity:
        """Enforce delegated scope + optional MFA for humans, or app role + workload mapping."""
        if caller.caller_type == "workload":
            if "TableData.Workload.Read" not in caller.app_roles:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Managed workload missing required TableData.Workload.Read role",
                )
            lookup_key = caller.app_id or caller.oid
            workload = self.store.get_workload_by_app_id(lookup_key)
            if not workload:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Managed workload is not registered in approved workload registry",
                )
            if workload["status"] != "active":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Managed workload registration is revoked or inactive",
                )
            caller.uc_principal = workload["uc_principal"]
            return caller

        if "TableData.Read" not in caller.scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Delegated caller missing required TableData.Read scope",
            )

        if self.settings.require_mfa_amr and "mfa" not in caller.amr:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Multi-factor authentication (amr='mfa') is required",
            )

        if not caller.uc_principal:
            # Default UC principal mapping for real Entra human tokens without explicit claim
            caller.uc_principal = caller.email

        return caller

    def enforce_admin_role(
        self,
        caller: CallerIdentity,
        allowed_roles: frozenset[str] | set[str],
    ) -> CallerIdentity:
        if not caller.admin_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin or steward role required",
            )
        if not caller.has_admin_role(allowed_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Caller role {caller.admin_roles} lacks required permission",
            )
        return caller


def get_authenticator(request: Request) -> Authenticator:
    return request.app.state.authenticator


async def require_data_caller(request: Request) -> CallerIdentity:
    authenticator = get_authenticator(request)
    caller = await authenticator.authenticate(request)
    return authenticator.enforce_data_caller(caller)


def require_admin_roles(allowed_roles: frozenset[str]) -> Callable[..., Any]:
    async def _dependency(request: Request) -> CallerIdentity:
        authenticator = get_authenticator(request)
        caller = await authenticator.authenticate(request)
        return authenticator.enforce_admin_role(caller, allowed_roles)

    return _dependency
