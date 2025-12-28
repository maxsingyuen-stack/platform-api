import os
import re
import json
from typing import Any, List, Optional, Dict

import asyncpg
from fastapi import FastAPI, Header, HTTPException, Depends, Request
from pydantic import BaseModel

from google.cloud.sql.connector import Connector, IPTypes
from google.auth.transport import requests as grequests
from google.oauth2 import id_token

TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")

PROJECT_ID = os.getenv("PROJECT_ID", "project-715872f5-1a62-4429-ac3")
INSTANCE_CONNECTION_NAME = os.getenv(
    "INSTANCE_CONNECTION_NAME",
    "project-715872f5-1a62-4429-ac3:australia-southeast1:platform-postgres",
)
DB_NAME = os.getenv("DB_NAME", "control")
DB_USER = os.getenv("DB_USER", 'platform-control@project-715872f5-1a62-4429-ac3.iam')

# For end-user auth: choose one
AUTH_MODE = os.getenv("AUTH_MODE", "google_oidc")  # google_oidc | firebase
OIDC_AUDIENCE = os.getenv("OIDC_AUDIENCE", "")  # Cloud Run URL or custom audience
# If using Firebase: set FIREBASE_PROJECT_ID
FIREBASE_PROJECT_ID = os.getenv("FIREBASE_PROJECT_ID", "")

app = FastAPI()

connector: Connector | None = None
pool: asyncpg.Pool | None = None


class QueryRequest(BaseModel):
    sql: str
    args: Optional[List[Any]] = None


def validate_slug(slug: str) -> str:
    if not TENANT_RE.match(slug):
        raise HTTPException(status_code=400, detail="Invalid tenant")
    return slug


def tenant_role(slug: str) -> str:
    return f"tenant_{slug}_rw"


def tenant_schema(slug: str) -> str:
    return f"tenant_{slug}"


async def get_pool() -> asyncpg.Pool:
    assert pool is not None
    return pool


async def verify_request(request: Request) -> Dict[str, Any]:
    """
    Production-ready default: validate an OIDC ID token in Authorization header.

    - If you're using Cloud Run IAM auth (service-to-service), the caller sends an identity token.
    - For end-user auth, you can use Firebase mode and verify Firebase JWTs instead.
    """
    auth = request.headers.get("authorization") or request.headers.get("Authorization")
    if not auth or not auth.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = auth.split(" ", 1)[1].strip()

    if AUTH_MODE == "google_oidc":
        if not OIDC_AUDIENCE:
            raise RuntimeError("OIDC_AUDIENCE env var is required for google_oidc auth mode")
        try:
            # Verifies signature & audience; returns claims
            claims = id_token.verify_oauth2_token(token, grequests.Request(), audience=OIDC_AUDIENCE)
            return claims
        except Exception as e:
            raise HTTPException(status_code=401, detail=f"Invalid token: {e}")

    if AUTH_MODE == "firebase":
        if not FIREBASE_PROJECT_ID:
            raise RuntimeError("FIREBASE_PROJECT_ID env var is required for firebase auth mode")
        try:
            # Firebase tokens are Google-signed; audience = Firebase project id
            claims = id_token.verify_firebase_token(token, grequests.Request(), FIREBASE_PROJECT_ID)
            return claims
        except Exception as e:
            raise HTTPException(status_code=401, detail=f"Invalid token: {e}")

    raise RuntimeError("Unknown AUTH_MODE")


def tenant_from_claims(claims: Dict[str, Any]) -> str:
    """
    You should place tenant in a custom claim, e.g. claims['tenant'].
    For now, we accept:
      - claims['tenant']
      - OR claims['email'] domain mapping (optional later)
    """
    tenant = claims.get("tenant")
    if not tenant:
        raise HTTPException(status_code=403, detail="No tenant claim on token")
    return validate_slug(str(tenant))


@app.on_event("startup")
async def startup():
    global connector, pool
    connector = Connector()

    async def getconn() -> asyncpg.Connection:
        assert connector is not None
        conn = await connector.connect_async(
            INSTANCE_CONNECTION_NAME,
            "asyncpg",
            user=DB_USER,
            db=DB_NAME,
            enable_iam_auth=True,
            ip_type=IPTypes.PRIVATE,
        )
        return conn

    pool = await asyncpg.create_pool(
        min_size=1,
        max_size=10,
        init=None,
        connection_class=asyncpg.Connection,
        # asyncpg expects a connect callable via 'connect' kw in newer versions,
        # but create_pool supports 'connection_class' + 'init'. We'll use a workaround:
        # create_pool doesn't accept connect fn directly, so we use a custom pool factory below.
    )

    # Replace pool with a pool that uses our connector
    pool = await asyncpg.create_pool(
        min_size=1,
        max_size=10,
        command_timeout=30,
        connection_class=asyncpg.Connection,
        init=None,
        # 'connect' is supported by asyncpg.create_pool
        connect=getconn,
    )


@app.on_event("shutdown")
async def shutdown():
    global connector, pool
    if pool is not None:
        await pool.close()
    if connector is not None:
        connector.close()


async def run_in_tenant(conn: asyncpg.Connection, tenant_slug: str, sql: str, args: Optional[List[Any]]):
    t = validate_slug(tenant_slug)
    role = tenant_role(t)
    schema = tenant_schema(t)

    async with conn.transaction():
        # Safe because slug is validated strictly.
        await conn.execute(f'SET LOCAL ROLE "{role}"')
        await conn.execute(f"SET LOCAL search_path = {schema}, public")

        if args:
            return await conn.fetch(sql, *args)
        return await conn.fetch(sql)


@app.post("/tenants/{tenant_slug}/query")
async def tenant_query(
    tenant_slug: str,
    req: QueryRequest,
    claims: Dict[str, Any] = Depends(verify_request),
    pool: asyncpg.Pool = Depends(get_pool),
):
    # Enforce that token tenant matches path tenant
    token_tenant = tenant_from_claims(claims)
    if token_tenant != tenant_slug:
        raise HTTPException(status_code=403, detail="Tenant mismatch")

    async with pool.acquire() as conn:
        try:
            rows = await run_in_tenant(conn, tenant_slug, req.sql, req.args)
        except asyncpg.InsufficientPrivilegeError:
            raise HTTPException(status_code=403, detail="Access denied")
        except asyncpg.PostgresError as e:
            raise HTTPException(status_code=400, detail=str(e))

    return {"rows": [dict(r) for r in rows]}


@app.post("/tenants/{tenant_slug}")
async def create_tenant(
    tenant_slug: str,
    claims: Dict[str, Any] = Depends(verify_request),
    pool: asyncpg.Pool = Depends(get_pool),
):
    # Only allow admins. You can implement this via custom claim like claims['admin']=True
    if not claims.get("admin"):
        raise HTTPException(status_code=403, detail="Admin only")

    tenant_slug = validate_slug(tenant_slug)

    async with pool.acquire() as conn:
        async with conn.transaction():
            # provisioning role for role creation etc.
            await conn.execute("SET LOCAL ROLE platform_provisioner")
            await conn.execute("SELECT platform.create_tenant($1)", tenant_slug)

    return {"status": "created", "tenant": tenant_slug}
