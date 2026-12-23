import os
import time
import json
import hashlib
import logging
from fastapi import FastAPI, HTTPException, Header, Request
import httpx
import jwt
import pymysql

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper())
logger = logging.getLogger(__name__)

app = FastAPI()

JWT_SECRET = os.environ["JWT_SECRET"]
MCPJUNGLE_URL = os.environ["MCPJUNGLE_INTERNAL_URL"]
OPA_URL = os.environ.get("OPA_URL", "http://opa:8181")
DOLT_HOST = os.environ.get("DOLT_HOST", "dolt")
DOLT_PORT = int(os.environ.get("DOLT_PORT", "3306"))
DOLT_USER = os.environ.get("DOLT_USER", "root")
DOLT_PASSWORD = os.environ.get("DOLT_PASSWORD", "root")
DOLT_DB = os.environ.get("DOLT_DB", "harness")
TOKEN_TTL = int(os.environ.get("TOKEN_TTL", "900"))  # 15 min
UPSTREAM_TIMEOUT = float(os.environ.get("UPSTREAM_TIMEOUT", "180"))

CLIENTS = {
    "deterministic-validator": {
        "secret": os.environ.get("VALIDATOR_SECRET", "validator-secret"),
        "role": "deterministic_validator",
    },
}


def get_dolt_conn():
    return pymysql.connect(
        host=DOLT_HOST,
        port=DOLT_PORT,
        user=DOLT_USER,
        password=DOLT_PASSWORD,
        database=DOLT_DB,
        autocommit=True,
    )


@app.post("/oauth/token")
async def token(request: Request):
    form = await request.form()
    grant_type = form.get("grant_type")
    client_id = form.get("client_id")
    client_secret = form.get("client_secret")

    if grant_type != "client_credentials":
        raise HTTPException(400, "unsupported_grant_type")
    client = CLIENTS.get(client_id)
    if not client or client["secret"] != client_secret:
        raise HTTPException(401, "invalid_client")

    now = int(time.time())
    payload = {
        "sub": client_id,
        "role": client["role"],
        "iat": now,
        "exp": now + TOKEN_TTL,
    }
    access_token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": TOKEN_TTL,
    }


@app.post("/api/v0/tools/invoke")
async def invoke(
    request: Request, authorization: str | None = Header(default=None)
):
    # 1. Validate token
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing_token")
    raw_token = authorization[7:]
    try:
        claims = jwt.decode(raw_token, JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "token_expired")
    except jwt.InvalidTokenError:
        raise HTTPException(401, "invalid_token")

    role = claims["role"]
    body = await request.json()
    full_tool = body.get("name", "")
    short_tool = full_tool.split("__")[-1] if "__" in full_tool else full_tool

    # 2. Consult OPA
    try:
        async with httpx.AsyncClient() as client:
            opa_resp = await client.post(
                f"{OPA_URL}/v1/data/harness/allow",
                json={"input": {"agent_role": role, "tool_name": short_tool}},
                timeout=5.0,
            )
        allowed = opa_resp.json().get("result", False)
    except Exception as e:
        logger.error("OPA unreachable: %s", e)
        allowed = False

    rule = f"harness.allow[{role}]"

    # 3. Write audit + deny
    if not allowed:
        deny_hash = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
        _write_audit(claims["sub"], full_tool, short_tool, deny_hash, None, "deny", rule, 0)
        raise HTTPException(403, "policy_denied")

    # 4. Forward to MCPJungle
    start = int(time.time() * 1000)
    async with httpx.AsyncClient() as client:
        upstream = await client.post(
            f"{MCPJUNGLE_URL}/api/v0/tools/invoke",
            json=body,
            timeout=UPSTREAM_TIMEOUT,
        )
    latency = int(time.time() * 1000) - start

    req_hash = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
    resp_hash = hashlib.sha256(upstream.text.encode()).hexdigest()[:16]

    _write_audit(claims["sub"], full_tool, short_tool, req_hash, resp_hash, "allow", rule, latency)

    upstream.raise_for_status()
    result = upstream.json()

    if short_tool == "validate_diff":
        verdict = _extract_verdict(result)
        if verdict is not None:
            _write_verdict(claims["sub"], req_hash, verdict)
        else:
            logger.warning("validate_diff response had no recognisable verdict; verdict_log not written")
    return result


def _extract_verdict(payload) -> dict | None:
    """Find the validator output (a dict with 'verdict' and 'audit') in an MCPJungle response.

    The output may be the payload itself, nested under keys such as 'structuredContent' /
    'result', or JSON-encoded in the text of a 'content' item.
    """
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            return None
    if isinstance(payload, dict):
        if "verdict" in payload and isinstance(payload.get("audit"), dict):
            return payload
        for value in payload.values():
            found = _extract_verdict(value)
            if found is not None:
                return found
    elif isinstance(payload, list):
        for item in payload:
            found = _extract_verdict(item)
            if found is not None:
                return found
    return None


def _write_verdict(agent_id: str, req_hash: str, output: dict):
    """Persist the final verdict, so BLOCK/ESCALATE/ALLOW decisions are auditable, not just tool calls."""
    conn = None
    try:
        audit = output.get("audit", {})
        conn = get_dolt_conn()
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO verdict_log
                   (agent_id, request_hash, thread_id, verdict, risk_profile, policy_version,
                    policy_commit_hash, diff_lines, checks_json, timestamp_ms)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    agent_id,
                    req_hash,
                    str(audit.get("thread_id", ""))[:128],
                    output.get("verdict"),
                    output.get("risk_profile"),
                    output.get("policy_version"),
                    audit.get("policy_commit_hash"),
                    audit.get("diff_lines"),
                    json.dumps(output.get("checks", [])),
                    int(time.time() * 1000),
                ),
            )
            cur.execute(
                "CALL DOLT_COMMIT('-Am', %s)",
                (f"verdict: {output.get('verdict')} by {agent_id}",),
            )
    except Exception as e:
        logger.error("Dolt verdict write failed: %s", e)
    finally:
        if conn:
            conn.close()


def _write_audit(agent_id, tool_name, server_id, req_hash, resp_hash, decision, rule, latency_ms):
    conn = None
    try:
        conn = get_dolt_conn()
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO audit_log
                   (agent_id, tool_name, server_id, request_hash, response_hash,
                    policy_decision, policy_rule, timestamp_ms, latency_ms)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    agent_id, tool_name, server_id, req_hash, resp_hash,
                    decision, rule, int(time.time() * 1000), latency_ms,
                ),
            )
            cur.execute(
                "CALL DOLT_COMMIT('-Am', %s)",
                (f"audit: {tool_name} by {agent_id} [{decision}]",),
            )
    except Exception as e:
        logger.error("Dolt audit write failed: %s", e)
    finally:
        if conn:
            conn.close()
