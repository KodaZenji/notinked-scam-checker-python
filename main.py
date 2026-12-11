import asyncio
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Literal
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException
from upstash_redis.asyncio import Redis

app = FastAPI(title="NotInked Scam Checker (Python)")

# Lets the Next.js page (port 3000) call this server (port 8000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["POST"],
    allow_headers=["Content-Type"],
)


# Your React page reads `data.error`, so send errors in that shape
@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code)


@app.exception_handler(RequestValidationError)
async def bad_request(request: Request, exc: RequestValidationError):
    return JSONResponse({"error": "Missing message text"}, status_code=400)

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
TURNSTILE_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
MODEL = "openai/gpt-oss-20b"
DAILY_LIMIT = 5

# Reads UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN from .env
redis = Redis.from_env()

SYSTEM_PROMPT = """You are a scam-detection assistant for a crypto/Web3 safety tool called NotInked.

Analyze the pasted message, DM, or offer for scam signals. Look for:
- Urgency or pressure language ("act now", "limited time", "your account will be locked")
- Impersonation of official support, exchanges, or well-known projects
- Requests for seed phrases, private keys, or wallet connection to unknown sites
- Unrealistic returns or "guaranteed" profit claims
- Suspicious or shortened links, fake domains that mimic real ones
- Generic greetings combined with a specific-sounding "opportunity"

Respond ONLY with valid JSON in this exact shape, no other text:
{
  "risk": "red" | "yellow" | "green",
  "score": <number 0-100, higher = more likely a scam>,
  "reasons": ["short reason 1", "short reason 2"],
  "summary": "one plain-English sentence explaining the verdict"
}

risk mapping: red = 70-100 (very likely a scam), yellow = 30-69 (suspicious, be cautious), green = 0-29 (no strong scam signals found)."""


# ---------- Data shapes (Pydantic checks these for us) ----------

class CheckRequest(BaseModel):
    # populate_by_name lets us use turnstile_token in Python
    # while the page sends turnstileToken
    model_config = ConfigDict(populate_by_name=True)

    text: str = Field(min_length=1, max_length=4000)
    turnstile_token: str = Field(alias="turnstileToken")


class ScamResult(BaseModel):
    risk: Literal["red", "yellow", "green"]
    score: int = Field(ge=0, le=100)
    reasons: list[str]
    summary: str


class CheckResponse(ScamResult):
    remaining: int
    limit: int
    resetsAt: str


# ---------- Step 1: is this a human? (Cloudflare Turnstile) ----------

async def verify_turnstile(token: str, ip: str) -> bool:
    secret = os.environ.get("TURNSTILE_SECRET_KEY")
    if not secret:
        return False
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            res = await client.post(
                TURNSTILE_URL,
                data={"secret": secret, "response": token, "remoteip": ip},
            )
        return res.json().get("success") is True
    except httpx.HTTPError:
        return False


# ---------- Step 2: daily limit per IP (Upstash Redis) ----------

async def check_rate_limit(ip: str) -> tuple[bool, int, str]:
    """Counts requests per IP per day. Returns (allowed, remaining, resets_at)."""
    now = datetime.now(timezone.utc)
    key = f"notinked-py:rate:{ip}:{now.date().isoformat()}"
    count = await redis.incr(key)
    if count == 1:
        await redis.expire(key, 86400)  # key deletes itself after 24 hours
    tomorrow = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return count <= DAILY_LIMIT, max(0, DAILY_LIMIT - count), tomorrow.isoformat()


# ---------- Step 3: look at links inside the message ----------

def extract_urls(text: str) -> list[str]:
    urls = re.findall(r"https?://[^\s<>()]+", text)
    return list({u.rstrip("),.!?;:") for u in urls})


async def resolve_domain(url: str) -> str | None:
    """Follow redirects (e.g. short links) and return the final domain."""
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=5) as client:
            res = await client.get(url)
        return urlparse(str(res.url)).hostname
    except httpx.HTTPError:
        return None


async def resolve_all(urls: list[str]) -> list[str]:
    """Resolve every link at the same time, keep the ones that worked."""
    domains = await asyncio.gather(*(resolve_domain(u) for u in urls))
    return sorted({d for d in domains if d})


# ---------- Step 4: ask the LLM (Groq) ----------

async def check_with_groq(text: str, domains: list[str]) -> ScamResult:
    api_key = os.environ["GROQ_API_KEY"]

    user_content = text
    if domains:
        user_content += "\n\nResolved URL context:\n" + "\n".join(domains)

    async with httpx.AsyncClient(timeout=30) as client:
        res = await client.post(
            GROQ_URL,
            headers={"Authorization": f"Bearer {api_key}"},
            json={
                "model": MODEL,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_content},
                ],
                "temperature": 0.2,
                "response_format": {"type": "json_object"},
            },
        )
    if res.status_code != 200:
        raise HTTPException(502, f"Groq API error: {res.status_code}")

    raw = res.json()["choices"][0]["message"]["content"]
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise HTTPException(502, "Groq returned non-JSON response")

    # Same safety net as the TypeScript version: bad risk value -> yellow
    if data.get("risk") not in ("red", "yellow", "green"):
        data["risk"] = "yellow"

    try:
        return ScamResult(**data)
    except Exception:
        raise HTTPException(502, "Groq returned an unexpected shape")


# ---------- The endpoint: runs the steps in order ----------

@app.post("/scam-check", response_model=CheckResponse)
async def scam_check(body: CheckRequest, request: Request):
    ip = request.client.host if request.client else "unknown"

    if not await verify_turnstile(body.turnstile_token, ip):
        raise HTTPException(403, "Verification failed. Refresh and try again.")

    allowed, remaining, resets_at = await check_rate_limit(ip)
    if not allowed:
        return JSONResponse(
            {"error": "Daily check limit reached", "limit": DAILY_LIMIT,
             "remaining": 0, "resetsAt": resets_at},
            status_code=429,
        )

    resolved = await resolve_all(extract_urls(body.text))
    result = await check_with_groq(body.text, resolved)

    return CheckResponse(**result.model_dump(), remaining=remaining,
                         limit=DAILY_LIMIT, resetsAt=resets_at)

