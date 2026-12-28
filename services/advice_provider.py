"""External models receive only locally computed metrics and fixed topic codes."""

import asyncio
import json
import re

import httpx

from core.config import get_settings
from core.exceptions import AppException
from core.security import increment_counter_with_ttl
from core.security_utils import safe_http_request
from services.partd_dates import kst_today

DAILY_CALLS = 1000
USER_DAILY_CALLS = 30
FAILURES_PER_MINUTE = 5
COOLDOWN_SECONDS = 60
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
MAX_COMPLETION_TOKENS = 1024
MAX_RESPONSE_CHARS = 4000
UNSAFE_MARKDOWN_RE = re.compile(r"<\s*/?\s*[a-zA-Z!]|@|https?:|\]\(", re.IGNORECASE)

TOPICS = (
    "봉사",
    "외국어",
    "자격증",
    "대회",
    "인성",
    "직업기초",
    "전문기술",
    "인문",
    "졸업",
    "벌점",
    "증빙",
    "심사",
    "진로",
    "취업",
    "학습",
)


def topics(message):
    return [key for key in TOPICS if key in message]


async def reserve_call(redis, provider, uid):
    if await redis.get(f"ai:open:{provider}"):
        return False
    # The date changes at midnight in Korea. TTL is only for pruning old buckets.
    bucket = f"ai:requests:{kst_today()}"
    if await increment_counter_with_ttl(redis, f"{bucket}:{uid}", 86400) > USER_DAILY_CALLS:
        return False
    return await increment_counter_with_ttl(redis, bucket, 86400) <= DAILY_CALLS


async def generate(task, metrics, *, redis, uid):
    cfg = get_settings()
    provider = cfg.AI_PROVIDER
    model = (cfg.AI_MODEL or "").strip() or (DEFAULT_OPENAI_MODEL if provider == "openai" else "")
    if provider not in ("gemini", "openai") or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", model):
        return None
    prompt = (
        "학교 인증제 상담·분석을 돕는 AI입니다. 아래 주제와 비식별 수치에 근거해 핵심 요약과 실행 제안을 "
        "간결한 한국어 Markdown(소제목·글머리 기호 활용)으로 작성하세요. "
        "개인, 점수, 승인 여부, 링크, HTML 태그 및 제도 요건을 추측하거나 포함하지 마세요. "
        + task
        + " "
        + json.dumps(metrics, ensure_ascii=False)
    )
    if provider == "gemini" and cfg.GEMINI_API_KEY:
        host = "generativelanguage.googleapis.com"
        url = f"https://{host}/v1beta/models/{model}:generateContent"
        headers = {"x-goog-api-key": cfg.GEMINI_API_KEY}
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"maxOutputTokens": MAX_COMPLETION_TOKENS},
        }
    elif provider == "openai" and cfg.OPENAI_API_KEY:
        host = "api.openai.com"
        url = f"https://{host}/v1/chat/completions"
        headers = {"Authorization": f"Bearer {cfg.OPENAI_API_KEY}"}
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "max_completion_tokens": MAX_COMPLETION_TOKENS,
        }
    else:
        return None
    if not await reserve_call(redis, provider, uid):
        return None
    timeout = max(0.1, min(25, cfg.AI_TIMEOUT_SECONDS))
    try:
        async with asyncio.timeout(timeout):
            response = await safe_http_request(
                "POST", url, headers=headers, json=payload, allowed_hosts=[host], timeout=timeout
            )
            response.raise_for_status()
            body = response.json()
            if provider == "gemini":
                text = body["candidates"][0]["content"]["parts"][0]["text"]
            else:
                text = body["choices"][0]["message"]["content"]
            if (
                not isinstance(text, str)
                or not text.strip()
                or len(text) > MAX_RESPONSE_CHARS
                or UNSAFE_MARKDOWN_RE.search(text)
            ):
                raise ValueError("Invalid model response")
            return "LLM_" + provider.upper(), text.strip()
    except (TimeoutError, httpx.HTTPError, AppException, ValueError, TypeError, KeyError, IndexError, OSError):
        if await increment_counter_with_ttl(redis, f"ai:failures:{provider}", 60) >= FAILURES_PER_MINUTE:
            await redis.setex(f"ai:open:{provider}", COOLDOWN_SECONDS, "1")
        return None


async def advise(data, key, task, metrics, *, redis, uid):
    data.update(analysis_source="RULE_FALLBACK", fallback_used=True)
    result = await generate(task, metrics, redis=redis, uid=uid)
    if result:
        source, suggestion = result
        data[key] += "\n\n" + suggestion
        data.update(analysis_source=source, fallback_used=False)
    return data
