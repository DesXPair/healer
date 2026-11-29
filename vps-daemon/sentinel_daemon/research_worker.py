"""Async Background AI Research Worker.

Consumes captured error events and queries configured local Ollama or OpenAI-compatible
coding models to produce structured Research Dossiers (root cause, affected files, patch plan).
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy import select, update

from sentinel_daemon.config import settings
from sentinel_daemon.database import CapturedError, ResearchDossier, get_sessionmaker
from sentinel_daemon.telegram_bridge import send_telegram_error_alert

logger = logging.getLogger("sentinel.research")

# Global async queue for errors awaiting AI research
research_queue: asyncio.Queue[str] = asyncio.Queue()


DOSSIER_SYSTEM_PROMPT = """You are SentinelHeal AI, an expert autonomous site-reliability and code-healing engine.
Your task is to analyze production runtime errors and container crash logs, then provide a structured, actionable diagnosis and code fix.

You MUST respond strictly with a valid JSON object matching this schema:
{
  "root_cause": "A concise explanation of why the crash occurred, citing exact lines and variables where possible.",
  "affected_files": ["repo/relative/path/to/file.ext"],
  "patch_plan": "Step-by-step description of the exact code fix or unified diff that resolves the issue.",
  "confidence_score": 0.95
}
Do not include any Markdown code fences (e.g., no ```json) or preamble before or after the JSON. Return raw JSON only.
"""


def extract_json_from_llm_output(raw_text: str) -> Dict[str, Any]:
    """Extracts JSON dictionary from raw model text even if wrapped in markdown fences."""
    cleaned = raw_text.strip()
    # Strip markdown fences if present
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", cleaned)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    # Attempt direct json parse
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        # Search for first '{' and last '}'
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            try:
                return json.loads(cleaned[start : end + 1])
            except json.JSONDecodeError:
                pass

    # Fallback structure if LLM failed to return parseable JSON
    return {
        "root_cause": cleaned[:500] if cleaned else "Unparseable LLM output",
        "affected_files": [],
        "patch_plan": cleaned,
        "confidence_score": 0.3,
    }


async def call_llm_for_dossier(
    exception_type: str,
    message: str,
    stack_trace: str,
    repo_relative_path: Optional[str],
    line_number: Optional[int],
    container_name: Optional[str],
) -> Dict[str, Any]:
    """Invokes configured Ollama or OpenAI-compatible endpoint."""
    provider = settings.LLM_PROVIDER
    if provider == "none":
        return {
            "root_cause": f"AI research disabled (LLM_PROVIDER=none). Exception: {exception_type} - {message}",
            "affected_files": [repo_relative_path] if repo_relative_path else [],
            "patch_plan": "Check the stack trace and modify the offending line.",
            "confidence_score": 0.5,
        }

    user_prompt = f"""Analyze this production application error:

Exception Type: {exception_type}
Message: {message}
Primary File: {repo_relative_path or 'unknown'}:{line_number or 0}
Container: {container_name or 'host'}

Stack Trace:
{stack_trace}
"""

    headers = {"Content-Type": "application/json"}
    if settings.LLM_API_KEY:
        headers["Authorization"] = f"Bearer {settings.LLM_API_KEY}"

    timeout = httpx.Timeout(settings.LLM_TIMEOUT_SECONDS)

    async with httpx.AsyncClient(timeout=timeout) as client:
        if provider == "ollama":
            # Ollama /api/chat endpoint
            url = f"{settings.LLM_BASE_URL.rstrip('/')}/api/chat"
            payload = {
                "model": settings.LLM_MODEL,
                "messages": [
                    {"role": "system", "content": DOSSIER_SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                "stream": False,
                "format": "json",
            }
            resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            raw_content = data.get("message", {}).get("content", "")
            return extract_json_from_llm_output(raw_content)

        elif provider == "openai":
            # OpenAI-compatible /v1/chat/completions endpoint
            base = settings.LLM_BASE_URL.rstrip("/")
            url = f"{base}/chat/completions" if base.endswith("/v1") else f"{base}/v1/chat/completions"
            payload = {
                "model": settings.LLM_MODEL,
                "messages": [
                    {"role": "system", "content": DOSSIER_SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0.2,
            }
            resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            choices = data.get("choices", [])
            raw_content = choices[0].get("message", {}).get("content", "") if choices else ""
            return extract_json_from_llm_output(raw_content)

        else:
            raise ValueError(f"Unknown LLM provider: {provider}")


async def process_research_job(error_id: str) -> None:
    """Processes a single error research task."""
    session_factory = get_sessionmaker()

    async with session_factory() as session:
        # 1. Fetch error
        stmt = select(CapturedError).where(CapturedError.id == error_id)
        res = await session.execute(stmt)
        err = res.scalar_one_or_none()
        if not err:
            logger.warning("Error %s not found for research", error_id)
            return

        # Check if already has a dossier
        d_stmt = select(ResearchDossier).where(ResearchDossier.error_id == error_id)
        d_res = await session.execute(d_stmt)
        if d_res.scalar_one_or_none():
            logger.info("Error %s already has research dossier", error_id)
            return

        logger.info("Starting AI research for error %s (%s)", error_id, err.exception_type)

        try:
            dossier_data = await call_llm_for_dossier(
                exception_type=err.exception_type,
                message=err.message,
                stack_trace=err.stack_trace,
                repo_relative_path=err.repo_relative_path,
                line_number=err.line_number,
                container_name=err.container_name,
            )

            # Store dossier
            dossier = ResearchDossier(
                error_id=err.id,
                root_cause=dossier_data.get("root_cause", "No root cause provided"),
                patch_plan=dossier_data.get("patch_plan", "No patch plan provided"),
                confidence_score=float(dossier_data.get("confidence_score", 0.0)),
                llm_model=settings.LLM_MODEL,
            )
            dossier.affected_files = dossier_data.get("affected_files", [])

            session.add(dossier)
            # Update error status
            err.status = "analyzed"
            await session.commit()
            logger.info("Successfully generated and saved research dossier for error %s", error_id)

            # Dispatch proactive Telegram alert if bot is configured
            await send_telegram_error_alert(
                error_id=err.id,
                exception_type=err.exception_type,
                container_name=err.container_name,
                repo_relative_path=err.repo_relative_path,
                line_number=err.line_number,
                root_cause=dossier.root_cause,
                confidence_score=dossier.confidence_score,
            )

        except Exception as e:
            logger.error("Failed to generate research dossier for error %s: %s", error_id, e, exc_info=True)


async def research_worker_loop() -> None:
    """Continuous background worker loop consuming research_queue."""
    logger.info("Research worker background loop started.")
    while True:
        try:
            error_id = await research_queue.get()
            await process_research_job(error_id)
            research_queue.task_done()
        except asyncio.CancelledError:
            logger.info("Research worker loop cancelled.")
            break
        except Exception as e:
            logger.error("Unexpected error in research worker loop: %s", e, exc_info=True)
            await asyncio.sleep(1)
