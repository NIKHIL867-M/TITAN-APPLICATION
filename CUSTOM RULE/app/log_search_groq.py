"""
Log Search Assistant — Groq call (Ask TITAN).

Deliberately separate from groq_client.py's parse_rule() pipeline: this is a
plain free-text Q&A over real log evidence, not NL->IR structured parsing, and
it uses its own two API keys (log_search_groq_api_key_1/2 in config.py) so a
rate limit on one feature never affects the other.

Fallback is key-based, not model-based: try key 1, and only on a rate limit
or outright failure, try key 2 once. Whichever key answers is reported back
so the caller (and the GUI) can see which one was actually used.
"""

from __future__ import annotations

from dataclasses import dataclass

from groq import AsyncGroq, APIStatusError, APITimeoutError, APIConnectionError

from app.config import get_settings
from app.log_search import EvidenceBundle

_SYSTEM_PROMPT = (
    "You are TITAN Endpoint's Log Search Assistant. You answer questions about "
    "activity on THIS machine using ONLY the log evidence given to you below — "
    "real lines pulled from TITAN's own Process/Network/Application/File/Port/"
    "Correlator logs. Rules:\n"
    "1. Never guess or use outside knowledge about what 'probably' happened. "
    "If the evidence does not show something, say plainly that you found no "
    "evidence of it in the provided logs — do not speculate.\n"
    "2. When you do find something relevant, say which log component it came "
    "from (e.g. Process, Network, File) and quote or closely paraphrase the "
    "specific field values (process name, path, pid, ip, hash, time) that "
    "support your answer.\n"
    "3. Be concise. A few sentences, not an essay."
)


@dataclass
class LogSearchResult:
    success: bool
    answer: str | None = None
    error: str | None = None
    key_used: str | None = None  # "primary" | "secondary"
    model_used: str | None = None


def _build_user_message(question: str, evidence: EvidenceBundle) -> str:
    if not evidence.matched_text:
        evidence_note = (
            "No log lines matched this question's keywords in any scanned "
            "component. Scanned components: "
            f"{', '.join(evidence.components_scanned) or 'none available'}."
        )
    else:
        fallback_note = (
            " (no keywords could be extracted from the question, so these are "
            "simply the most recent lines available, not keyword matches)"
            if evidence.used_recency_fallback
            else ""
        )
        evidence_note = (
            f"Evidence below{fallback_note}:\n\n{evidence.matched_text}"
        )

    return f"Question: {question}\n\n{evidence_note}"


async def _try_call(api_key: str, model: str, messages: list[dict], timeout_s: float):
    client = AsyncGroq(api_key=api_key, timeout=timeout_s)
    try:
        response = await client.chat.completions.create(
            model=model,
            messages=messages,
            temperature=0,
            max_tokens=1024,
        )
        content = response.choices[0].message.content or ""
        return content, None
    except APIStatusError as e:
        if e.status_code == 429:
            return None, "rate_limited"
        return None, f"API error {e.status_code}: {str(e)[:200]}"
    except (APITimeoutError, TimeoutError):
        return None, f"Request timed out after {timeout_s}s"
    except APIConnectionError:
        return None, "Cannot connect to Groq API — check network"
    except Exception as e:  # noqa: BLE001 — surfaced to the caller, not swallowed
        return None, f"Unexpected error: {str(e)[:200]}"
    finally:
        await client.close()


async def ask_log_question(question: str, evidence: EvidenceBundle) -> LogSearchResult:
    settings = get_settings()
    key_1 = settings.log_search_groq_api_key_1
    key_2 = settings.log_search_groq_api_key_2

    if not key_1 and not key_2:
        return LogSearchResult(
            success=False,
            error=(
                "No Log Search API key configured — set LOG_SEARCH_GROQ_API_KEY_1 "
                "(and optionally _2) in .env or the DPAPI secret store."
            ),
        )

    model = settings.primary_model
    messages = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": _build_user_message(question, evidence)},
    ]
    timeout_s = float(settings.request_timeout_s)

    attempts: list[tuple[str, str]] = []
    if key_1:
        attempts.append(("primary", key_1))
    if key_2:
        attempts.append(("secondary", key_2))

    last_error: str | None = None
    for label, key in attempts:
        content, error = await _try_call(key, model, messages, timeout_s)
        if content:
            return LogSearchResult(success=True, answer=content, key_used=label, model_used=model)
        last_error = error

    return LogSearchResult(
        success=False,
        error=last_error or "All configured Log Search API keys failed.",
    )
