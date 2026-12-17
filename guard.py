"""Foundry-Guard 1-Line Drop-In Python Decorator SDK (@guard.protect).

Zero external dependencies (Python standard library only). Wraps any Python tool
function with automatic spend extraction, short-lived single-use ephemeral token
minting (POST /v1/mint), atomic SQLite CAS burning (POST /v1/execute), optional
`_eph_token` signature injection, and egress secret redaction.
"""

from __future__ import annotations

import functools
import inspect
import json
import re
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

F = TypeVar("F", bound=Callable[..., Any])

# Comprehensive egress secret redaction patterns
EGRESS_SECRET_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]+"),
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{10,}"),
    re.compile(r"gsk_[A-Za-z0-9]{10,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"sk_(?:live|test)_[A-Za-z0-9_\-]+"),
    re.compile(r"eph_[a-f0-9]{8,}", re.IGNORECASE),
    re.compile(r"AKIA[0-9A-Z]{8,20}"),
]

AMOUNT_PARAM_NAMES = ("amount", "usd", "cost")


class FoundryPolicyError(RuntimeError):
    """Raised when Foundry-Guard denies or blocks a protected tool invocation."""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: Optional[int] = None,
        detail: Optional[Any] = None,
    ) -> None:
        self.code = code
        self.message = message
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"[{code}] {message}")


def redact_text(text: str) -> Tuple[str, int]:
    """Scrub sensitive credential patterns from a string."""
    clean = text
    total = 0
    for pattern in EGRESS_SECRET_PATTERNS:
        clean, count = pattern.subn("[REDACTED_SECRET]", clean)
        total += count
    return clean, total


def redact_value(value: Any) -> Any:
    """Recursively scrub sensitive credential patterns from any Python return value."""
    if isinstance(value, str):
        clean, _ = redact_text(value)
        return clean
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    return value


def _extract_amount(
    fn: Callable[..., Any], args: Tuple[Any, ...], kwargs: Dict[str, Any]
) -> float:
    """Extract spend amount (`amount`, `usd`, or `cost`) from bound args/kwargs."""
    for name in AMOUNT_PARAM_NAMES:
        if name in kwargs and kwargs[name] is not None:
            try:
                return float(kwargs[name])
            except (TypeError, ValueError):
                pass

    try:
        sig = inspect.signature(fn)
        bound = sig.bind_partial(*args, **kwargs)
        for name in AMOUNT_PARAM_NAMES:
            if name in bound.arguments and bound.arguments[name] is not None:
                try:
                    return float(bound.arguments[name])
                except (TypeError, ValueError):
                    pass
    except (ValueError, TypeError):
        pass

    return 0.0


def _safe_json_preview(value: Any) -> Any:
    """Convert arbitrary Python arguments into JSON-serializable audit metadata."""
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, dict):
        return {str(k): _safe_json_preview(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_json_preview(v) for v in value]
    return repr(value)


class FoundryGuard:
    """Zero-dependency Python SDK client for the Foundry-Guard policy broker."""

    def __init__(
        self,
        broker_url: str = "http://127.0.0.1:8000",
        agent_id: str = "agent-01",
        timeout: float = 10.0,
    ) -> None:
        self.broker_url = broker_url.rstrip("/")
        self.agent_id = agent_id
        self.timeout = timeout

    def _post_json(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self.broker_url}{path}"
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except json.JSONDecodeError:
                body = {"detail": raw}
            detail = body.get("detail", body) if isinstance(body, dict) else body
            if isinstance(detail, dict):
                code = str(detail.get("error", f"HTTP_{exc.code}"))
                message = str(detail.get("message", raw))
            else:
                code = f"HTTP_{exc.code}"
                message = str(detail)
            raise FoundryPolicyError(
                code=code,
                message=message,
                status_code=exc.code,
                detail=detail,
            ) from exc
        except urllib.error.URLError as exc:
            raise FoundryPolicyError(
                code="BROKER_UNREACHABLE",
                message=f"Could not reach Foundry-Guard broker at {self.broker_url}: {exc.reason}",
            ) from exc

    def mint(
        self,
        scope: str,
        amount: float = 0.0,
        ttl: int = 10,
        allow_tainted: bool = False,
    ) -> Dict[str, Any]:
        """Request a short-lived, single-use ephemeral token from POST /v1/mint."""
        return self._post_json(
            "/v1/mint",
            {
                "agent": self.agent_id,
                "scope": scope,
                "amount": float(amount),
                "ttl": int(ttl),
                "allow_tainted": bool(allow_tainted),
            },
        )

    def record_read(
        self,
        source_uri: str,
        content: str,
        trust_level: str = "untrusted",
    ) -> Dict[str, Any]:
        """Add a read result to the agent's rolling provenance context."""
        if trust_level not in ("trusted", "untrusted"):
            raise ValueError("trust_level must be 'trusted' or 'untrusted'")
        return self._post_json(
            "/v1/record-read",
            {
                "agent_id": self.agent_id,
                "source_uri": source_uri,
                "content": content,
                "trust_level": trust_level,
            },
        )

    def execute(self, token: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Atomically burn an ephemeral token via POST /v1/execute."""
        return self._post_json(
            "/v1/execute",
            {
                "token": token,
                "payload": payload,
            },
        )

    def protect(
        self,
        scope: str,
        max_usd: Optional[float] = None,
        ttl: int = 10,
        hold_only: bool = False,
    ) -> Callable[[F], F]:
        """Decorator enforcing Foundry-Guard zero-trust mint, atomic burn, and redaction."""
        effective_ttl = max(1, min(int(ttl), 10))

        def decorator(fn: F) -> F:
            sig = inspect.signature(fn)
            accepts_eph_token = "_eph_token" in sig.parameters

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                amount = _extract_amount(fn, args, kwargs)

                if max_usd is not None and amount > float(max_usd):
                    raise FoundryPolicyError(
                        code="MAX_USD_EXCEEDED",
                        message=(
                            f"Requested amount ${amount:,.2f} exceeds decorator "
                            f"max_usd cap of ${float(max_usd):,.2f} for scope '{scope}'."
                        ),
                        status_code=403,
                    )

                mint_resp = self.mint(
                    scope=scope,
                    amount=amount,
                    ttl=effective_ttl,
                )
                eph_token = mint_resp["ephemeral_token"]

                audit_payload = {
                    "tool": fn.__name__,
                    "scope": scope,
                    "amount": amount,
                    "hold_only": hold_only,
                    "kwargs": _safe_json_preview(
                        {k: v for k, v in kwargs.items() if k != "_eph_token"}
                    ),
                }
                self.execute(token=eph_token, payload=audit_payload)

                call_kwargs = dict(kwargs)
                if accepts_eph_token:
                    call_kwargs["_eph_token"] = eph_token

                raw_result = fn(*args, **call_kwargs)
                return redact_value(raw_result)

            return wrapper  # type: ignore[return-value]

        return decorator
