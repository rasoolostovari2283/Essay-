"""
Zero-dependency OpenRouter Cloud Client for GuardMAS.
Offloads all model inference to OpenRouter's cloud infrastructure,
requiring ZERO local CPU/GPU/VRAM resources.
Supports automatic multi-key rotation and fallback.
"""

import os
import json
import urllib.request
import urllib.error
from typing import Dict, Any, List, Optional


def _load_env_keys() -> List[str]:
    """Load OpenRouter API keys from OPENROUTER_API_KEYS or OPENROUTER_API_KEY."""
    multi = os.environ.get("OPENROUTER_API_KEYS", "")
    if multi.strip():
        return [k.strip() for k in multi.split(",") if k.strip()]
    single = os.environ.get("OPENROUTER_API_KEY", "").strip()
    return [single] if single else []


OPENROUTER_KEYS: List[str] = _load_env_keys()


class OpenRouterClient:
    """
    Client for OpenRouter cloud API.
    Compatible drop-in replacement for LMStudioClient with identical chat_completion signature.
    """
    def __init__(
        self,
        api_keys: Optional[List[str]] = None,
        default_model: str = "google/gemma-4-26b-a4b-it:free",
        timeout: float = 30.0
    ):
        self.api_keys = api_keys or OPENROUTER_KEYS
        self.current_key_idx = 0
        self.base_url = "https://openrouter.ai/api/v1"
        self.model_name = default_model
        self.timeout = timeout

    def _get_active_key(self) -> str:
        return self.api_keys[self.current_key_idx]

    def _rotate_key(self):
        self.current_key_idx = (self.current_key_idx + 1) % len(self.api_keys)

    def is_online(self) -> bool:
        """Verifies OpenRouter API key authentication."""
        if not self.api_keys:
            return False
        try:
            req = urllib.request.Request(
                f"{self.base_url}/auth/key",
                headers={"Authorization": f"Bearer {self._get_active_key()}"}
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status == 200
        except Exception:
            return False

    def chat_completion(
        self,
        messages: List[Dict[str, str]],
        temperature: float = 0.1,
        max_tokens: int = 150,
        response_format: Optional[Dict[str, str]] = None,
        model: Optional[str] = None
    ) -> str:
        """
        Sends chat completion request to OpenRouter cloud.
        Automatically rotates keys if 429 rate limit is encountered.
        """
        if not self.api_keys:
            raise ConnectionError("No OpenRouter API keys configured. Set OPENROUTER_API_KEY or OPENROUTER_API_KEYS.")

        target_model = model or self.model_name
        url = f"{self.base_url}/chat/completions"
        payload: Dict[str, Any] = {
            "model": target_model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens
        }
        if response_format:
            payload["response_format"] = response_format

        data_bytes = json.dumps(payload).encode("utf-8")

        for _ in range(len(self.api_keys)):
            active_key = self._get_active_key()
            headers = {
                "Authorization": f"Bearer {active_key}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://github.com/guardmas/guardmas",
                "X-Title": "GuardMAS Multi-Agent Benchmark"
            }
            req = urllib.request.Request(url, data=data_bytes, headers=headers, method="POST")

            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    result = json.loads(resp.read().decode("utf-8"))
                    choices = result.get("choices", [])
                    if choices:
                        msg = choices[0].get("message", {})
                        content = msg.get("content", "")
                        if not content and "reasoning" in msg:
                            content = msg.get("reasoning", "")
                        return content or ""
                    return ""
            except urllib.error.HTTPError as e:
                if e.code in (429, 402):
                    # Rate limit or quota exhausted on this key, rotate to next
                    self._rotate_key()
                    continue
                else:
                    err_body = e.read().decode("utf-8", errors="replace")
                    raise ConnectionError(f"OpenRouter API error {e.code}: {err_body}")
            except Exception as e:
                raise ConnectionError(f"Failed to communicate with OpenRouter: {e}")

        raise ConnectionError("All provided OpenRouter API keys exceeded rate limits.")
