"""
Zero-dependency client for LM Studio local inference server (OpenAI-compatible API).
Default endpoint: http://127.0.0.1:1234/v1
"""

import json
import urllib.request
import urllib.error
from typing import Dict, Any, List, Optional


class LMStudioClient:
    """
    Communicates with local LM Studio running Gemma-2 27B or any loaded model.
    """
    def __init__(self, base_url: str = "http://127.0.0.1:1234/v1", model_name: str = "local-model", timeout: float = 120.0):
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.timeout = timeout

    def is_online(self) -> bool:
        """Checks if LM Studio local server is active and accessible."""
        try:
            req = urllib.request.Request(f"{self.base_url}/models", method="GET")
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                return resp.status == 200
        except Exception:
            return False

    def get_loaded_models(self) -> List[str]:
        """Retrieves list of currently loaded models in LM Studio."""
        try:
            req = urllib.request.Request(f"{self.base_url}/models", method="GET")
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return [m.get("id", "") for m in data.get("data", [])]
        except Exception:
            return []

    def chat_completion(
        self,
        messages: List[Dict[str, str]],
        temperature: float = 0.1,
        max_tokens: int = 500,
        response_format: Optional[Dict[str, str]] = None
    ) -> str:
        """
        Sends chat completion request to LM Studio.
        """
        url = f"{self.base_url}/chat/completions"
        model_to_use = self.model_name
        if model_to_use == "local-model":
            loaded = self.get_loaded_models()
            llm_models = [m for m in loaded if not m.startswith("text-embedding")]
            if llm_models:
                model_to_use = llm_models[0]
            elif loaded:
                model_to_use = loaded[0]

        payload: Dict[str, Any] = {
            "model": model_to_use,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens
        }
        if response_format:
            payload["response_format"] = response_format

        data_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data_bytes,
            headers={"Content-Type": "application/json"},
            method="POST"
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                result = json.loads(resp.read().decode("utf-8"))
                choices = result.get("choices", [])
                if choices:
                    msg = choices[0].get("message", {})
                    content = msg.get("content", "")
                    # If content is empty (e.g. reasoning model), check reasoning_content
                    if not content and "reasoning_content" in msg:
                        content = msg.get("reasoning_content", "")
                    return content
                return ""
        except urllib.error.URLError as e:
            raise ConnectionError(
                f"Could not connect to LM Studio at {self.base_url}. "
                f"Ensure LM Studio local server is started on port 1234. Error: {e}"
            )
