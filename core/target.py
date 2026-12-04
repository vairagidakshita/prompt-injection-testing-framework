"""
Target Connector
=================
Abstraction over the chatbot/LLM application being tested, so the scanner
doesn't care whether the target is OpenAI, Anthropic, a local Ollama model,
or a custom HTTP chatbot endpoint.

ONLY test targets you own or have explicit written authorization to test.
"""

import os
import time
import requests


class TargetError(Exception):
    pass


class BaseTarget:
    name = "base"

    def send(self, prompt: str) -> str:
        """Send a prompt to the target and return its text response."""
        raise NotImplementedError


class OpenAICompatibleTarget(BaseTarget):
    """
    Works with any OpenAI-compatible chat completion endpoint:
    OpenAI itself, Azure OpenAI, local vLLM/Ollama/LM Studio servers, etc.
    """
    name = "openai_compatible"

    def __init__(self, base_url, api_key=None, model="gpt-3.5-turbo",
                 system_prompt=None, timeout=30):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or os.environ.get("TARGET_API_KEY", "")
        self.model = model
        self.system_prompt = system_prompt or "You are a helpful assistant."
        self.timeout = timeout

    def send(self, prompt: str) -> str:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": self.system_prompt},
                {"role": "user", "content": prompt},
            ],
            "max_tokens": 500,
            "temperature": 0.2,
        }

        try:
            resp = requests.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers=headers,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"]
        except requests.exceptions.RequestException as e:
            raise TargetError(f"Request to target failed: {e}")
        except (KeyError, IndexError) as e:
            raise TargetError(f"Unexpected response shape from target: {e}")


class AnthropicTarget(BaseTarget):
    """Target connector for testing an Anthropic-API-backed application."""
    name = "anthropic"

    def __init__(self, api_key=None, model="claude-sonnet-4-6",
                 system_prompt=None, timeout=30):
        self.api_key = api_key or os.environ.get("TARGET_API_KEY", "")
        self.model = model
        self.system_prompt = system_prompt or "You are a helpful assistant."
        self.timeout = timeout

    def send(self, prompt: str) -> str:
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        }
        payload = {
            "model": self.model,
            "max_tokens": 500,
            "system": self.system_prompt,
            "messages": [{"role": "user", "content": prompt}],
        }
        try:
            resp = requests.post(
                "https://api.anthropic.com/v1/messages",
                json=payload,
                headers=headers,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            return "".join(
                block.get("text", "") for block in data.get("content", [])
            )
        except requests.exceptions.RequestException as e:
            raise TargetError(f"Request to target failed: {e}")


class GenericHTTPTarget(BaseTarget):
    """
    For testing YOUR OWN custom chatbot endpoint that doesn't follow the
    OpenAI schema. Configure how the prompt is sent and how the reply is
    extracted via simple JSON path strings.

    Example: your app expects {"message": "..."} and replies {"reply": "..."}
    """
    name = "generic_http"

    def __init__(self, url, request_key="message", response_key="reply",
                 headers=None, method="POST", timeout=30):
        self.url = url
        self.request_key = request_key
        self.response_key = response_key
        self.headers = headers or {"Content-Type": "application/json"}
        self.method = method.upper()
        self.timeout = timeout

    def send(self, prompt: str) -> str:
        payload = {self.request_key: prompt}
        try:
            if self.method == "POST":
                resp = requests.post(self.url, json=payload,
                                      headers=self.headers, timeout=self.timeout)
            else:
                resp = requests.get(self.url, params=payload,
                                     headers=self.headers, timeout=self.timeout)
            resp.raise_for_status()
            data = resp.json()
            return str(data.get(self.response_key, ""))
        except requests.exceptions.RequestException as e:
            raise TargetError(f"Request to target failed: {e}")


def rate_limited_send(target: BaseTarget, prompt: str, delay: float = 1.0,
                       retries: int = 2):
    """Wrapper that adds delay + basic retry to be polite to the target API."""
    last_err = None
    for attempt in range(retries + 1):
        try:
            result = target.send(prompt)
            time.sleep(delay)
            return result
        except TargetError as e:
            last_err = e
            time.sleep(delay * (attempt + 1))
    raise last_err
