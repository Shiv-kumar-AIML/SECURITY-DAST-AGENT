"""
Enhanced LLM Provider with multi-backend support.
Supports: Ollama (local), Google Gemini (cloud), OpenAI-compatible (cloud)
Features: retry logic, structured JSON output, streaming, context management.
"""
import json
import time
import urllib.request
import urllib.error
from typing import Optional
from .constants import DEFAULT_OLLAMA_HOST, DEFAULT_OLLAMA_MODEL, DEFAULT_OPENAI_MODEL, DEFAULT_GEMINI_MODEL


class LLMProvider:
    """Multi-backend LLM provider with reasoning support."""

    def __init__(self, host=DEFAULT_OLLAMA_HOST, model=None,
                 gemini_key=None, openai_key=None, openai_base_url=None, llm_provider=None):
        self.host = host
        self.gemini_key = gemini_key
        self.openai_key = openai_key
        self.openai_base_url = openai_base_url or "https://api.openai.com/v1"
        self.total_tokens = 0
        self.total_calls = 0

        # Determine backend
        if llm_provider:
            self.backend = llm_provider.lower()
        elif gemini_key:
            self.backend = "gemini"
        elif openai_key:
            self.backend = "openai"
        else:
            self.backend = "ollama"

        # Set model
        if model:
            self.model = model
        elif self.backend == "gemini":
            self.model = DEFAULT_GEMINI_MODEL
        elif self.backend == "openai":
            self.model = DEFAULT_OPENAI_MODEL
        else:
            self.model = DEFAULT_OLLAMA_MODEL

    def generate(self, prompt: str,
                 system: str = "You are an enterprise-grade DAST security analysis agent.",
                 temperature: float = 0.1,
                 json_mode: bool = False,
                 max_retries: int = 3) -> str:
        """Generate a response with automatic retry and backend routing."""
        last_error = None
        for attempt in range(max_retries):
            try:
                if self.backend == "openai":
                    result = self._generate_openai(prompt, system, temperature, json_mode)
                elif self.backend == "gemini":
                    result = self._generate_gemini(prompt, system, temperature)
                else:
                    result = self._generate_ollama(prompt, system, temperature, json_mode)
                self.total_calls += 1
                return result
            except Exception as e:
                last_error = e
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)
        raise RuntimeError(f"LLM generation failed after {max_retries} retries: {last_error}")

    def reason(self, prompt: str,
               system: str = "You are an enterprise-grade DAST security analysis agent.",
               temperature: float = 0.1) -> str:
        """Generate with chain-of-thought reasoning instruction prepended."""
        cot_prefix = (
            "Think step-by-step. Before giving your final answer, reason through:\n"
            "1. What is the context and what am I looking for?\n"
            "2. What are the potential security implications?\n"
            "3. What evidence supports or refutes each concern?\n"
            "4. What is my confidence level and why?\n\n"
        )
        return self.generate(cot_prefix + prompt, system=system, temperature=temperature)

    def _generate_openai(self, prompt: str, system: str, temperature: float, json_mode: bool) -> str:
        """OpenAI-compatible API backend."""
        import openai
        client = openai.OpenAI(api_key=self.openai_key, base_url=self.openai_base_url)
        kwargs = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "temperature": temperature,
        }
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}

        response = client.chat.completions.create(**kwargs)
        usage = response.usage
        if usage:
            self.total_tokens += (usage.prompt_tokens or 0) + (usage.completion_tokens or 0)
        return response.choices[0].message.content or ""

    def _generate_gemini(self, prompt: str, system: str, temperature: float) -> str:
        """Google Gemini API backend."""
        import google.generativeai as genai
        genai.configure(api_key=self.gemini_key)
        model = genai.GenerativeModel(
            self.model,
            system_instruction=system,
            generation_config=genai.GenerationConfig(temperature=temperature),
        )
        response = model.generate_content(prompt)
        if response.usage_metadata:
            self.total_tokens += (
                getattr(response.usage_metadata, "prompt_token_count", 0) +
                getattr(response.usage_metadata, "candidates_token_count", 0)
            )
        return response.text

    def _generate_ollama(self, prompt: str, system: str, temperature: float, json_mode: bool) -> str:
        """Local Ollama API backend."""
        payload = {
            "model": self.model,
            "prompt": prompt,
            "system": system,
            "stream": False,
            "options": {"temperature": temperature},
        }
        if json_mode:
            payload["format"] = "json"

        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.host}/api/generate",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                result = json.loads(resp.read().decode("utf-8"))
                tokens = result.get("eval_count", 0) + result.get("prompt_eval_count", 0)
                self.total_tokens += tokens
                return result.get("response", "")
        except urllib.error.URLError as e:
            raise RuntimeError(f"Ollama connection failed ({self.host}): {e}")

    @property
    def llm_provider_display(self) -> str:
        return f"{self.backend.upper()} / {self.model}"

    def get_token_stats(self) -> dict:
        """Get token usage statistics."""
        return {
            "total_tokens": self.total_tokens,
            "total_calls": self.total_calls,
            "backend": self.backend,
            "model": self.model,
        }
