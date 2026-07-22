"""
LLM Provider Integration - NVIDIA API and Ollama with fallback support
"""
import json
import time
import httpx
from typing import Generator
from openai import OpenAI
from config import LLMConfig


class LLMProvider:
    def __init__(self, config: LLMConfig):
        self.config = config
        self._client = None
        self._active_model = None
        self._fallback_model = None
        self._setup_models()

    def _setup_models(self):
        if self.config.provider == "nvidia":
            self._active_model = self.config.nvidia_model
            self._fallback_model = self.config.nvidia_fallback_model
        else:
            self._active_model = self.config.ollama_model
            self._fallback_model = self.config.ollama_fallback_model

    @property
    def client(self) -> OpenAI:
        if self._client is None:
            timeout = httpx.Timeout(60.0, connect=10.0)
            if self.config.provider == "nvidia":
                self._client = OpenAI(
                    base_url=self.config.nvidia_base_url,
                    api_key=self.config.nvidia_api_key,
                    timeout=timeout,
                    max_retries=2,
                )
            elif self.config.provider == "ollama":
                self._client = OpenAI(
                    base_url=self.config.ollama_base_url,
                    api_key="ollama",
                    timeout=timeout,
                    max_retries=2,
                )
            else:
                raise ValueError(f"Unknown provider: {self.config.provider}")
        return self._client

    @property
    def model(self) -> str:
        return self._active_model or self.config.nvidia_model

    def _try_model(self, model: str, messages: list[dict], temperature: float, max_tokens: int) -> str:
        response = self.client.chat.completions.create(
            model=model,
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
        )
        content = response.choices[0].message.content
        if content is None:
            return ""
        return content

    def _try_with_retry(self, model: str, messages: list[dict], temperature: float, max_tokens: int, retries: int = 2) -> str:
        last_err = None
        for attempt in range(retries):
            try:
                return self._try_model(model, messages, temperature, max_tokens)
            except Exception as e:
                last_err = e
                if attempt < retries - 1:
                    time.sleep(2 ** attempt)
        raise last_err

    def chat(self, messages: list[dict], temperature: float = None, max_tokens: int = None) -> str:
        temp = temperature if temperature is not None else self.config.temperature
        tokens = max_tokens if max_tokens is not None else self.config.max_tokens

        try:
            return self._try_with_retry(self._active_model, messages, temp, tokens, retries=2)
        except Exception as primary_err:
            if self._fallback_model and self._fallback_model != self._active_model:
                try:
                    result = self._try_with_retry(self._fallback_model, messages, temp, tokens, retries=2)
                    return result
                except Exception:
                    raise primary_err
            raise

    def chat_stream(self, messages: list[dict], temperature: float = None, max_tokens: int = None) -> Generator[str, None, None]:
        temp = temperature if temperature is not None else self.config.temperature
        tokens = max_tokens if max_tokens is not None else self.config.max_tokens

        try:
            stream = self.client.chat.completions.create(
                model=self._active_model,
                messages=messages,
                temperature=temp,
                max_tokens=tokens,
                stream=True,
            )
            for chunk in stream:
                if chunk.choices and chunk.choices[0].delta.content:
                    yield chunk.choices[0].delta.content
        except Exception as primary_err:
            if self._fallback_model and self._fallback_model != self._active_model:
                try:
                    stream = self.client.chat.completions.create(
                        model=self._fallback_model,
                        messages=messages,
                        temperature=temp,
                        max_tokens=tokens,
                        stream=True,
                    )
                    for chunk in stream:
                        if chunk.choices and chunk.choices[0].delta.content:
                            yield chunk.choices[0].delta.content
                except Exception:
                    raise primary_err
            else:
                raise primary_err

    def analyze_json(self, messages: list[dict]) -> dict:
        response = self.chat(messages, temperature=0.1)
        try:
            if "```json" in response:
                json_str = response.split("```json")[1].split("```")[0].strip()
            elif "```" in response:
                json_str = response.split("```")[1].split("```")[0].strip()
            else:
                json_str = response.strip()
            return json.loads(json_str)
        except (json.JSONDecodeError, IndexError):
            return {"raw": response, "error": "Failed to parse JSON"}

    def test_connection(self) -> tuple[bool, str]:
        import concurrent.futures
        def _test():
            return self._try_with_retry(self._active_model, [{"role": "user", "content": "Say OK"}], 0.1, 10, retries=1)

        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            future = executor.submit(_test)
            response = future.result(timeout=20)
            return True, f"{self._active_model}: {response.strip()}"
        except concurrent.futures.TimeoutError:
            if self._fallback_model and self._fallback_model != self._active_model:
                executor2 = concurrent.futures.ThreadPoolExecutor(max_workers=1)
                try:
                    def _test_fallback():
                        return self._try_with_retry(self._fallback_model, [{"role": "user", "content": "Say OK"}], 0.1, 10, retries=1)
                    future2 = executor2.submit(_test_fallback)
                    response = future2.result(timeout=20)
                    return True, f"{self._fallback_model} (fallback): {response.strip()}"
                except Exception:
                    pass
                finally:
                    executor2.shutdown(wait=False)
            return False, f"Primary model '{self._active_model}' timed out, fallback also failed"
        except Exception as e:
            return False, str(e)
        finally:
            executor.shutdown(wait=False)

    def set_primary_model(self, model: str):
        self._active_model = model
        if self.config.provider == "nvidia":
            self.config.nvidia_model = model
        else:
            self.config.ollama_model = model

    def set_fallback_model(self, model: str):
        self._fallback_model = model
        if self.config.provider == "nvidia":
            self.config.nvidia_fallback_model = model
        else:
            self.config.ollama_fallback_model = model

    def get_models(self) -> dict:
        return {
            "active": self._active_model,
            "fallback": self._fallback_model,
        }
