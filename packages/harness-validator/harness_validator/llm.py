from typing import Protocol, List, Dict
from dataclasses import dataclass


@dataclass
class LLMResponse:
    content: str


class LLMProvider(Protocol):
    async def chat(self, messages: List[Dict[str, str]]) -> LLMResponse:
        ...


class OllamaProvider:
    def __init__(
        self,
        host: str,
        model: str,
        num_ctx: int = 8192,
        temperature: float = 0.1,
        num_predict: int = 1024,
    ):
        from ollama import AsyncClient
        self.client = AsyncClient(host=host)
        self.model = model
        self._options = {
            "temperature": temperature,
            "num_ctx": num_ctx,
            "num_predict": num_predict,
        }

    async def chat(self, messages: List[Dict[str, str]]) -> LLMResponse:
        response = await self.client.chat(
            model=self.model,
            messages=messages,
            options=self._options,
        )
        return LLMResponse(content=response.message.content)


class OpenAICompatibleProvider:
    """Works with LM Studio, vLLM, llama.cpp server, or any OpenAI-compatible endpoint."""

    def __init__(
        self,
        base_url: str = "http://localhost:1234/v1",
        model: str = "local-model",
        api_key: str = "lm-studio",
        temperature: float = 0.1,
        max_tokens: int = 1024,
    ):
        import httpx
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._api_key = api_key
        self._temperature = temperature
        self._max_tokens = max_tokens
        self._client = httpx.AsyncClient(timeout=180.0)

    async def chat(self, messages: List[Dict[str, str]]) -> LLMResponse:
        resp = await self._client.post(
            f"{self._base_url}/chat/completions",
            headers={"Authorization": f"Bearer {self._api_key}"},
            json={
                "model": self._model,
                "messages": messages,
                "temperature": self._temperature,
                "max_tokens": self._max_tokens,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        msg = data["choices"][0]["message"]
        content = msg.get("content") or msg.get("reasoning_content") or ""
        return LLMResponse(content=content)


class GeminiProvider:
    def __init__(
        self,
        model: str = "gemini-2.5-flash",
        api_key: str | None = None,
        temperature: float = 0.1,
        max_output_tokens: int = 1024,
    ):
        from google import genai
        self.client = genai.Client(api_key=api_key)
        self.model = model
        self.temperature = temperature
        self.max_output_tokens = max_output_tokens

    async def chat(self, messages: List[Dict[str, str]]) -> LLMResponse:
        from google.genai import types

        contents = []
        system_instruction = None

        for msg in messages:
            role = msg["role"]
            text = msg["content"]

            if role == "system":
                system_instruction = text
            elif role == "user":
                contents.append(
                    types.Content(role="user", parts=[types.Part.from_text(text=text)])
                )
            elif role == "assistant":
                contents.append(
                    types.Content(role="model", parts=[types.Part.from_text(text=text)])
                )

        config = types.GenerateContentConfig(
            temperature=self.temperature,
            max_output_tokens=self.max_output_tokens,
        )
        if system_instruction:
            config.system_instruction = system_instruction

        response = await self.client.aio.models.generate_content(
            model=self.model,
            contents=contents,
            config=config,
        )
        return LLMResponse(content=response.text)
