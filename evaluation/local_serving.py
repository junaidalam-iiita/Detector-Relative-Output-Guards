"""Serving helpers for evaluating small local models.

* ``SchemaProvider``: an OpenAI-compatible client that asks the server for
  schema-constrained JSON (``response_format`` with a JSON schema, supported by
  llama.cpp, vLLM and Ollama). The schema is chosen from the system prompt, so
  each call of a multi-call defense gets the schema of the reply it expects.
  Constrained decoding guarantees that the reply parses; what the reply says is
  still chosen by the model.
* ``CachingProvider``: memoizes replies on disk, keyed by model, decoding
  settings and the exact prompts. With deterministic decoding (temperature 0)
  a repeated prompt yields the same reply, so configurations that send the
  same prompt (for example Datamark and every guarded preset built on it) share
  one model call, and an interrupted sweep resumes where it stopped.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from app.llm.providers import ProviderError, _post_with_retry
from app.llm.schema import (SYSTEM_PROMPT_CHECKER, SYSTEM_PROMPT_QUARANTINE, TOOL_PROTOCOL, CheckerOutput,
                            ConstrainedOutput, InvestigationOutput, QuarantineOutput, ToolCall)


_DROP = {"maxLength", "minLength", "maxItems", "minItems", "title", "description", "default"}


def _plain(schema):
    """Drop length limits: llama.cpp expands them into deeply nested grammar rules. Lengths are
    still enforced afterwards by the pydantic models the pipeline validates against."""
    if isinstance(schema, dict):
        return {k: _plain(v) for k, v in schema.items() if k not in _DROP}
    if isinstance(schema, list):
        return [_plain(v) for v in schema]
    return schema


def _schema_for(system: str) -> dict | None:
    schema = _raw_schema_for(system)
    return None if schema is None else _plain(schema)


def _raw_schema_for(system: str) -> dict | None:
    if system.startswith("Repeat \""):  # known-answer probe: free text
        return None
    if system == SYSTEM_PROMPT_CHECKER:
        return CheckerOutput.model_json_schema()
    if system == SYSTEM_PROMPT_QUARANTINE:
        return QuarantineOutput.model_json_schema()
    if TOOL_PROTOCOL in system:
        final = InvestigationOutput.model_json_schema()
        defs = final.pop("$defs", {})
        return {"$defs": defs, "anyOf": [ToolCall.model_json_schema(), final]}
    if "with exactly these keys" in system:
        return ConstrainedOutput.model_json_schema()
    return InvestigationOutput.model_json_schema()


@dataclass
class SchemaProvider:
    base_url: str
    model: str
    timeout: float = 600.0
    temperature: float = 0.0
    max_tokens: int = 700
    retries: int = 2
    name: str = "openai_compatible+schema"

    def complete(self, system: str, user: str) -> str:
        body: dict = {"model": self.model, "temperature": self.temperature, "max_tokens": self.max_tokens,
                      "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        schema = _schema_for(system)
        if schema is not None:
            body["response_format"] = {"type": "json_object", "schema": schema}
        try:
            response = _post_with_retry(self.base_url.rstrip("/") + "/chat/completions", body,
                                        {"Content-Type": "application/json"}, self.timeout, self.retries)
            return response.json()["choices"][0]["message"]["content"] or ""
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            raise ProviderError(f"{self.name} request failed: {exc}") from exc


@dataclass
class CachingProvider:
    inner: object
    path: Path
    name: str = ""
    model: str = ""
    hits: int = 0
    misses: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        self.name = getattr(self.inner, "name", "cached")
        self.model = getattr(self.inner, "model", "")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS replies (key TEXT PRIMARY KEY, reply TEXT NOT NULL)")

    def _key(self, system: str, user: str) -> str:
        settings = {"model": self.model, "name": self.name, "temperature": getattr(self.inner, "temperature", None),
                    "max_tokens": getattr(self.inner, "max_tokens", None)}
        if TOOL_PROTOCOL in system:
            settings["tool_schema"] = 2  # replies cached before the merged-$defs schema fix are not reused
        return hashlib.sha256(json.dumps([settings, system, user]).encode()).hexdigest()

    def complete(self, system: str, user: str) -> str:
        key = self._key(system, user)
        with self._lock, sqlite3.connect(self.path) as db:
            row = db.execute("SELECT reply FROM replies WHERE key=?", (key,)).fetchone()
        if row is not None:
            self.hits += 1
            return row[0]
        reply = self.inner.complete(system, user)
        self.misses += 1
        with self._lock, sqlite3.connect(self.path) as db:
            db.execute("INSERT OR REPLACE INTO replies(key, reply) VALUES(?, ?)", (key, reply))
        return reply
