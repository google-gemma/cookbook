# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

r"""On-device Vision Studio web app powered by LiteRT-LM and Gemma 4.

Demonstrates two Google Antigravity Python SDK capabilities offline with zero
cloud API keys:

1. On-device multimodal vision (`LiteRTAgentConfig`, `from_bytes()`,
   `types.Image.from_file()`): upload, paste, or drop a UI sketch/screenshot
   (or pick a built-in starter) to build a self-contained HTML/CSS page locally.
2. Automatic multi-turn KV prefix caching & thought streaming: keeps one
   persistent `Agent` session alive across edits so `LiteRTAgentConfig` reuses
   its in-memory KV cache automatically, streams `types.Thought` + `types.Text`
   via `response.chunks`, tracks live TTFT, and shows an SDK Call Inspector.

Prerequisites (google-antigravity >= 0.1.24, litert-lm >= 0.19.1; ~2.5 GB
download for Gemma 4 E2B):
  pip install -U "google-antigravity>=0.1.24" "litert-lm>=0.19.1"
  litert-lm import \
    --from-huggingface-repo=litert-community/gemma-4-E2B-it-litert-lm \
    gemma-4-E2B-it.litertlm gemma4-e2b

Usage:
  python local_vision_studio.py --backend cpu --vision_backend cpu
                                                         # CPU walkthrough mode
  python local_vision_studio.py                          # Web UI (GPU default)
  python local_vision_studio.py --dry_run                # Validate config only
  python local_vision_studio.py --image ui.png           # One-shot headless CLI
  python local_vision_studio.py --provider local-openai  # Localhost server
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import collections
from collections.abc import AsyncGenerator, Callable, Mapping, Sequence
import concurrent.futures
import contextlib
import dataclasses
import hmac
import http
import http.server
import json
import logging
import os
import pathlib
import queue
import re
import secrets
import socket
import stat
import sys
import tempfile
import threading
import time
import types as py_types
from typing import Any, NoReturn, cast
import urllib.parse
import webbrowser

from google.antigravity import Agent
from google.antigravity import from_bytes
from google.antigravity import LiteRTAgentConfig
from google.antigravity import LocalOpenAIAgentConfig
from google.antigravity import types
from google.antigravity.hooks import policy

# =============================================================================
# 1. Constants & SDK Configuration
# =============================================================================

DEFAULT_LITERT_MODELS_DIR = os.path.abspath(
    os.path.expanduser("~/.litert-lm/models")
)
DEFAULT_GEMMA4_MODEL_PATH = os.path.join(
    DEFAULT_LITERT_MODELS_DIR, "gemma4-e2b", "model.litertlm"
)
DEFAULT_OPENAI_BASE_URL = "http://localhost:11434/v1"
DEFAULT_OPENAI_MODEL = "gemma-4-E2B-it"
DEFAULT_PORT = 8765
LOOPBACK_HOST = "127.0.0.1"

MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024
MAX_IMAGE_BYTES = 6 * 1024 * 1024
MAX_PROMPT_CHARS = 8000
MAX_PREVIEW_DOCUMENTS = 16
RATE_LIMIT_MAX_REQUESTS = 30
RATE_LIMIT_WINDOW_SECONDS = 60.0
RESET_TIMEOUT_SECONDS = 300.0  # Aligns with LiteRT reload + warmup

SESSION_COOKIE_NAME = "vision_studio_session"
CSRF_HEADER_NAME = "X-CSRF-Token"
DOWNLOAD_CSP_META = (
    '<meta http-equiv="Content-Security-Policy" '
    'content="default-src \'none\'; script-src \'none\'; '
    "style-src 'unsafe-inline'; img-src data:; font-src data:; "
    'base-uri \'none\'; form-action \'none\'; object-src \'none\';">'
)
SUPPORTED_UPLOAD_MIMES: frozenset[str] = frozenset(
    {"image/png", "image/jpeg"}
)
_IMAGE_EXT_MIMES: Mapping[str, str] = py_types.MappingProxyType({
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
})

_PREVIEW_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_HTML_FENCE_RE = re.compile(
    r"```html[ \t]*\r?\n(.*?)\r?\n[ \t]*```[ \t]*(?=\r?\n|$)", re.I | re.S
)
_HTML_OPEN_FENCE_RE = re.compile(r"```html[ \t]*\r?\n(.*)$", re.I | re.S)
_CLOSED_ANY_FENCE_RE = re.compile(
    r"```[^\r\n]*\r?\n(?:.*?\r?\n)?[ \t]*```[ \t]*(?=\r?\n|$)", re.S
)
_GENERIC_FENCE_RE = re.compile(
    r"```[ \t]*\r?\n(.*?)\r?\n[ \t]*```[ \t]*(?=\r?\n|$)", re.S
)
_GENERIC_OPEN_FENCE_RE = re.compile(r"```[ \t]*\r?\n(.*)$", re.S)
_HTML_DOC_RE = re.compile(
    r"(<!doctype\s+html\b.*</html>|<html\b.*</html>)", re.I | re.S
)
_HTML_TAG_HINT_RE = re.compile(
    r"<!doctype\s+html\b|<html\b|<head\b|<body\b|<style\b|<main\b|<section\b|"
    r"<div\b|<h1\b",
    re.I,
)
_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*>.*?</script\s*>", re.I | re.S)
_UNCLOSED_SCRIPT_RE = re.compile(r"<script\b[^>]*>.*$", re.I | re.S)
_LEADING_DOCTYPE_RE = re.compile(r"^(\s*<!doctype\b[^>]*>)", re.I)

STUDIO_SYSTEM_INSTRUCTIONS = (
    "You are an expert frontend designer and developer inside Antigravity "
    "Vision Studio. When the user uploads a UI sketch, brand graphic, or "
    "screenshot—or asks for a follow-up edit—produce a single self-contained "
    "HTML document with embedded CSS (no external CDN scripts, no external "
    "fonts, no JavaScript needed) that faithfully brings the visual design to "
    "life.\n\nOutput format:\n"
    "1. Start with a concise 1-2 sentence summary of what you built/changed.\n"
    "2. Follow with the complete HTML document inside a single ```html fenced "
    "code block.\n"
    "3. On follow-up turns, preserve the previous layout and update only the "
    "requested details cleanly."
)


class StudioRequestError(ValueError):
  """Client request validation failure carrying an HTTP status code."""

  def __init__(self, message: str, status: int = http.HTTPStatus.BAD_REQUEST):
    super().__init__(message)
    self.status = status


class SessionBusyError(RuntimeError):
  """A generation turn or reset is already in progress on the session."""


@dataclasses.dataclass(frozen=True)
class ValidatedImage:
  """Validated in-memory image upload ready for SDK multimodal input."""

  data: bytes
  mime_type: str


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
  """Parses CLI flags for Local Vision Studio."""
  p = argparse.ArgumentParser(
      description=(
          "Local multimodal Vision Studio powered by LiteRTAgentConfig "
          "(Gemma 4) with automatic KV prefix caching."
      )
  )
  p.add_argument(
      "--provider",
      choices=["litert", "local-openai"],
      default="litert",
      help=(
          "Local backend: 'litert' (in-process LiteRT-LM) or 'local-openai' "
          "(local OpenAI-compatible HTTP server on localhost, e.g. Ollama; "
          "never OpenAI cloud)."
      ),
  )
  p.add_argument(
      "--model_path",
      default=DEFAULT_GEMMA4_MODEL_PATH,
      help="Path to local .litertlm checkpoint (litert provider).",
  )
  p.add_argument(
      "--backend",
      choices=["gpu", "cpu", "npu"],
      default="gpu",
      help="LiteRT accelerator backend for text generation.",
  )
  p.add_argument(
      "--vision_backend",
      choices=["auto", "gpu", "cpu", "npu"],
      default="auto",
      help="LiteRT accelerator backend for the vision encoder ('auto').",
  )
  p.add_argument(
      "--cache_dir",
      default="",
      help="Optional directory for LiteRT shader/weight caches.",
  )
  p.add_argument(
      "--model",
      default=DEFAULT_OPENAI_MODEL,
      help=(
          "Model name for the local OpenAI-compatible server "
          "(--provider local-openai)."
      ),
  )
  p.add_argument(
      "--base_url",
      default=DEFAULT_OPENAI_BASE_URL,
      help=(
          "Base URL for the local OpenAI-compatible server "
          "(--provider local-openai)."
      ),
  )
  p.add_argument(
      "--port",
      type=int,
      default=DEFAULT_PORT,
      help="Loopback TCP port for the web studio (0 picks an ephemeral port).",
  )
  p.add_argument(
      "--no_open",
      action="store_true",
      help="Start the web studio without opening the system browser.",
  )
  p.add_argument(
      "--image",
      default="",
      help=(
          "Run a one-shot headless CLI turn on a local PNG or JPEG image file."
      ),
  )
  p.add_argument(
      "--prompt",
      default="",
      help="Prompt text to send with --image in one-shot CLI mode.",
  )
  p.add_argument(
      "--dry_run",
      action="store_true",
      help="Validate SDK configuration and exit without loading the model.",
  )
  args = p.parse_args(argv)
  if not 0 <= args.port <= 65535:
    p.error(f"--port must be between 0 and 65535, got {args.port}")
  return args


def _format_model_label(model_path: str) -> str:
  """Formats a safe model label without exposing host directory paths."""
  path = pathlib.Path(model_path)
  name, parent = path.name or "model.litertlm", path.parent.name
  if name == "model.litertlm" and parent not in ("", ".", "/"):
    return f"{parent}/{name}"
  return name


def _relative_litert_store_path(model_path: str) -> str | None:
  """Returns POSIX path relative to `~/.litert-lm/models/`, or None."""
  resolved = os.path.abspath(os.path.expanduser(model_path))
  try:
    common = os.path.commonpath([DEFAULT_LITERT_MODELS_DIR, resolved])
  except ValueError:
    return None
  if common != DEFAULT_LITERT_MODELS_DIR or resolved == common:
    return None
  return pathlib.Path(resolved).relative_to(common).as_posix()


def _safe_endpoint_label(base_url: str | None) -> str:
  """Returns a safe display label for a local OpenAI-compatible endpoint."""
  if not base_url:
    return DEFAULT_OPENAI_BASE_URL
  u = urllib.parse.urlsplit(base_url)
  if u.hostname in ("127.0.0.1", "localhost", "::1") and not (
      u.username or u.password
  ):
    return f"{u.scheme}://{u.netloc}{u.path}"
  return "<configured-local-endpoint>"


def _checkpoint_supports_vision(model_path: str) -> bool | None:
  """Returns whether a .litertlm checkpoint advertises vision input support."""
  try:
    import litert_lm  # pylint: disable=g-import-not-at-top  # type: ignore[import-not-found]
  except ImportError:
    return None
  model_info_cls = getattr(litert_lm, "ModelInfo", None)
  if model_info_cls is None:
    return None
  try:
    with model_info_cls(model_path) as model_info:
      input_modalities = getattr(model_info, "input_modalities", None)
      vision = getattr(input_modalities, "vision", None)
      return vision if isinstance(vision, bool) else None
  except Exception:  # pylint: disable=broad-exception-caught
    logging.debug(
        "Could not inspect vision modality for %s via litert_lm.ModelInfo",
        model_path,
        exc_info=True,
    )
    return None


def _check_local_openai_reachable(
    base_url: str, *, timeout: float = 2.0
) -> str | None:
  """Returns an error string if the local OpenAI-compatible port is unreachable."""
  parsed = urllib.parse.urlsplit(base_url)
  host = parsed.hostname
  if not host:
    return f"Invalid --base_url: {_safe_endpoint_label(base_url)}"
  try:
    port = parsed.port
  except ValueError:
    return f"Invalid port in --base_url: {_safe_endpoint_label(base_url)}"
  if port is None:
    port = 443 if parsed.scheme == "https" else 80
  try:
    with socket.create_connection((host, port), timeout=timeout):
      return None
  except OSError as err:
    return (
        "Could not reach local OpenAI-compatible server at "
        f"{_safe_endpoint_label(base_url)} ({err}). Start your local server "
        "(for example, Ollama or LM Studio) before running with "
        "--provider local-openai."
    )


def build_agent_config(
    args: argparse.Namespace,
) -> tuple[LiteRTAgentConfig | LocalOpenAIAgentConfig | None, str]:
  """Builds the local SDK agent config with least-privilege policies."""
  capabilities = types.CapabilitiesConfig(
      enabled_tools=types.BuiltinTools.none(),
      enable_subagents=False,
      agent_behavior=types.AgentBehavior.MINIMAL,
  )
  policies = [policy.deny_all()]

  if args.provider == "local-openai":
    return (
        LocalOpenAIAgentConfig(
            model=args.model,
            base_url=args.base_url,
            system_instructions=STUDIO_SYSTEM_INSTRUCTIONS,
            capabilities=capabilities,
            policies=policies,
        ).lightweight(),
        args.model,
    )

  model_path = os.path.abspath(os.path.expanduser(args.model_path))
  model_label = _format_model_label(model_path)
  if not os.path.isfile(model_path) and not args.dry_run:
    print(
        f"\nNotice: Model file not found at:\n  {model_path}\n\n"
        "To import Gemma 4 E2B with vision (~2.5 GB; google-antigravity >= "
        "0.1.24, litert-lm >= 0.19.1):\n"
        '  pip install -U "google-antigravity>=0.1.24" "litert-lm>=0.19.1"\n'
        "  litert-lm import \\\n"
        "    --from-huggingface-repo="
        "litert-community/gemma-4-E2B-it-litert-lm \\\n"
        "    gemma-4-E2B-it.litertlm gemma4-e2b\n\n"
        "Or pass --model_path, --dry_run, or --provider local-openai.\n",
        file=sys.stderr,
    )
    return None, model_label

  if not args.dry_run and _checkpoint_supports_vision(model_path) is False:
    print(
        f"\nError: Checkpoint does not advertise vision input support:\n"
        f"  {model_path}\n\n"
        "Import a vision-capable Gemma 4 checkpoint before launching:\n"
        "  litert-lm import \\\n"
        "    --from-huggingface-repo="
        "litert-community/gemma-4-E2B-it-litert-lm \\\n"
        "    gemma-4-E2B-it.litertlm gemma4-e2b\n\n"
        "If you previously cached an older text-only file with the same "
        "filename, delete the stale cached file under\n"
        "~/.litert-lm/cache/huggingface/litert-community/ before re-running "
        "litert-lm import.\n",
        file=sys.stderr,
    )
    return None, model_label

  cache_dir: str | None = None
  if args.cache_dir:
    cache_dir = os.path.abspath(os.path.expanduser(args.cache_dir))
    if not args.dry_run:
      os.makedirs(cache_dir, exist_ok=True)

  vision_backend = (
      None if args.vision_backend == "auto" else args.vision_backend
  )
  return (
      LiteRTAgentConfig(
          model_path=model_path,
          backend=args.backend,
          vision_backend=vision_backend,
          cache_dir=cache_dir,
          system_instructions=STUDIO_SYSTEM_INSTRUCTIONS,
          capabilities=capabilities,
          policies=policies,
      ),
      model_label,
  )


# =============================================================================
# 2. Image Validation & HTML Helpers
# =============================================================================


def detect_image_mime_from_magic_bytes(data: bytes) -> str | None:
  """Sniffs canonical PNG/JPEG MIME type from header magic bytes, or None."""
  if data.startswith(b"\x89PNG\r\n\x1a\n"):
    return "image/png"
  if data.startswith(b"\xff\xd8\xff"):
    return "image/jpeg"
  return None


def validate_uploaded_image(
    image_base64: str, declared_mime: str, filename: str = ""
) -> ValidatedImage:
  """Validates base64 image data against MIME allow-lists, size, and headers."""
  mime = declared_mime.strip().lower()
  if mime not in SUPPORTED_UPLOAD_MIMES:
    raise StudioRequestError(
        "Unsupported image type. Only PNG and JPEG images are supported."
    )
  if filename:
    ext = pathlib.Path(os.path.basename(filename)).suffix.lower()
    if ext:
      expected_mime = _IMAGE_EXT_MIMES.get(ext)
      if expected_mime is None:
        raise StudioRequestError(
            "Unsupported image file extension. Allowed: .png, .jpg, .jpeg."
        )
      if expected_mime != mime:
        raise StudioRequestError(
            f"Image file extension '{ext}' does not match declared MIME type "
            f"'{mime}'."
        )

  payload = image_base64.strip()
  if payload.startswith("data:"):
    if "," not in payload:
      raise StudioRequestError("Malformed image data URL.")
    _, payload = payload.split(",", 1)

  if len(payload) > ((MAX_IMAGE_BYTES + 2) // 3) * 4 + 64:
    raise StudioRequestError(
        "Image exceeds the 6 MB upload limit.",
        status=http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
    )
  try:
    raw = base64.b64decode(payload, validate=True)
  except (binascii.Error, ValueError) as err:
    raise StudioRequestError("Invalid base64 image payload.") from err

  if not raw:
    raise StudioRequestError("Uploaded image is empty.")
  if len(raw) > MAX_IMAGE_BYTES:
    raise StudioRequestError(
        "Image exceeds the 6 MB upload limit.",
        status=http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
    )
  detected = detect_image_mime_from_magic_bytes(raw)
  if detected is None:
    raise StudioRequestError(
        "Image content does not match a valid PNG or JPEG header."
    )
  if detected != mime:
    raise StudioRequestError(
        "Image content header does not match the declared MIME type."
    )
  # Note (security): Malware scanning and CDR are omitted because uploaded bytes
  # stay strictly in-memory for this loopback example and are never persisted.
  return ValidatedImage(data=raw, mime_type=detected)


def extract_html_document(text: str) -> str | None:
  """Extracts an HTML document from model output, stripping `<script>` tags."""
  if not text:
    return None
  candidate = ""
  if m := _HTML_FENCE_RE.search(text) or _HTML_OPEN_FENCE_RE.search(text):
    candidate = m.group(1).strip()
  else:
    for m in _GENERIC_FENCE_RE.finditer(text):
      snippet = m.group(1).strip()
      if _HTML_TAG_HINT_RE.search(snippet):
        candidate = snippet
        break
    if not candidate:
      om = _GENERIC_OPEN_FENCE_RE.search(_CLOSED_ANY_FENCE_RE.sub("", text))
      if om and _HTML_TAG_HINT_RE.search(om.group(1)):
        candidate = om.group(1).strip()
    if not candidate:
      dm = _HTML_DOC_RE.search(text)
      candidate = dm.group(1).strip() if dm else ""

  if not candidate or "<" not in candidate:
    return None
  return _UNCLOSED_SCRIPT_RE.sub("", _SCRIPT_TAG_RE.sub("", candidate)).strip()


def build_downloadable_html(html_document: str) -> str:
  """Unconditionally injects a strict offline CSP meta tag into downloads."""
  if not html_document:
    return html_document
  if _LEADING_DOCTYPE_RE.match(html_document):
    return _LEADING_DOCTYPE_RE.sub(
        rf"\1\n{DOWNLOAD_CSP_META}", html_document, 1
    )
  return f"{DOWNLOAD_CSP_META}\n{html_document}"


def summarize_assistant_reply(text: str, *, has_html: bool = True) -> str:
  """Extracts human-readable prose outside fenced or raw HTML blocks."""
  out = text
  for pattern in (
      _HTML_FENCE_RE,
      _HTML_OPEN_FENCE_RE,
      _CLOSED_ANY_FENCE_RE,
      _GENERIC_OPEN_FENCE_RE,
      _HTML_DOC_RE,
  ):
    out = pattern.sub("", out)
  out = out.strip()
  if out:
    return out[:1200]
  return (
      "Generated updated HTML preview in the canvas."
      if has_html
      else "Completed local response (no HTML preview returned)."
  )


def _extract_usage(usage: types.UsageMetadata | None) -> dict[str, int] | None:
  """Converts non-empty UsageMetadata into a JSON dict, or None if all zero."""
  if usage is None:
    return None
  counts = {
      "prompt_tokens": usage.prompt_token_count or 0,
      "cached_tokens": usage.cached_content_token_count or 0,
      "output_tokens": usage.candidates_token_count or 0,
      "total_tokens": usage.total_token_count or 0,
  }
  return counts if any(counts.values()) else None


def _compute_speedup(
    first_ttft_s: float | None, latest_ttft_s: float | None, turn_count: int
) -> tuple[float | None, float | None]:
  """Computes `(speedup_pct, speedup_factor)` comparing latest vs Turn 1."""
  if (
      turn_count < 2
      or first_ttft_s is None
      or latest_ttft_s is None
      or first_ttft_s <= 0
  ):
    return None, None
  pct = round((1.0 - latest_ttft_s / first_ttft_s) * 100.0, 1)
  factor = round(first_ttft_s / latest_ttft_s, 1) if latest_ttft_s > 0 else None
  return pct, factor


# =============================================================================
# 3. Persistent Session & Thread-Safe TTFT Telemetry
# =============================================================================


class VisionStudioSession:
  """Manages a persistent SDK Agent session for multi-turn KV prefix caching."""

  def __init__(
      self,
      config: LiteRTAgentConfig | LocalOpenAIAgentConfig,
      *,
      provider: str,
      model_label: str,
      agent_factory: Callable[[Any], Any] = Agent,
      clock: Callable[[], float] = time.perf_counter,
  ):
    self._config = config
    self._provider = provider
    self._model_label = model_label
    self._agent_factory = agent_factory
    self._clock = clock
    self._exit_stack: contextlib.AsyncExitStack | None = None
    self._agent: Any = None
    self._active_response: types.ChatResponse | None = None
    self._active_task: asyncio.Task[Any] | None = None
    self._turn_lock = asyncio.Lock()
    self._state_lock = threading.Lock()
    self._reservation_seq = 0
    self._reservation_token: int | None = None
    self._turn_count = 0
    self._cache_warm = False
    self._first_turn_ttft_s: float | None = None
    self._last_turn_ttft_s: float | None = None

  @property
  def status_snapshot(self) -> dict[str, Any]:
    """Thread-safe runtime metadata for the studio header and SDK Inspector."""
    if isinstance(self._config, LiteRTAgentConfig):
      backend = self._config.backend.value
      vb = self._config.vision_backend
      vision_backend = vb.value if vb is not None else "auto"
      cache_dir_configured = bool(self._config.cache_dir)
      litert_store_rel = _relative_litert_store_path(self._config.model_path)
      endpoint_label = None
    else:
      backend, vision_backend = "local-openai-http", None
      cache_dir_configured, litert_store_rel = False, None
      endpoint_label = _safe_endpoint_label(self._config.base_url)

    with self._state_lock:
      turn_count, cache_warm = self._turn_count, self._cache_warm
      first_ttft, last_ttft = self._first_turn_ttft_s, self._last_turn_ttft_s
      busy = self._reservation_token is not None

    pct, factor = _compute_speedup(first_ttft, last_ttft, turn_count)
    return {
        "provider": self._provider,
        "model": self._model_label,
        "litert_store_rel": litert_store_rel,
        "backend": backend,
        "vision_backend": vision_backend,
        "cache_dir_configured": cache_dir_configured,
        "endpoint_label": endpoint_label,
        "tools_count": len(self._config.capabilities.enabled_tools or []),
        "policy_mode": "policy.deny_all()",
        "turn_count": turn_count,
        "prefix_cache_warm": cache_warm,
        "first_turn_ttft_s": (
            round(first_ttft, 3) if first_ttft is not None else None
        ),
        "last_turn_ttft_s": (
            round(last_ttft, 3) if last_ttft is not None else None
        ),
        "speedup_pct": pct,
        "speedup_factor": factor,
        "busy": busy,
    }

  def try_reserve_turn(self) -> int | None:
    """Atomically reserves exclusive turn/reset ownership across threads."""
    with self._state_lock:
      if self._reservation_token is not None:
        return None
      self._reservation_seq += 1
      self._reservation_token = self._reservation_seq
      return self._reservation_token

  def release_turn_reservation(self, token: int) -> None:
    """Releases turn ownership if `token` still matches the active holder."""
    with self._state_lock:
      if self._reservation_token == token:
        self._reservation_token = None

  def submit_reserved(
      self,
      loop: asyncio.AbstractEventLoop,
      token: int,
      coro_factory: Callable[[], Any],
  ) -> concurrent.futures.Future[Any]:
    """Runs a reserved coroutine on `loop`, releasing `token` after exit."""
    fut: concurrent.futures.Future[Any] = concurrent.futures.Future()

    def _start() -> None:
      if fut.cancelled():
        self.release_turn_reservation(token)
        return

      async def _wrapped() -> Any:
        try:
          return await coro_factory()
        finally:
          self._active_task = None
          self.release_turn_reservation(token)

      task = loop.create_task(_wrapped())
      self._active_task = task

      def _on_task_done(t: asyncio.Task[Any]) -> None:
        if t.cancelled():
          if not fut.done():
            fut.cancel()
          return
        exc = t.exception()
        if fut.done():
          return
        if exc is not None:
          fut.set_exception(exc)
        else:
          fut.set_result(t.result())

      def _on_fut_done(f: concurrent.futures.Future[Any]) -> None:
        if f.cancelled() and not task.done():
          try:
            loop.call_soon_threadsafe(task.cancel)
          except RuntimeError:
            pass

      task.add_done_callback(_on_task_done)
      fut.add_done_callback(_on_fut_done)

    try:
      loop.call_soon_threadsafe(_start)
    except Exception:
      self.release_turn_reservation(token)
      raise
    return fut

  async def _cancel_backend_turn(
      self, agent: Any, response: types.ChatResponse | None
  ) -> None:
    """Halts backend generation even when `ChatResponse` finalized on cancel."""
    conv = getattr(agent, "conversation", None)
    cancel_fn = getattr(conv, "cancel", None)
    if callable(cancel_fn):
      await cancel_fn()
    elif response is not None:
      await response.cancel()

  async def start(self) -> Any:
    """Starts the persistent Agent session with a managed temporary save_dir."""
    if self._agent is not None:
      return self._agent
    stack = contextlib.AsyncExitStack()
    try:
      cfg = self._config
      if cfg.save_dir is None:
        tmp = stack.enter_context(
            tempfile.TemporaryDirectory(prefix="vision_studio_")
        )
        cfg = cfg.model_copy(update={"save_dir": tmp})
      agent = await stack.enter_async_context(self._agent_factory(cfg))
    except BaseException:
      await stack.aclose()
      raise
    self._exit_stack, self._agent = stack, agent
    return agent

  async def cancel_active_turn(self) -> None:
    """Cancels any in-flight model response during shutdown."""
    if self._active_response is not None or self._agent is not None:
      try:
        await self._cancel_backend_turn(self._agent, self._active_response)
      except Exception:  # pylint: disable=broad-exception-caught
        logging.debug("Failed to cancel active response", exc_info=True)

  async def close(self) -> None:
    """Cancels active turn/reset tasks and closes Agent + temporary save_dir."""
    await self.cancel_active_turn()
    task = self._active_task
    if (
        task is not None
        and task is not asyncio.current_task()
        and not task.done()
    ):
      task.cancel()
      try:
        await asyncio.wait_for(task, timeout=5.0)
      except (  # pylint: disable=broad-exception-caught
          asyncio.CancelledError,
          asyncio.TimeoutError,
          Exception,
      ):
        logging.debug("Active session task ended during close", exc_info=True)
    stack, self._exit_stack, self._agent = self._exit_stack, None, None
    if stack is not None:
      await stack.aclose()

  async def reset(
      self,
      *,
      on_cleared: Callable[[], None] | None = None,
      reservation_token: int | None = None,
  ) -> dict[str, Any]:
    """Resets the persistent Agent session and clears the KV prefix cache."""
    token = (
        reservation_token
        if reservation_token is not None
        else self.try_reserve_turn()
    )
    if token is None:
      raise SessionBusyError("Wait for the active generation turn to finish.")
    try:
      async with self._turn_lock:
        try:
          await self.close()
        finally:
          with self._state_lock:
            self._turn_count, self._cache_warm = 0, False
            self._first_turn_ttft_s = self._last_turn_ttft_s = None
          if on_cleared is not None:
            on_cleared()
        await self.start()
    finally:
      self.release_turn_reservation(token)
    return self.status_snapshot

  async def stream_turn(
      self,
      prompt: str,
      image: ValidatedImage | None = None,
      *,
      reservation_token: int | None = None,
  ) -> AsyncGenerator[dict[str, Any], None]:
    """Streams a single conversation turn and measures live TTFT."""
    token = (
        reservation_token
        if reservation_token is not None
        else self.try_reserve_turn()
    )
    if token is None:
      raise SessionBusyError("Another generation turn is already in progress.")

    try:
      async with self._turn_lock:
        agent = await self.start()
        with self._state_lock:
          next_turn = self._turn_count + 1
          prefix_cache_warm = self._cache_warm

        content: types.Content = (
            [prompt, from_bytes(image.data, image.mime_type)]
            if image is not None
            else prompt
        )
        yield {
            "type": "status",
            "provider": self._provider,
            "turn_index": next_turn,
            "prefix_cache_warm": prefix_cache_warm,
            "has_image": image is not None,
            "image_mime": image.mime_type if image is not None else None,
            "image_bytes": len(image.data) if image is not None else 0,
        }

        start_time = self._clock()
        ttft_s: float | None = None
        text_chunks: list[str] = []
        thought_chars = 0
        active_resp: types.ChatResponse | None = None
        completed = False
        try:
          response: types.ChatResponse = await agent.chat(content)
          active_resp = response
          self._active_response = response
          async for chunk in response.chunks:
            if isinstance(chunk, types.Thought) and chunk.text:
              ttft_s = self._clock() - start_time if ttft_s is None else ttft_s
              thought_chars += len(chunk.text)
              yield {
                  "type": "thought",
                  "text": chunk.text,
                  "ttft_s": round(ttft_s, 3),
              }
            elif isinstance(chunk, types.Text) and chunk.text:
              ttft_s = self._clock() - start_time if ttft_s is None else ttft_s
              text_chunks.append(chunk.text)
              yield {
                  "type": "delta",
                  "text": chunk.text,
                  "ttft_s": round(ttft_s, 3),
              }
          completed = True
        finally:
          self._active_response = None
          if not completed:
            with self._state_lock:
              self._cache_warm = False
            try:
              await self._cancel_backend_turn(agent, active_resp)
            except Exception:  # pylint: disable=broad-exception-caught
              logging.debug("Failed to cancel response", exc_info=True)

        total_s = self._clock() - start_time
        effective_ttft = ttft_s if ttft_s is not None else total_s
        with self._state_lock:
          self._turn_count, self._cache_warm = next_turn, True
          self._last_turn_ttft_s = effective_ttft
          if next_turn == 1:
            self._first_turn_ttft_s = effective_ttft
          first_ttft = self._first_turn_ttft_s

        pct, factor = _compute_speedup(first_ttft, effective_ttft, next_turn)
        full_text = "".join(text_chunks)
        extracted_html = extract_html_document(full_text)
        yield {
            "type": "done",
            "provider": self._provider,
            "turn_index": next_turn,
            "prefix_cache_warm": prefix_cache_warm,
            "ttft_s": round(effective_ttft, 3),
            "total_s": round(total_s, 3),
            "first_turn_ttft_s": (
                round(first_ttft, 3) if first_ttft is not None else None
            ),
            "speedup_pct": pct,
            "speedup_factor": factor,
            "thought_chars": thought_chars,
            "html": extracted_html,
            "summary": summarize_assistant_reply(
                full_text, has_html=bool(extracted_html)
            ),
            "usage": _extract_usage(response.usage_metadata),
        }
    finally:
      self.release_turn_reservation(token)


# =============================================================================
# 4. Hardened Loopback HTTP Server & Sandboxed Preview Store
# =============================================================================


class PreviewDocumentStore:
  """Bounded thread-safe in-memory store for sandboxed HTML preview pages."""

  def __init__(self, max_documents: int = MAX_PREVIEW_DOCUMENTS):
    self._max_documents = max_documents
    self._docs: collections.OrderedDict[str, str] = collections.OrderedDict()
    self._lock = threading.Lock()

  def put(self, html_document: str) -> str:
    token = secrets.token_urlsafe(24)
    with self._lock:
      self._docs[token] = html_document
      while len(self._docs) > self._max_documents:
        self._docs.popitem(last=False)
    return token

  def get(self, token: str) -> str | None:
    if not _PREVIEW_TOKEN_RE.match(token):
      return None
    with self._lock:
      return self._docs.get(token)

  def clear(self) -> None:
    with self._lock:
      self._docs.clear()


class SlidingWindowRateLimiter:
  """Thread-safe sliding-window rate limiter for local POST endpoints."""

  def __init__(self, max_requests: int, window_seconds: float):
    self._max_requests = max_requests
    self._window_seconds = window_seconds
    self._timestamps: collections.deque[float] = collections.deque()
    self._lock = threading.Lock()

  def allow(self) -> bool:
    now = time.monotonic()
    cutoff = now - self._window_seconds
    with self._lock:
      while self._timestamps and self._timestamps[0] < cutoff:
        self._timestamps.popleft()
      if len(self._timestamps) >= self._max_requests:
        return False
      self._timestamps.append(now)
      return True


def _is_client_disconnect(exc: BaseException | None) -> bool:
  """Returns True for routine browser disconnects across POSIX and Windows."""
  return isinstance(exc, (ConnectionError, TimeoutError)) or (
      isinstance(exc, OSError)
      and getattr(exc, "winerror", None) in (10053, 10054)
  )


class VisionStudioHTTPServer(http.server.ThreadingHTTPServer):
  """Loopback-only HTTP server bridging browser requests to the SDK session."""

  allow_reuse_address = True
  daemon_threads = True

  def __init__(
      self,
      port: int,
      session: VisionStudioSession,
      event_loop: asyncio.AbstractEventLoop,
      *,
      rate_limiter: SlidingWindowRateLimiter | None = None,
      reset_timeout_s: float = RESET_TIMEOUT_SECONDS,
  ):
    self.session = session
    self.event_loop = event_loop
    self.session_token = secrets.token_urlsafe(32)
    self.csrf_token = secrets.token_urlsafe(32)
    self.rate_limiter = rate_limiter or SlidingWindowRateLimiter(
        RATE_LIMIT_MAX_REQUESTS, RATE_LIMIT_WINDOW_SECONDS
    )
    self.preview_store = PreviewDocumentStore()
    self.reset_timeout_s = reset_timeout_s
    super().__init__((LOOPBACK_HOST, port), VisionStudioRequestHandler)

  def handle_error(
      self, request: Any, client_address: tuple[str, int] | str
  ) -> None:
    if _is_client_disconnect(sys.exc_info()[1]):
      logging.debug("Studio client %s disconnected", client_address)
      return
    super().handle_error(request, client_address)

  @property
  def bound_port(self) -> int:
    return int(self.server_address[1])

  @property
  def allowed_hosts(self) -> frozenset[str]:
    p = self.bound_port
    return frozenset({f"127.0.0.1:{p}", f"localhost:{p}"})

  @property
  def allowed_origins(self) -> frozenset[str]:
    p = self.bound_port
    return frozenset({f"http://127.0.0.1:{p}", f"http://localhost:{p}"})


class VisionStudioRequestHandler(http.server.BaseHTTPRequestHandler):
  """HTTP handler serving the Vision Studio UI, previews, and SSE API."""

  timeout = 30.0

  @property
  def _studio(self) -> VisionStudioHTTPServer:
    return cast(VisionStudioHTTPServer, self.server)

  # pylint: disable=redefined-builtin
  def log_message(self, format: str, *args: Any) -> None:
    logging.debug("VisionStudio HTTP: %s", format % args if args else format)

  # pylint: enable=redefined-builtin

  def _send_security_headers(
      self,
      *,
      csp: str = "default-src 'none'; frame-ancestors 'none'",
      frame_options: str = "DENY",
  ) -> None:
    """Writes default security headers on every response."""
    self.send_header("Content-Security-Policy", csp)
    self.send_header("X-Content-Type-Options", "nosniff")
    self.send_header("X-Frame-Options", frame_options)
    self.send_header(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    self.send_header("Cache-Control", "no-store")
    self.send_header("Referrer-Policy", "no-referrer")

  def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
    body = json.dumps(payload).encode("utf-8")
    self.send_response(status)
    self._send_security_headers()
    self.send_header("Content-Type", "application/json; charset=utf-8")
    self.send_header("Content-Length", str(len(body)))
    self.end_headers()
    self.wfile.write(body)

  def _valid_host(self) -> bool:
    return (
        self.headers.get("Host") or ""
    ).strip().lower() in self._studio.allowed_hosts

  def _valid_cookie(self) -> bool:
    """Validates the session cookie across all Cookie headers safely."""
    for header in self.headers.get_all("Cookie") or ():
      for part in header.split(";"):
        name, sep, value = part.partition("=")
        if (
            sep
            and name.strip() == SESSION_COOKIE_NAME
            and hmac.compare_digest(
                value.strip().strip('"'), self._studio.session_token
            )
        ):
          return True
    return False

  def _require_session_auth(self) -> bool:
    if self._valid_host() and self._valid_cookie():
      return True
    self._send_json(
        http.HTTPStatus.FORBIDDEN, {"error": "Session authentication required."}
    )
    return False

  def _validate_post_auth(self) -> bool:
    """Enforces Host, Origin/Sec-Fetch-Site, cookie, CSRF, and rate limit."""
    origin = (self.headers.get("Origin") or "").strip().lower()
    fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
    csrf = self.headers.get(CSRF_HEADER_NAME) or ""
    checks = (
        (self._valid_host(), http.HTTPStatus.FORBIDDEN, "Invalid Host header."),
        (
            not origin or origin in self._studio.allowed_origins,
            http.HTTPStatus.FORBIDDEN,
            "Cross-origin request blocked.",
        ),
        (
            not fetch_site or fetch_site in ("same-origin", "none"),
            http.HTTPStatus.FORBIDDEN,
            "Cross-site request blocked.",
        ),
        (
            self._valid_cookie(),
            http.HTTPStatus.FORBIDDEN,
            "Missing or invalid session cookie. Reload the page.",
        ),
        (
            hmac.compare_digest(csrf, self._studio.csrf_token),
            http.HTTPStatus.FORBIDDEN,
            "Missing or invalid CSRF token. Reload the page.",
        ),
        (
            self._studio.rate_limiter.allow(),
            http.HTTPStatus.TOO_MANY_REQUESTS,
            "Too many requests. Please wait a moment and try again.",
        ),
    )
    for ok, status, err_msg in checks:
      if not ok:
        self._send_json(status, {"error": err_msg})
        return False
    return True

  def _read_json_body(self) -> dict[str, Any]:
    """Reads and validates a bounded JSON object request body."""
    cl_headers = self.headers.get_all("Content-Length") or []
    if not cl_headers:
      raise StudioRequestError("Missing Content-Length header.")
    if len(cl_headers) > 1:
      raise StudioRequestError("Duplicate Content-Length header.")
    try:
      length = int(cl_headers[0])
    except ValueError as err:
      raise StudioRequestError("Invalid Content-Length header.") from err
    if length < 0:
      raise StudioRequestError("Invalid Content-Length header.")
    if length > MAX_REQUEST_BODY_BYTES:
      raise StudioRequestError(
          "Request payload exceeds the maximum allowed size.",
          status=http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
      )
    try:
      parsed = json.loads(self.rfile.read(length).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as err:
      raise StudioRequestError("Request body must be valid JSON.") from err
    if not isinstance(parsed, dict):
      raise StudioRequestError("JSON payload must be an object.")
    return parsed

  def _handle_index(self) -> None:
    """Serves the main Studio HTML with per-request CSP nonces and cookie."""
    if not self._valid_host():
      self._send_json(
          http.HTTPStatus.FORBIDDEN, {"error": "Invalid Host header."}
      )
      return
    nonce = secrets.token_urlsafe(16)
    body = render_studio_html(
        csp_nonce=nonce,
        csrf_token=self._studio.csrf_token,
        initial_status=self._studio.session.status_snapshot,
    ).encode("utf-8")
    self.send_response(http.HTTPStatus.OK)
    self._send_security_headers(
        csp=(
            f"default-src 'none'; script-src 'nonce-{nonce}'; "
            f"style-src 'nonce-{nonce}'; img-src 'self' data: blob:; "
            "connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'none'; object-src 'none'"
        )
    )
    # Note (security): OAuth/TLS and `Secure`/`__Host-` cookie prefixes are
    # omitted for this single-user 127.0.0.1 loopback example.
    self.send_header(
        "Set-Cookie",
        f"{SESSION_COOKIE_NAME}={self._studio.session_token}; "
        "Path=/; HttpOnly; SameSite=Strict",
    )
    self.send_header("Content-Type", "text/html; charset=utf-8")
    self.send_header("Content-Length", str(len(body)))
    self.end_headers()
    self.wfile.write(body)

  def _handle_preview(self, token: str, *, download: bool = False) -> None:
    """Serves generated HTML preview or CSP-hardened downloadable attachment."""
    if not self._require_session_auth():
      return
    html_doc = self._studio.preview_store.get(token)
    if html_doc is None:
      self._send_json(
          http.HTTPStatus.NOT_FOUND, {"error": "Preview document not found."}
      )
      return
    if download:
      body = build_downloadable_html(html_doc).encode("utf-8")
      self.send_response(http.HTTPStatus.OK)
      self._send_security_headers()
      self.send_header(
          "Content-Disposition",
          'attachment; filename="vision_studio_output.html"',
      )
    else:
      body = html_doc.encode("utf-8")
      self.send_response(http.HTTPStatus.OK)
      self._send_security_headers(
          csp=(
              "default-src 'none'; script-src 'none'; "
              "style-src 'unsafe-inline'; img-src data:; font-src data:; "
              "frame-ancestors 'self'; base-uri 'none'; form-action 'none'; "
              "object-src 'none'; sandbox"
          ),
          frame_options="SAMEORIGIN",
      )
    self.send_header("Content-Type", "text/html; charset=utf-8")
    self.send_header("Content-Length", str(len(body)))
    self.end_headers()
    self.wfile.write(body)

  def _handle_reset(self) -> None:
    """Resets the persistent local session and clears preview documents."""
    if not self._validate_post_auth():
      return
    token = self._studio.session.try_reserve_turn()
    if token is None:
      self._send_json(
          http.HTTPStatus.CONFLICT,
          {"error": "Wait for the active generation turn to finish."},
      )
      return
    try:
      future = self._studio.session.submit_reserved(
          self._studio.event_loop,
          token,
          lambda: self._studio.session.reset(
              on_cleared=self._studio.preview_store.clear,
              reservation_token=token,
          ),
      )
    except Exception:  # pylint: disable=broad-exception-caught
      logging.exception("Failed to schedule session reset")
      self._send_json(
          http.HTTPStatus.INTERNAL_SERVER_ERROR,
          {"error": "Unable to reset the local agent session."},
      )
      return
    try:
      status = future.result(timeout=self._studio.reset_timeout_s)
    except concurrent.futures.TimeoutError:
      future.cancel()
      self._send_json(
          http.HTTPStatus.GATEWAY_TIMEOUT,
          {"error": "Timed out restarting the local agent session."},
      )
    except SessionBusyError as err:
      self._send_json(http.HTTPStatus.CONFLICT, {"error": str(err)})
    except Exception:  # pylint: disable=broad-exception-caught
      logging.exception("Failed to reset Vision Studio session")
      self._send_json(
          http.HTTPStatus.INTERNAL_SERVER_ERROR,
          {"error": "Unable to reset the local agent session."},
      )
    else:
      self._send_json(http.HTTPStatus.OK, status)

  def _handle_chat(self) -> None:
    """Validates prompt/image and streams a local Agent turn over SSE."""
    if not self._validate_post_auth():
      return
    try:
      payload = self._read_json_body()
      raw_prompt = payload.get("prompt")
      if not isinstance(raw_prompt, str) or not raw_prompt.strip():
        raise StudioRequestError("Please enter a prompt.")
      prompt = raw_prompt.strip()
      if len(prompt) > MAX_PROMPT_CHARS:
        raise StudioRequestError(
            f"Prompt exceeds maximum length of {MAX_PROMPT_CHARS} characters."
        )
      image: ValidatedImage | None = None
      raw_image = payload.get("image_base64")
      if raw_image is not None:
        if not isinstance(raw_image, str):
          raise StudioRequestError("image_base64 must be a string.")
        if raw_image:
          mime, fname = payload.get("mime_type", ""), payload.get(
              "filename", ""
          )
          if not isinstance(mime, str) or not isinstance(fname, str):
            raise StudioRequestError("Invalid image metadata.")
          image = validate_uploaded_image(raw_image, mime, fname)
    except StudioRequestError as err:
      self._send_json(err.status, {"error": str(err)})
      return

    token = self._studio.session.try_reserve_turn()
    if token is None:
      self._send_json(
          http.HTTPStatus.CONFLICT,
          {"error": "A generation turn is already in progress."},
      )
      return

    event_queue: queue.Queue[tuple[str, Any]] = queue.Queue()

    async def _produce() -> None:
      try:
        async with contextlib.aclosing(
            self._studio.session.stream_turn(
                prompt, image, reservation_token=token
            )
        ) as events:
          async for event in events:
            if event.get("type") == "done" and event.get("html"):
              ptok = self._studio.preview_store.put(event["html"])
              event = {**event, "preview_url": f"/api/preview/{ptok}"}
            event_queue.put(("event", event))
      except SessionBusyError as err:
        event_queue.put(("error", str(err)))
      except Exception:  # pylint: disable=broad-exception-caught
        logging.exception("Local generation turn failed")
        event_queue.put((
            "error",
            "Local generation failed. Check the terminal logs for details.",
        ))
      finally:
        event_queue.put(("eof", None))

    try:
      future = self._studio.session.submit_reserved(
          self._studio.event_loop, token, _produce
      )
    except Exception:  # pylint: disable=broad-exception-caught
      logging.exception("Failed to schedule local generation turn")
      self._send_json(
          http.HTTPStatus.INTERNAL_SERVER_ERROR,
          {"error": "Unable to start generation turn."},
      )
      return

    saw_eof = False
    try:
      self.send_response(http.HTTPStatus.OK)
      self._send_security_headers()
      self.send_header("Content-Type", "text/event-stream; charset=utf-8")
      self.send_header("X-Accel-Buffering", "no")
      self.end_headers()
      while True:
        try:
          kind, item = event_queue.get(timeout=1.0)
        except queue.Empty:
          self.wfile.write(b": keepalive\n\n")
          self.wfile.flush()
          continue
        if kind == "event":
          self.wfile.write(f"data: {json.dumps(item)}\n\n".encode("utf-8"))
          self.wfile.flush()
        elif kind == "error":
          wire = json.dumps({"type": "error", "error": item})
          self.wfile.write(f"data: {wire}\n\n".encode("utf-8"))
          self.wfile.flush()
        elif kind == "eof":
          saw_eof = True
          break
    except (ConnectionError, OSError):
      future.cancel()
    finally:
      if not saw_eof and not future.done():
        future.cancel()

  # pylint: disable=invalid-name
  def do_GET(self) -> None:
    """Handles allow-listed GET routes."""
    parsed = urllib.parse.urlsplit(self.path)
    route = parsed.path
    if route == "/":
      self._handle_index()
    elif route == "/api/status":
      if self._require_session_auth():
        self._send_json(
            http.HTTPStatus.OK, self._studio.session.status_snapshot
        )
    elif route.startswith("/api/preview/"):
      params = urllib.parse.parse_qs(parsed.query)
      self._handle_preview(
          route[len("/api/preview/") :],
          download=params.get("download") == ["1"],
      )
    else:
      self._send_json(http.HTTPStatus.NOT_FOUND, {"error": "Not found."})

  def do_POST(self) -> None:
    """Handles allow-listed POST routes."""
    route = urllib.parse.urlsplit(self.path).path
    if route == "/api/chat":
      self._handle_chat()
    elif route == "/api/reset":
      self._handle_reset()
    else:
      self._send_json(http.HTTPStatus.NOT_FOUND, {"error": "Not found."})

  def _reject_disallowed_method(self) -> None:
    self.send_response(http.HTTPStatus.METHOD_NOT_ALLOWED)
    self._send_security_headers()
    self.send_header("Allow", "GET, POST")
    self.send_header("Content-Length", "0")
    self.end_headers()

  do_PUT = do_DELETE = do_PATCH = _reject_disallowed_method
  do_OPTIONS = do_TRACE = do_HEAD = _reject_disallowed_method
  # pylint: enable=invalid-name


# =============================================================================
# 5. Self-Contained Vision Studio UI (Strict Nonced CSP, Zero Build Step)
# =============================================================================


def render_studio_html(
    *, csp_nonce: str, csrf_token: str, initial_status: Mapping[str, Any]
) -> str:
  """Renders the Vision Studio page with CSP nonces and escaped bootstrap."""
  safe_json = (
      json.dumps(initial_status)
      .replace("<", "\\u003c")
      .replace(">", "\\u003e")
      .replace("&", "\\u0026")
      .replace("\u2028", "\\u2028")
      .replace("\u2029", "\\u2029")
  )
  return (
      _STUDIO_HTML_TEMPLATE.replace("__CSP_NONCE__", csp_nonce)
      .replace("__CSRF_TOKEN__", csrf_token)
      .replace("__INITIAL_STATUS_JSON__", safe_json)
  )


# pylint: disable=line-too-long
_STUDIO_HTML_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="__CSRF_TOKEN__"><link rel="icon" href="data:,">
<title>Antigravity Vision Studio — On-Device Multimodal &amp; Prefix Caching</title>
<style nonce="__CSP_NONCE__">
  * { box-sizing: border-box; margin: 0; padding: 0; scrollbar-width: thin; scrollbar-color: rgba(148,163,184,.25) transparent; }
  *::-webkit-scrollbar { width: 7px; height: 7px; } *::-webkit-scrollbar-thumb { background: rgba(148,163,184,.25); border-radius: 999px; }
  :root { --bg: #07090e; --panel: #0b0e14; --hdr: #0d1017; --card: #121620; --inp: #141925; --bdr: rgba(255,255,255,.09); --bdr-hi: rgba(116,155,255,.5); --fg: #eef3fb; --fg2: #8c98ad; --muted: #69758b; --blue: #3279f9; --cyan: #38bdf8; --em: #34d399; --sans: system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; --mono: ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; }
  html, body { height: 100%; background: var(--bg); color: var(--fg); font-family: var(--sans); -webkit-font-smoothing: antialiased; overflow: hidden; }
  .hidden { display: none !important; } .studio-root { height: 100vh; display: flex; flex-direction: column; }
  .studio-header { min-height: 56px; padding: 8px 20px; display: flex; align-items: center; justify-content: space-between; background: var(--hdr); border-bottom: 1px solid var(--bdr); flex-shrink: 0; gap: 12px; }
  .studio-brand, .header-right, .attach-left, .composer-left { display: flex; align-items: center; gap: 8px; min-width: 0; }
  .studio-brand { gap: 11px; } .header-right { flex-shrink: 0; }
  .brand-mark { width: 28px; height: 28px; border-radius: 8px; background: linear-gradient(135deg,#2457c5,#38bdf8); display: flex; align-items: center; justify-content: center; font: 700 14px var(--sans); color: #fff; flex-shrink: 0; }
  .studio-title { font-size: 15.5px; font-weight: 600; letter-spacing: -.01em; white-space: nowrap; }
  .studio-sub { font-size: 12.5px; color: var(--fg2); padding-left: 10px; border-left: 1px solid var(--bdr); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .pill { display: inline-flex; align-items: center; gap: 7px; padding: 5px 11px; border-radius: 999px; font-size: 12px; font-weight: 500; border: 1px solid var(--bdr); background: rgba(255,255,255,.04); color: #c7d2e6; white-space: nowrap; }
  .pill-ready { background: rgba(52,211,153,.1); border-color: rgba(52,211,153,.3); color: #a7f3d0; }
  .pill-busy { background: rgba(50,121,249,.16); border-color: rgba(116,155,255,.45); color: #d3e3ff; }
  .pill-cached { background: rgba(56,189,248,.15); border-color: rgba(56,189,248,.45); color: #bae6fd; }
  .status-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--em); }
  .pill-busy .status-dot { background: #60a5fa; } .pill-cached .status-dot { background: var(--cyan); }
  .btn-ghost { padding: 6px 11px; border-radius: 8px; border: 1px solid var(--bdr); background: transparent; color: var(--fg); font-size: 12px; font-weight: 500; cursor: pointer; white-space: nowrap; }
  .btn-ghost:hover:not(:disabled) { background: rgba(255,255,255,.06); border-color: rgba(255,255,255,.2); }
  .btn-ghost:disabled, .btn-primary:disabled, .starter-btn:disabled, .chip-btn:disabled { opacity: .45; cursor: not-allowed; }
  .btn-link { background: transparent; border: none; color: #7dd3fc; font: 500 11px var(--mono); cursor: pointer; text-decoration: underline; text-underline-offset: 2px; white-space: nowrap; flex-shrink: 0; }
  .btn-link:hover { color: #bae6fd; }
  .studio-body { flex: 1; display: flex; min-height: 0; }
  .studio-sidebar { width: 470px; max-width: 44vw; background: var(--panel); border-right: 1px solid var(--bdr); display: flex; flex-direction: column; min-height: 0; flex-shrink: 0; }
  .benchmark-strip { padding: 11px 16px; background: linear-gradient(135deg,rgba(16,42,74,.55),rgba(13,18,30,.92)); border-bottom: 1px solid rgba(56,189,248,.28); display: flex; flex-direction: column; gap: 8px; flex-shrink: 0; }
  .bench-head, .tel-row, .tel-foot, .composer-actions, .attach-preview, .sdk-card-head, .sdk-entry-meta { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .tel-foot { align-items: baseline; } .bench-title { font-size: 11px; font-weight: 700; letter-spacing: .07em; text-transform: uppercase; color: #93c5fd; }
  .bench-badge { font: 600 11px var(--mono); padding: 2px 8px; border-radius: 999px; background: rgba(52,211,153,.14); border: 1px solid rgba(52,211,153,.35); color: #a7f3d0; }
  .bench-badge-wait { background: rgba(56,189,248,.12); border-color: rgba(56,189,248,.32); color: #bae6fd; }
  .bench-bars, .starter-list, .thread, .turn-card, .sdk-log, .telemetry, .composer-box, .sdk-panel, .sdk-card, .sdk-entry { display: flex; flex-direction: column; gap: 8px; }
  .bench-bars { gap: 5px; } .thread, .sdk-panel { gap: 14px; }
  .bench-row { display: grid; grid-template-columns: 124px 1fr 56px; align-items: center; gap: 8px; font-size: 11px; }
  .bench-label { color: var(--fg2); white-space: nowrap; } .bench-value { font: 600 11px var(--mono); text-align: right; } .bench-value-warm { color: var(--em); }
  .bench-progress, .tel-progress { width: 100%; height: 6px; appearance: none; border: none; border-radius: 999px; overflow: hidden; background: rgba(255,255,255,.08); }
  .tel-progress { height: 5px; } .bench-progress::-webkit-progress-bar, .tel-progress::-webkit-progress-bar { background: rgba(255,255,255,.08); }
  .bench-progress-cold::-webkit-progress-value, .tel-progress::-webkit-progress-value { background: var(--blue); border-radius: 999px; }
  .bench-progress-cold::-moz-progress-bar, .tel-progress::-moz-progress-bar { background: var(--blue); border-radius: 999px; }
  .bench-progress-warm::-webkit-progress-value { background: var(--em); border-radius: 999px; }
  .bench-progress-warm::-moz-progress-bar { background: var(--em); border-radius: 999px; }
  .telemetry-cached .tel-progress::-webkit-progress-value { background: var(--cyan); }
  .telemetry-cached .tel-progress::-moz-progress-bar { background: var(--cyan); }
  .studio-scroll { flex: 1; overflow-y: auto; padding: 16px 18px; display: flex; flex-direction: column; gap: 14px; min-height: 0; }
  .banner { padding: 9px 12px; border-radius: 9px; font-size: 12.5px; line-height: 1.4; border: 1px solid rgba(251,113,133,.4); background: rgba(251,113,133,.12); color: #fecdd3; }
  .banner-info { border-color: rgba(56,189,248,.4); background: rgba(56,189,248,.12); color: #bae6fd; }
  .kicker { font-size: 11px; font-weight: 600; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); margin-bottom: 8px; }
  .intro h2 { font-size: 15.5px; font-weight: 600; margin-bottom: 5px; } .intro p { font-size: 12.5px; line-height: 1.5; color: var(--fg2); margin-bottom: 12px; }
  .starter-btn { width: 100%; text-align: left; display: flex; align-items: center; gap: 12px; padding: 9px 11px; border-radius: 11px; background: var(--card); border: 1px solid var(--bdr); color: var(--fg); cursor: pointer; }
  .starter-btn:hover:not(:disabled) { border-color: var(--bdr-hi); background: rgba(50,121,249,.1); }
  .starter-thumb { width: 78px; height: 44px; border-radius: 7px; object-fit: cover; background: #060911; border: 1px solid rgba(255,255,255,.14); flex-shrink: 0; }
  .starter-title { font-size: 13px; font-weight: 600; margin-bottom: 2px; } .starter-desc { font-size: 11.5px; color: var(--fg2); line-height: 1.35; }
  .user-bubble { align-self: flex-end; max-width: 94%; padding: 11px 13px; border-radius: 13px 13px 4px 13px; background: linear-gradient(135deg,#2457c5,#3279f9); color: #fff; font-size: 13px; line-height: 1.45; }
  .bubble-thumb { display: block; max-width: 100%; max-height: 130px; border-radius: 8px; margin-bottom: 8px; border: 1px solid rgba(255,255,255,.2); background: #060911; }
  .telemetry { padding: 10px 12px; border-radius: 10px; background: var(--card); border: 1px solid var(--bdr); gap: 6px; }
  .telemetry-cached { background: linear-gradient(135deg,rgba(16,42,74,.85),rgba(14,24,42,.92)); border-color: rgba(56,189,248,.45); }
  .tel-row { font-size: 12px; font-weight: 600; } .tel-tag { color: #cfe0ff; } .telemetry-cached .tel-tag { color: #7dd3fc; }
  .tel-stat, .sdk-entry-stat { font: 600 11.5px var(--mono); color: var(--em); white-space: nowrap; }
  .tel-detail { font: 400 11px/1.45 var(--mono); color: var(--fg2); }
  .thought-box { border-radius: 9px; background: rgba(148,163,184,.05); border: 1px solid rgba(148,163,184,.16); padding: 7px 10px; }
  .thought-box summary { cursor: pointer; font-size: 11.5px; font-weight: 600; color: #93c5fd; user-select: none; }
  .thought-body { margin-top: 6px; max-height: 120px; overflow-y: auto; font: 400 11px/1.45 var(--mono); color: var(--fg2); white-space: pre-wrap; word-break: break-word; }
  .assistant-note { padding: 10px 12px; border-radius: 10px; background: rgba(255,255,255,.03); border: 1px solid var(--bdr); font-size: 12.5px; line-height: 1.5; color: #d3dce9; white-space: pre-wrap; }
  .followup-row, .tab-group, .sdk-pills, .empty-badges { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; } .empty-badges { justify-content: center; }
  .chip-btn { padding: 5px 10px; border-radius: 999px; border: 1px solid rgba(56,189,248,.35); background: rgba(56,189,248,.08); color: #bae6fd; font-size: 11.5px; cursor: pointer; text-align: left; }
  .chip-btn:hover:not(:disabled) { background: rgba(56,189,248,.16); }
  .composer-dock { padding: 12px 16px 14px; border-top: 1px solid var(--bdr); background: var(--hdr); flex-shrink: 0; }
  .composer-box { border-radius: 12px; background: var(--inp); border: 1px solid rgba(255,255,255,.12); padding: 10px 12px; }
  .composer-box.dragover { border-color: var(--cyan); background: rgba(56,189,248,.08); }
  .attach-preview { padding: 6px 9px; border-radius: 8px; background: rgba(50,121,249,.12); border: 1px solid rgba(116,155,255,.3); }
  .attach-img { width: 44px; height: 30px; object-fit: cover; border-radius: 5px; background: #060911; border: 1px solid rgba(255,255,255,.14); flex-shrink: 0; }
  .attach-meta, .composer-hint { font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; } .composer-hint { font-size: 11px; color: var(--muted); }
  .prompt-input { width: 100%; min-height: 54px; max-height: 140px; resize: vertical; border: none; outline: none; background: transparent; color: var(--fg); font: 400 13px/1.45 var(--sans); }
  .prompt-input::placeholder { color: var(--muted); }
  .btn-primary { padding: 7px 14px; border-radius: 8px; border: none; background: var(--blue); color: #fff; font-size: 12.5px; font-weight: 600; cursor: pointer; flex-shrink: 0; }
  .btn-primary:hover:not(:disabled) { background: #2563eb; }
  .canvas-pane { flex: 1; display: flex; flex-direction: column; min-width: 0; background: #080b11; }
  .canvas-toolbar { min-height: 46px; padding: 6px 16px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--bdr); background: #0c1018; gap: 8px; flex-shrink: 0; flex-wrap: wrap; }
  .tab-btn { padding: 5px 11px; border-radius: 7px; border: 1px solid transparent; background: transparent; color: var(--fg2); font-size: 12px; font-weight: 500; cursor: pointer; white-space: nowrap; }
  .tab-btn:hover { color: var(--fg); } .tab-btn.active { background: rgba(50,121,249,.16); border-color: rgba(116,155,255,.4); color: #dbeafe; }
  .canvas-stage { flex: 1; min-height: 0; display: flex; align-items: center; justify-content: center; padding: 16px; overflow: auto; }
  .empty-canvas { text-align: center; max-width: 480px; padding: 28px; border-radius: 14px; border: 1px dashed rgba(255,255,255,.14); background: rgba(255,255,255,.02); }
  .empty-canvas h3 { font-size: 15.5px; margin-bottom: 8px; } .empty-canvas p { font-size: 12.5px; line-height: 1.55; color: var(--fg2); margin-bottom: 14px; }
  .preview-frame { width: 100%; height: 100%; border: 1px solid var(--bdr); border-radius: 12px; background: #fff; transition: width .2s ease; }
  .preview-frame.viewport-tablet { width: 768px; max-width: 100%; } .preview-frame.viewport-mobile { width: 390px; max-width: 100%; }
  .code-panel { width: 100%; height: 100%; overflow: auto; padding: 16px; border-radius: 12px; background: #0d111a; border: 1px solid var(--bdr); font: 400 12px/1.55 var(--mono); color: #dbeafe; white-space: pre-wrap; word-break: break-word; }
  .sdk-panel { width: 100%; height: 100%; overflow-y: auto; }
  .sdk-card { padding: 14px 16px; border-radius: 12px; background: #0d111a; border: 1px solid var(--bdr); gap: 10px; }
  .sdk-card-head { flex-wrap: wrap; } .sdk-card-title { font-size: 13px; font-weight: 600; }
  .sdk-code { padding: 12px 14px; border-radius: 9px; background: #070a11; border: 1px solid rgba(255,255,255,.07); font: 400 11.5px/1.55 var(--mono); color: #c7ddff; white-space: pre-wrap; word-break: break-word; }
  .sdk-entry { padding: 10px 12px; border-radius: 9px; background: rgba(255,255,255,.025); border: 1px solid var(--bdr); gap: 6px; }
  .sdk-entry-warm { border-color: rgba(56,189,248,.38); background: rgba(16,42,74,.35); }
  .sdk-entry-meta { font-size: 11.5px; font-weight: 600; color: #93c5fd; }
  .offscreen-copy { position: fixed; left: -9999px; top: 0; opacity: 0; }
  @media (max-width: 960px) { .studio-body { flex-direction: column; } .studio-sidebar { width: 100%; max-width: 100%; height: 48vh; border-right: none; border-bottom: 1px solid var(--bdr); } .studio-sub, .composer-hint { display: none; } }
  @media (max-width: 640px) { .studio-header { padding: 8px 12px; flex-wrap: wrap; gap: 8px; } .header-right { width: 100%; flex-wrap: wrap; justify-content: space-between; } .canvas-toolbar { padding: 8px 10px; } .sandbox-pill, .offline-chip { display: none; } .bench-row { grid-template-columns: 104px 1fr 48px; } }
</style>
</head>
<body>
<div class="studio-root">
  <header class="studio-header">
    <div class="studio-brand"><div class="brand-mark" aria-hidden="true">A</div><span class="studio-title">Antigravity Vision Studio</span><span class="studio-sub" id="model-subtitle">Local Multimodal + KV Prefix Caching</span></div>
    <div class="header-right">
      <span class="pill pill-ready" id="runtime-pill"><span class="status-dot" aria-hidden="true"></span><span id="runtime-label">Ready</span></span>
      <span class="pill offline-chip" id="offline-chip">100% On-Device · Zero API Keys</span>
      <button type="button" class="btn-ghost" id="reset-btn">Reset Session</button>
    </div>
  </header>
  <main class="studio-body">
    <section class="studio-sidebar" aria-label="Conversation and image input">
      <div class="benchmark-strip hidden" id="benchmark-strip" aria-live="polite">
        <div class="bench-head"><span class="bench-title" id="bench-title">KV Prefix Cache TTFT</span><span class="bench-badge bench-badge-wait" id="bench-badge">Send Turn 2 to compare</span></div>
        <div class="bench-bars">
          <div class="bench-row"><span class="bench-label">Turn 1 · Cold Prefill</span><progress class="bench-progress bench-progress-cold" id="bench-cold-bar" max="100" value="100"></progress><span class="bench-value" id="bench-cold-val">--</span></div>
          <div class="bench-row"><span class="bench-label" id="bench-warm-label">Turn 2 · KV Cached</span><progress class="bench-progress bench-progress-warm" id="bench-warm-bar" max="100" value="0"></progress><span class="bench-value bench-value-warm" id="bench-warm-val">--</span></div>
        </div>
      </div>
      <div class="studio-scroll" id="sidebar-scroll">
        <div class="banner hidden" id="status-banner" role="status"></div>
        <div id="starters-panel">
          <div class="intro"><h2>Turn any image into live HTML on-device</h2><p id="intro-copy"></p></div>
          <div class="kicker">Starter Visual Prompts</div>
          <div class="starter-list">
            <button type="button" class="starter-btn" data-starter="brand"><img class="starter-thumb" id="starter-thumb-brand" alt="Antigravity and LiteRT-LM header mockup"><span><div class="starter-title">Antigravity × LiteRT-LM Header</div><div class="starter-desc">Generate a developer launch page from a dark brand banner.</div></span></button>
            <button type="button" class="starter-btn" data-starter="dashboard"><img class="starter-thumb" id="starter-thumb-dashboard" alt="Analytics dashboard wireframe mockup"><span><div class="starter-title">Analytics Dashboard Wireframe</div><div class="starter-desc">Convert a 3-column KPI wireframe into styled HTML/CSS.</div></span></button>
            <button type="button" class="starter-btn" data-starter="card"><img class="starter-thumb" id="starter-thumb-card" alt="Feature release card sketch mockup"><span><div class="starter-title">Feature Release Card Sketch</div><div class="starter-desc">Turn a compact product card layout into responsive markup.</div></span></button>
          </div>
        </div>
        <div class="thread" id="thread"></div>
        <div class="hidden" id="followup-panel"><div class="kicker" id="followup-kicker"></div><div class="followup-row" id="followup-chips"></div></div>
      </div>
      <div class="composer-dock">
        <div class="composer-box" id="composer-box">
          <div class="attach-preview hidden" id="attach-preview">
            <div class="attach-left"><img class="attach-img" id="attach-thumb" alt="Attached reference"><span class="attach-meta" id="attach-name"></span></div>
            <button type="button" class="btn-ghost" id="clear-attach-btn">Remove</button>
          </div>
          <textarea id="prompt-input" class="prompt-input" placeholder="Describe what to build from your image, or ask for a follow-up edit..." rows="2"></textarea>
          <div class="composer-actions">
            <div class="composer-left"><input type="file" id="file-input" class="hidden" accept="image/png,image/jpeg"><button type="button" class="btn-ghost" id="attach-btn">Attach Image</button><span class="composer-hint">Enter to send · Paste or drop image</span></div>
            <button type="button" class="btn-primary" id="send-btn">Generate</button>
          </div>
        </div>
      </div>
    </section>
    <section class="canvas-pane" aria-label="Generated HTML preview and SDK inspector">
      <div class="canvas-toolbar">
        <div class="tab-group">
          <button type="button" class="tab-btn active" id="tab-preview">Preview</button>
          <button type="button" class="tab-btn" id="tab-code">HTML Code</button>
          <button type="button" class="tab-btn" id="tab-sdk">SDK Call</button>
          <span class="pill sandbox-pill">Sandboxed · Scripts Disabled</span>
        </div>
        <div class="tab-group">
          <button type="button" class="tab-btn active" data-viewport="desktop">Desktop</button>
          <button type="button" class="tab-btn" data-viewport="tablet">Tablet</button>
          <button type="button" class="tab-btn" data-viewport="mobile">Mobile</button>
          <button type="button" class="btn-ghost" id="copy-btn" disabled>Copy HTML</button>
          <button type="button" class="btn-ghost" id="download-btn" disabled>Download</button>
        </div>
      </div>
      <div class="canvas-stage">
        <div class="empty-canvas" id="empty-canvas">
          <h3>Live Sandboxed Preview</h3><p id="empty-copy"></p>
          <div class="empty-badges"><span class="pill" id="empty-config-pill">LiteRTAgentConfig</span><span class="pill">from_bytes()</span><span class="pill">policy.deny_all()</span></div>
        </div>
        <iframe id="preview-frame" class="preview-frame hidden" sandbox="" referrerpolicy="no-referrer" title="Sandboxed generated HTML preview"></iframe>
        <pre class="code-panel hidden" id="code-panel"><code id="code-view"></code></pre>
        <div class="sdk-panel hidden" id="sdk-panel">
          <div class="sdk-card"><div class="sdk-card-head"><span class="sdk-card-title">Active Google Antigravity SDK Configuration</span><div class="sdk-pills" id="sdk-posture-pills"></div></div><pre class="sdk-code"><code id="sdk-config-code"></code></pre></div>
          <div class="sdk-card"><div class="sdk-card-head"><span class="sdk-card-title">Live Persistent Agent Session Calls</span><span class="pill" id="sdk-session-pill">Cold Session · 0 turns</span></div><div class="sdk-log" id="sdk-call-log"></div></div>
        </div>
      </div>
    </section>
  </main>
</div>
<script nonce="__CSP_NONCE__" type="application/json" id="initial-status">__INITIAL_STATUS_JSON__</script>
<script nonce="__CSP_NONCE__">
(function() {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const n = document.createElement(t); if (c) n.className = c; if (x !== undefined) n.textContent = x; return n; };
  const csrf = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";
  let status = Object.assign({}, JSON.parse($("initial-status").textContent || "{}"));
  let attached = null, latestHtml = "", latestUrl = "", view = "preview", busy = false, copyTmr = null;
  const FOLLOWUPS = [
    "Switch to a crisp light theme and add a pip install quickstart snippet",
    "Add a 3-column benchmark card row comparing cold prefill vs cached TTFT",
    "Tighten the spacing and make the primary call-to-action more prominent"
  ];
  const STARTERS = {
    brand: { file: "antigravity_litert_header.png", prompt: "Build a clean, responsive developer landing page inspired by this brand header. Include a hero section, three feature cards for local vision, automatic KV prefix caching, and zero cloud API keys, plus a quickstart install snippet." },
    dashboard: { file: "analytics_wireframe.png", prompt: "Turn this wireframe into a polished dark-mode local inference dashboard with a sidebar, three KPI tiles, and a clean recent turns table." },
    card: { file: "release_card_sketch.png", prompt: "Convert this release card sketch into a modern centered feature showcase page with crisp typography, subtle borders, and a primary CTA button." }
  };
  const isLT = (s) => !s || s.provider !== "local-openai";
  const fmtS = (v) => (typeof v === "number" && !Number.isNaN(v) ? v.toFixed(2) + "s" : "--");
  const showBanner = (m, info) => { const b = $("status-banner"); b.textContent = m; b.classList.remove("hidden", "banner-info"); if (info) b.classList.add("banner-info"); };
  const clearBanner = () => { $("status-banner").textContent = ""; $("status-banner").classList.add("hidden"); };

  function sdkConfigSnippet(s) {
    const cap = "    capabilities=types.CapabilitiesConfig(enabled_tools=types.BuiltinTools.none(), enable_subagents=False, agent_behavior=types.AgentBehavior.MINIMAL),";
    if (!isLT(s)) {
      return ["from google.antigravity import Agent, LocalOpenAIAgentConfig, from_bytes, types", "from google.antigravity.hooks import policy", "", "config = LocalOpenAIAgentConfig(", "    model=" + JSON.stringify((s && s.model) || "gemma-4-E2B-it") + ",", "    base_url=" + JSON.stringify((s && s.endpoint_label) || "http://localhost:11434/v1") + ",", cap, "    policies=[policy.deny_all()],", ").lightweight()"].join("\n");
    }
    const needsOs = Boolean(s && (s.litert_store_rel || s.cache_dir_configured));
    const mLine = s && s.litert_store_rel ? "model_path = os.path.expanduser(" + JSON.stringify("~/.litert-lm/models/" + s.litert_store_rel) + ")" : "model_path = " + JSON.stringify("/path/to/" + ((s && s.model) || "model.litertlm")) + "  # local .litertlm checkpoint";
    const cLines = s && s.cache_dir_configured ? ['cache_dir = os.path.expanduser("~/.litert-lm/cache")  # your --cache_dir', "os.makedirs(cache_dir, exist_ok=True)"] : [];
    const vLine = s && s.vision_backend && s.vision_backend !== "auto" ? "    vision_backend=" + JSON.stringify(s.vision_backend) + "," : "    # vision_backend=None  # auto-detected via litert_lm.ModelInfo";
    return [...(needsOs ? ["import os"] : []), "from google.antigravity import Agent, LiteRTAgentConfig, from_bytes, types", "from google.antigravity.hooks import policy", "", mLine, ...cLines, "config = LiteRTAgentConfig(", "    model_path=model_path,", "    backend=" + JSON.stringify((s && s.backend) || "gpu") + ",", vLine, ...(s && s.cache_dir_configured ? ["    cache_dir=cache_dir,"] : []), cap, "    policies=[policy.deny_all()],", ")"].join("\n");
  }

  function updateHeader(s, mode) {
    const lt = isLT(s);
    if (s && s.model) {
      $("model-subtitle").textContent = (lt ? "LiteRT-LM On-Device" : "Local OpenAI-Compatible Server") + " · " + s.model;
      $("offline-chip").textContent = lt ? "100% On-Device · Zero API Keys" : "Local Server · Zero Cloud Keys";
    }
    $("intro-copy").textContent = lt
      ? "Attach a PNG or JPEG (or pick a starter below) to run Turn 1 vision generation on-device. Then send a follow-up edit in the same persistent Agent session to see LiteRT-LM automatic KV prefix caching cut Time to First Token."
      : "Attach a PNG or JPEG (or pick a starter below) to run Turn 1 vision generation against your local OpenAI-compatible server. Follow-up edits reuse the same persistent Agent session (prefix caching depends on your server).";
    $("empty-copy").textContent = lt
      ? "Your generated HTML/CSS page renders here inside an isolated sandboxed iframe (scripts disabled). Send Turn 1 with an image, then iterate in Turn 2 to measure LiteRT-LM KV prefix caching live—or open the SDK Call tab."
      : "Your generated HTML/CSS page renders here inside an isolated sandboxed iframe (scripts disabled). Send Turn 1 with an image, then iterate in Turn 2 to measure TTFT across the persistent Agent session—or open the SDK Call tab.";
    $("followup-kicker").textContent = lt ? "Follow-up Edits (Same Session · KV Cache Warm)" : "Follow-up Edits (Same Persistent Agent Session)";
    $("bench-title").textContent = lt ? "LiteRT-LM KV Prefix Cache TTFT" : "Persistent Session TTFT Comparison";
    $("empty-config-pill").textContent = lt ? "LiteRTAgentConfig" : "LocalOpenAIAgentConfig";
    const pill = $("runtime-pill"); pill.classList.remove("pill-ready", "pill-busy", "pill-cached");
    if (mode === "busy" || mode === "resetting") {
      pill.classList.add("pill-busy"); $("runtime-label").textContent = mode === "resetting" ? (lt ? "Restarting local engine..." : "Resetting session...") : "Generating...";
    } else if (s && s.prefix_cache_warm) {
      pill.classList.add("pill-cached"); $("runtime-label").textContent = (lt ? "KV Prefix Cache Warm · Turn " : "Persistent Session · Turn ") + s.turn_count;
    } else { pill.classList.add("pill-ready"); $("runtime-label").textContent = "Ready · Cold Session"; }
    $("sdk-config-code").textContent = sdkConfigSnippet(s);
    const pills = $("sdk-posture-pills"); pills.replaceChildren();
    [lt ? "LiteRT backend: " + ((s && s.backend) || "gpu") : "Provider: local-openai", lt ? "Vision: " + ((s && s.vision_backend) || "auto") : "Preset: .lightweight()", "Tools: " + ((s && typeof s.tools_count === "number") ? s.tools_count : 0), String((s && s.policy_mode) || "policy.deny_all()"), 'Preview: sandbox=""'].forEach((l) => pills.appendChild(el("span", "pill", l)));
    const n = (s && s.turn_count) || 0, tw = n === 1 ? "turn" : "turns";
    $("sdk-session-pill").textContent = n === 0 ? "Cold Session · 0 turns" : (s && s.prefix_cache_warm ? (lt ? "Persistent Agent · KV Cache Warm (" : "Persistent Agent (") + n + " " + tw + ")" : "Persistent Agent · Cold Prefill Next (" + n + " " + tw + ")");
  }

  function updateBenchmark(t1, tN, turns, pct, factor, wasWarm) {
    const strip = $("benchmark-strip");
    if (typeof t1 !== "number" || turns < 1) { strip.classList.add("hidden"); return; }
    strip.classList.remove("hidden");
    const lt = isLT(status), badge = $("bench-badge"); $("bench-cold-val").textContent = fmtS(t1);
    if (turns < 2 || typeof tN !== "number") {
      $("bench-cold-bar").max = $("bench-cold-bar").value = 100; $("bench-warm-bar").max = 100; $("bench-warm-bar").value = 0;
      $("bench-warm-label").textContent = lt ? "Turn 2 · KV Cached" : "Turn 2 · Reused"; $("bench-warm-val").textContent = "pending";
      badge.textContent = "Send Turn 2 to compare"; badge.classList.add("bench-badge-wait"); return;
    }
    const c = Math.max(1, Math.round(t1 * 1000)), w = Math.max(1, Math.round(tN * 1000)), m = Math.max(c, w, 1);
    $("bench-cold-bar").max = $("bench-warm-bar").max = m; $("bench-cold-bar").value = c; $("bench-warm-bar").value = w;
    const warmMode = wasWarm === false ? " · Cold Prefill" : (lt ? " · KV Cached" : " · Reused");
    $("bench-warm-label").textContent = "Turn " + turns + warmMode; $("bench-warm-val").textContent = fmtS(tN);
    if (typeof pct !== "number" && t1 > 0) { pct = Math.round((1 - tN / t1) * 1000) / 10; factor = tN > 0 ? Math.round((t1 / tN) * 10) / 10 : null; }
    if (typeof pct === "number" && pct > 0) { badge.textContent = pct + "% faster" + (typeof factor === "number" && factor >= 1.2 ? " · " + factor + "×" : ""); badge.classList.remove("bench-badge-wait"); }
    else { const d = tN - t1; badge.textContent = (d >= 0 ? "+" : "") + d.toFixed(2) + "s vs Turn 1"; badge.classList.add("bench-badge-wait"); }
  }

  function renderInitialSdkLog() {
    const log = $("sdk-call-log"); log.replaceChildren();
    const e = el("div", "sdk-entry");
    e.append(el("div", "sdk-entry-meta", "Session Ready (Persistent Context Manager)"), el("pre", "sdk-code", "async with Agent(config) as agent:\n    # Turn 1: pass [prompt, from_bytes(image_bytes, mime_type)]\n" + (isLT(status) ? "    # Turn 2+: reuse `agent` so LiteRT-LM KV prefix cache stays warm" : "    # Turn 2+: reuse the same persistent `agent` session")));
    log.appendChild(e);
  }
  function appendSdkLog(info) {
    const log = $("sdk-call-log"); if (log.children.length === 1 && !log.firstElementChild.getAttribute("data-turn")) log.replaceChildren();
    const e = el("div", "sdk-entry" + (info.warm ? " sdk-entry-warm" : "")); e.setAttribute("data-turn", String(info.turnIndex || "reset"));
    const m = el("div", "sdk-entry-meta"); m.append(el("span", "", info.title), el("span", "sdk-entry-stat", info.stat));
    e.append(m, el("pre", "sdk-code", info.snippet)); log.appendChild(e);
  }
  const setBusy = (b) => { busy = b; ["send-btn", "reset-btn", "attach-btn", "clear-attach-btn"].forEach((id) => { $(id).disabled = b; }); document.querySelectorAll(".starter-btn, .chip-btn").forEach((n) => { n.disabled = b; }); };
  const setAttach = (base64, mimeType, filename, dataUrl) => { attached = { base64, mimeType, filename, dataUrl }; $("attach-thumb").setAttribute("src", dataUrl); $("attach-name").textContent = filename + " (" + mimeType + ")"; $("attach-preview").classList.remove("hidden"); };
  const clearAttach = () => { attached = null; $("attach-thumb").removeAttribute("src"); $("attach-name").textContent = ""; $("attach-preview").classList.add("hidden"); $("file-input").value = ""; };
  const applyTab = () => {
    ["empty-canvas", "preview-frame", "code-panel", "sdk-panel"].forEach((id) => $(id).classList.add("hidden"));
    if (view === "sdk") $("sdk-panel").classList.remove("hidden");
    else if (view === "code") $(latestHtml || $("code-view").textContent ? "code-panel" : "empty-canvas").classList.remove("hidden");
    else $(latestHtml && latestUrl ? "preview-frame" : "empty-canvas").classList.remove("hidden");
  };
  const setView = (v) => { view = v; ["preview", "code", "sdk"].forEach((k) => $("tab-" + k).classList.toggle("active", k === v)); applyTab(); };
  const renderCanvas = (html, url) => {
    latestHtml = html || ""; latestUrl = url || ""; $("code-view").textContent = latestHtml;
    $("copy-btn").disabled = !latestHtml; $("download-btn").disabled = !(latestHtml && latestUrl);
    if (!latestHtml) $("preview-frame").removeAttribute("src"); else if (latestUrl) $("preview-frame").setAttribute("src", latestUrl);
    applyTab();
  };
  const extractParts = (raw) => {
    const closeRe = /\r?\n[ \t]*```[ \t]*(?=\r?\n|$)/;
    const htmlHint = /<(?:!doctype\s+html|html|head|body|style|main|section|div|h1)\b/i;
    const m = raw.match(/```html[ \t]*\r?\n/i);
    if (m) {
      const b = raw.slice(m.index + m[0].length), cm = b.match(closeRe);
      return { prose: raw.slice(0, m.index).trim(), html: cm ? b.slice(0, cm.index) : b };
    }
    const gRe = /```[ \t]*\r?\n/g;
    let gm;
    while ((gm = gRe.exec(raw)) !== null) {
      const b = raw.slice(gm.index + gm[0].length), cm = b.match(closeRe), body = cm ? b.slice(0, cm.index) : b;
      if (htmlHint.test(body)) return { prose: raw.slice(0, gm.index).trim(), html: body };
      if (cm) gRe.lastIndex = gm.index + gm[0].length + cm.index + cm[0].length;
    }
    const d = raw.match(/<!doctype\s+html\b|<html\b/i);
    return d ? { prose: raw.slice(0, d.index).trim(), html: raw.slice(d.index) } : { prose: raw.trim(), html: "" };
  };
  function buildStarterPng(kind) {
    const c = document.createElement("canvas"); c.width = 760; c.height = 360; const ctx = c.getContext("2d"); if (!ctx) return null;
    const rr = (x, y, w, h, r, col, st) => {
      ctx.beginPath(); ctx.moveTo(x + r, y); ctx.lineTo(x + w - r, y); ctx.quadraticCurveTo(x + w, y, x + w, y + r); ctx.lineTo(x + w, y + h - r); ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h); ctx.lineTo(x + r, y + h); ctx.quadraticCurveTo(x, y + h, x, y + h - r); ctx.lineTo(x, y + r); ctx.quadraticCurveTo(x, y, x + r, y); ctx.closePath();
      if (st) { ctx.strokeStyle = col; ctx.lineWidth = 2; ctx.stroke(); } else { ctx.fillStyle = col; ctx.fill(); }
    };
    const txt = (t, x, y, f, col) => { ctx.font = f; ctx.fillStyle = col; ctx.fillText(t, x, y); };
    ctx.fillStyle = "#060911"; ctx.fillRect(0, 0, 760, 360);
    if (kind === "brand") {
      const g = ctx.createLinearGradient(0, 0, 760, 360); g.addColorStop(0, "#0b132b"); g.addColorStop(1, "#081c2e");
      ctx.fillStyle = g; ctx.fillRect(0, 0, 760, 360); rr(22, 22, 716, 316, 18, "rgba(56,189,248,.35)", true);
      rr(56, 66, 188, 32, 16, "#3279f9"); txt("LOCAL MULTIMODAL", 76, 87, "700 13px sans-serif", "#fff");
      txt("Antigravity × LiteRT-LM", 56, 162, "700 44px sans-serif", "#f8fafc"); txt("Gemma 4 Vision + Automatic KV Prefix Caching", 56, 206, "500 22px sans-serif", "#93c5fd");
      rr(56, 248, 214, 44, 10, "#34d399"); txt("100% On-Device", 94, 276, "700 16px sans-serif", "#042f2e");
      rr(286, 248, 214, 44, 10, "rgba(148,163,184,.35)", true); txt("Zero Cloud Keys", 322, 275, "600 15px monospace", "#cbd5e1");
    } else if (kind === "dashboard") {
      rr(18, 18, 152, 324, 12, "#0d1321"); rr(34, 38, 120, 26, 7, "#3279f9"); rr(188, 18, 554, 52, 12, "#141d31");
      txt("On-Device Inference & KV Cache Telemetry", 208, 50, "700 16px sans-serif", "#e2e8f0");
      [["#3279f9","2.10s","COLD TTFT"],["#38bdf8","0.08s","CACHED TTFT"],["#34d399","96%","SPEEDUP"]].forEach(([col, v, l], i) => { rr(188 + i * 189, 86, 176, 100, 12, "#111829"); rr(204 + i * 189, 102, 74, 10, 5, col); txt(v, 204 + i * 189, 148, "700 26px sans-serif", "#f8fafc"); txt(l, 204 + i * 189, 172, "600 11px monospace", "#94a3b8"); });
      rr(188, 202, 554, 140, 12, "#111829"); txt("RECENT LOCAL AGENT TURNS", 208, 232, "600 13px monospace", "#7dd3fc");
      [[514,"rgba(56,189,248,.22)",250],[340,"rgba(52,211,153,.22)",284],[420,"rgba(50,121,249,.22)",314]].forEach(([w, col, y]) => rr(208, y, w, 20, 6, col));
    } else {
      ctx.fillStyle = "#0f172a"; ctx.fillRect(0, 0, 760, 360); rr(130, 32, 500, 296, 18, "#111a2e"); rr(130, 32, 500, 296, 18, "#38bdf8", true);
      rr(168, 60, 168, 28, 14, "rgba(56,189,248,.18)"); txt("RELEASE HIGHLIGHT", 186, 78, "700 12px monospace", "#7dd3fc");
      txt("Vision + Prefix Cache", 168, 134, "700 32px sans-serif", "#f8fafc"); txt("Inspect screenshots locally with Gemma 4 and", 168, 176, "400 17px sans-serif", "#94a3b8");
      txt("iterate without re-prefilling conversation context.", 168, 202, "400 17px sans-serif", "#94a3b8");
      rr(168, 240, 186, 44, 10, "#3279f9"); txt("Get Started", 214, 268, "700 16px sans-serif", "#fff");
    }
    const dataUrl = c.toDataURL("image/png"); return { base64: dataUrl.split(",")[1] || "", mimeType: "image/png", dataUrl };
  }
  const inferImageMime = (name) => {
    const ext = String(name || "").toLowerCase().match(/\.[^.]+$/);
    return ext ? ({ ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg" }[ext[0]] || "") : "";
  };
  function handleFile(file) {
    clearBanner(); if (!file) return;
    const reject = (msg) => { $("file-input").value = ""; showBanner(msg, false); };
    const mime = (file.type || "").trim().toLowerCase() || inferImageMime(file.name);
    if (!["image/png", "image/jpeg"].includes(mime)) { reject("Unsupported file format. Please choose a PNG or JPEG image."); return; }
    if (file.size > 6 * 1024 * 1024) { reject("Image is larger than the 6 MB upload limit."); return; }
    const r = new FileReader();
    r.onload = () => { const u = String(r.result || ""), p = u.split(","); if (p.length !== 2) { reject("Failed to read image data."); return; } setAttach(p[1], mime, file.name || ("pasted_image." + (mime.split("/")[1] || "png")), u); };
    r.onerror = () => reject("Could not read the selected image file.");
    r.readAsDataURL(file);
  }
  function createCard(promptText, imgUrl) {
    const card = el("div", "turn-card"), bubble = el("div", "user-bubble");
    if (imgUrl) { const img = el("img", "bubble-thumb"); img.setAttribute("src", imgUrl); img.setAttribute("alt", "Uploaded turn image"); bubble.appendChild(img); }
    bubble.appendChild(el("div", "", promptText));
    const tel = el("div", "telemetry"), row = el("div", "tel-row"), tag = el("span", "tel-tag", "Starting local turn..."), stat = el("span", "tel-stat", "Prefilling 0.0s");
    row.append(tag, stat); const prog = el("progress", "tel-progress"); prog.max = 100; prog.value = 15;
    const foot = el("div", "tel-foot"), detail = el("div", "tel-detail", "Dispatching to persistent local Agent session..."), insp = el("button", "btn-link", "Inspect SDK");
    insp.type = "button"; insp.addEventListener("click", () => setView("sdk")); foot.append(detail, insp); tel.append(row, prog, foot);
    const tBox = el("details", "thought-box hidden"); tBox.open = true;
    const tSum = el("summary", "", "Model Reasoning"), tBody = el("pre", "thought-body"); tBox.append(tSum, tBody);
    const note = el("div", "assistant-note", "Waiting for first token..."); card.append(bubble, tel, tBox, note);
    $("thread").appendChild(card); $("sidebar-scroll").scrollTop = $("sidebar-scroll").scrollHeight;
    return { tel, tag, stat, prog, detail, tBox, tSum, tBody, note };
  }
  const populateFollowups = () => {
    const box = $("followup-chips"); box.replaceChildren();
    FOLLOWUPS.forEach((t) => { const b = el("button", "chip-btn", t); b.type = "button"; b.disabled = busy; b.addEventListener("click", () => { $("prompt-input").value = t; $("prompt-input").focus(); }); box.appendChild(b); });
    $("followup-panel").classList.remove("hidden");
  };
  function onEvent(e, ui, st, attach, promptText) {
    const lt = isLT(status), stopT = () => { if (st.tmr) { clearInterval(st.tmr); st.tmr = null; } };
    if (e.type === "status") {
      ui.tag.textContent = e.prefix_cache_warm ? "Turn " + e.turn_index + (lt ? " · KV Prefix Cache Warm" : " · Persistent Session") : "Turn " + e.turn_index + " · Cold Prefill" + (e.has_image ? " (Image + Prompt)" : "");
      if (e.prefix_cache_warm) ui.tel.classList.add("telemetry-cached");
      st.hasImg = Boolean(e.has_image); st.mime = e.image_mime || (attach ? attach.mimeType : ""); st.bytes = e.image_bytes || 0;
    } else if (e.type === "thought") {
      stopT(); st.thought += e.text || ""; ui.stat.textContent = "TTFT " + fmtS(Number(e.ttft_s)); ui.prog.value = 45;
      ui.tBox.classList.remove("hidden"); ui.tSum.textContent = "Model Reasoning · " + st.thought.length + " chars"; ui.tBody.textContent = st.thought; ui.note.textContent = "Reasoning before writing HTML...";
    } else if (e.type === "delta") {
      stopT(); if (!ui.tBox.classList.contains("hidden")) ui.tBox.open = false;
      st.text += e.text || ""; ui.stat.textContent = "TTFT " + fmtS(Number(e.ttft_s)); ui.prog.value = 72;
      const p = extractParts(st.text);
      if (p.html) { $("code-view").textContent = p.html; if (view === "code") applyTab(); const l = "Streaming HTML... (" + p.html.length + " chars)"; ui.note.textContent = p.prose ? p.prose + "\n" + l : l; }
      else if (p.prose) ui.note.textContent = p.prose.length > 360 ? p.prose.slice(0, 360) + "..." : p.prose;
    } else if (e.type === "done") {
      st.terminal = true;
      stopT(); if (!ui.tBox.classList.contains("hidden")) ui.tBox.open = false; ui.prog.value = 100;
      const ttftS = fmtS(Number(e.ttft_s)), totS = fmtS(Number(e.total_s));
      const stat = "TTFT " + ttftS + (typeof e.speedup_pct === "number" && e.speedup_pct > 0 ? " · " + e.speedup_pct + "% faster" : "");
      ui.stat.textContent = stat;
      const d = ["Total turn: " + totS, e.prefix_cache_warm ? (lt ? "LiteRT-LM KV prefix cache reused" : "Persistent Agent session reused") : "Initial session prefill"];
      if (e.thought_chars > 0) d.push("Thought: " + e.thought_chars + " chars");
      if (e.usage) { const u = ["prompt: " + e.usage.prompt_tokens]; if (e.usage.cached_tokens > 0) u.push("cached: " + e.usage.cached_tokens); u.push("output: " + e.usage.output_tokens); d.push("Tokens — " + u.join(", ")); }
      ui.detail.textContent = d.join(" · "); ui.note.textContent = e.summary || "Updated preview.";
      if (e.html) renderCanvas(e.html, e.preview_url || "");
      else { $("code-view").textContent = latestHtml; applyTab(); }
      status = Object.assign({}, status, { turn_count: e.turn_index, prefix_cache_warm: true, first_turn_ttft_s: e.first_turn_ttft_s, last_turn_ttft_s: e.ttft_s, speedup_pct: e.speedup_pct, speedup_factor: e.speedup_factor });
      updateBenchmark(e.first_turn_ttft_s, e.ttft_s, e.turn_index, e.speedup_pct, e.speedup_factor, Boolean(e.prefix_cache_warm)); populateFollowups(); updateHeader(status, "ready");
      const pv = promptText.length > 76 ? promptText.slice(0, 76) + "..." : promptText;
      appendSdkLog({
        turnIndex: e.turn_index, warm: Boolean(e.prefix_cache_warm), stat: stat + " · total " + totS,
        title: "Turn " + e.turn_index + (e.prefix_cache_warm ? " · Persistent Session Reuse" : (st.hasImg ? " · Cold Multimodal Prefill" : " · Cold Text Prefill")),
        snippet: [e.prefix_cache_warm ? (lt ? "# Same persistent Agent session — LiteRT-LM KV prefix cache reused" : "# Same persistent Agent session reused") : "# Cold prefill on persistent Agent session",
          ...(st.hasImg ? ['media = from_bytes(raw_bytes, "' + st.mime + '")  # ' + st.bytes + " bytes", "response = await agent.chat([" + JSON.stringify(pv) + ", media])"] : ["response = await agent.chat(" + JSON.stringify(pv) + ")"]),
          "async for chunk in response.chunks:  # streams types.Thought + types.Text"].join("\n")
      });
    } else if (e.type === "error") {
      st.terminal = true;
      stopT(); status = Object.assign({}, status, { prefix_cache_warm: false });
      $("code-view").textContent = latestHtml; applyTab();
      ui.tag.textContent = "Generation error"; ui.stat.textContent = "Error"; ui.note.textContent = String(e.error || "Unknown error."); showBanner(String(e.error || "Unknown error."), false);
    }
    $("sidebar-scroll").scrollTop = $("sidebar-scroll").scrollHeight;
  }
  async function sendTurn() {
    if (busy) return; clearBanner(); const promptText = $("prompt-input").value.trim();
    if (!promptText) { showBanner("Enter a prompt before generating.", false); return; }
    const attach = attached; $("starters-panel").classList.add("hidden");
    const ui = createCard(promptText, attach ? attach.dataUrl : null);
    const payload = { prompt: promptText, image_base64: attach ? attach.base64 : "", mime_type: attach ? attach.mimeType : "", filename: attach ? attach.filename : "" };
    $("prompt-input").value = ""; clearAttach(); setBusy(true); updateHeader(status, "busy");
    const t0 = performance.now(), st = { text: "", thought: "", terminal: false, hasImg: Boolean(attach), mime: attach ? attach.mimeType : "", bytes: 0, tmr: setInterval(() => { ui.stat.textContent = "Prefilling " + ((performance.now() - t0) / 1000).toFixed(1) + "s"; }, 100) };
    const onLine = (raw) => {
      const l = raw.trim(); if (!l.startsWith("data:")) return;
      let evt; try { evt = JSON.parse(l.slice(5).trim()); } catch (_e) { return; }
      onEvent(evt, ui, st, attach, promptText);
    };
    try {
      const res = await fetch("/api/chat", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf }, body: JSON.stringify(payload) });
      if (!res.ok) { let msg = "Request failed (" + res.status + ")."; try { const j = await res.json(); if (j && j.error) msg = String(j.error); } catch (_e) {} ui.tag.textContent = "Turn failed"; ui.stat.textContent = "Error"; ui.note.textContent = msg; showBanner(msg, false); return; }
      const rdr = res.body.getReader(), dec = new TextDecoder(); let buf = "";
      while (true) {
        const r = await rdr.read();
        if (r.done) { buf += dec.decode(); if (buf.trim()) buf.split("\n").forEach(onLine); break; }
        buf += dec.decode(r.value, { stream: true }); const lines = buf.split("\n"); buf = lines.pop() || ""; lines.forEach(onLine);
      }
      if (!st.terminal) {
        status = Object.assign({}, status, { prefix_cache_warm: false });
        $("code-view").textContent = latestHtml; applyTab();
        ui.tag.textContent = "Stream interrupted"; ui.stat.textContent = "Error";
        ui.note.textContent = "The local generation stream closed unexpectedly.";
        showBanner("The local generation stream closed unexpectedly before completing.", false);
      }
    } catch (_err) {
      status = Object.assign({}, status, { prefix_cache_warm: false });
      $("code-view").textContent = latestHtml; applyTab();
      ui.tag.textContent = "Connection error"; ui.stat.textContent = "Error"; ui.note.textContent = "Lost connection to the local Vision Studio server."; showBanner("Lost connection to the local Vision Studio server.", false);
    } finally {
      if (st.tmr) clearInterval(st.tmr); setBusy(false);
      if ($("runtime-pill").classList.contains("pill-busy")) updateHeader(status, "ready");
      $("sidebar-scroll").scrollTop = $("sidebar-scroll").scrollHeight;
    }
  }
  async function resetSession() {
    if (busy) return; clearBanner(); setBusy(true); updateHeader(status, "resetting");
    try {
      const res = await fetch("/api/reset", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf }, body: "{}" });
      if (!res.ok) { let m = "Failed to reset session."; try { const j = await res.json(); if (j && j.error) m = String(j.error); } catch (_e) {} showBanner(m, false); return; }
      status = Object.assign({}, await res.json());
      $("thread").replaceChildren(); $("starters-panel").classList.remove("hidden"); $("followup-panel").classList.add("hidden"); $("benchmark-strip").classList.add("hidden");
      renderCanvas("", ""); clearAttach(); updateHeader(status, "ready"); renderInitialSdkLog();
      appendSdkLog({ turnIndex: 0, warm: false, title: "Reset Session · Cold Prefill Restored", stat: isLT(status) ? "KV cache cleared" : "New session started", snippet: "# Exit previous Agent context and open a fresh session:\nasync with Agent(config) as agent:\n    ..." });
      showBanner("Session reset. Next turn will run a fresh cold prefill.", true);
    } catch (_err) { showBanner("Unable to reach the local server to reset the session.", false); }
    finally { setBusy(false); if ($("runtime-pill").classList.contains("pill-busy")) updateHeader(status, "ready"); }
  }
  const flashCopied = () => { $("copy-btn").textContent = "Copied!"; if (copyTmr) clearTimeout(copyTmr); copyTmr = setTimeout(() => { $("copy-btn").textContent = "Copy HTML"; copyTmr = null; }, 1800); };
  document.querySelectorAll("[data-starter]").forEach((btn) => {
    const k = btn.getAttribute("data-starter") || "brand", th = $("starter-thumb-" + k), png = buildStarterPng(k);
    if (th && png) th.setAttribute("src", png.dataUrl);
    btn.addEventListener("click", () => { if (busy) return; clearBanner(); const p = STARTERS[k] || STARTERS.brand; if (png) setAttach(png.base64, png.mimeType, p.file, png.dataUrl); $("prompt-input").value = p.prompt; $("prompt-input").focus(); });
  });
  document.querySelectorAll("[data-viewport]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-viewport]").forEach((o) => o.classList.remove("active")); btn.classList.add("active");
      const m = btn.getAttribute("data-viewport") || "desktop", f = $("preview-frame");
      f.classList.remove("viewport-tablet", "viewport-mobile");
      if (m === "tablet") f.classList.add("viewport-tablet"); else if (m === "mobile") f.classList.add("viewport-mobile");
      if (view !== "preview") setView("preview");
    });
  });
  $("attach-btn").addEventListener("click", () => $("file-input").click());
  $("clear-attach-btn").addEventListener("click", clearAttach);
  $("file-input").addEventListener("change", () => { if ($("file-input").files && $("file-input").files[0]) handleFile($("file-input").files[0]); });
  const cbox = $("composer-box");
  cbox.addEventListener("dragover", (e) => { e.preventDefault(); cbox.classList.add("dragover"); });
  cbox.addEventListener("dragleave", () => cbox.classList.remove("dragover"));
  cbox.addEventListener("drop", (e) => { e.preventDefault(); cbox.classList.remove("dragover"); if (busy) return; if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) handleFile(e.dataTransfer.files[0]); });
  document.addEventListener("paste", (e) => {
    if (busy || !e.clipboardData || !e.clipboardData.items) return;
    for (const item of e.clipboardData.items) { if (item.kind === "file") { const f = item.getAsFile(); if (f && ((item.type && item.type.startsWith("image/")) || (!item.type && inferImageMime(f.name)))) { e.preventDefault(); handleFile(f); return; } } }
  });
  $("prompt-input").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); sendTurn(); } });
  $("send-btn").addEventListener("click", sendTurn); $("reset-btn").addEventListener("click", resetSession);
  $("tab-preview").addEventListener("click", () => setView("preview")); $("tab-code").addEventListener("click", () => setView("code")); $("tab-sdk").addEventListener("click", () => setView("sdk"));
  $("copy-btn").addEventListener("click", async () => {
    if (!latestHtml) return;
    try { if (navigator.clipboard && navigator.clipboard.writeText) { await navigator.clipboard.writeText(latestHtml); flashCopied(); return; } } catch (_e) {}
    const a = el("textarea", "offscreen-copy"); a.value = latestHtml; document.body.appendChild(a); a.select();
    let ok = false; try { ok = document.execCommand("copy"); } catch (_e) { ok = false; }
    document.body.removeChild(a); if (ok) flashCopied(); else showBanner("Clipboard access was blocked by the browser.", false);
  });
  $("download-btn").addEventListener("click", async () => {
    if (!latestUrl) return;
    try {
      const res = await fetch(latestUrl + "?download=1", { credentials: "same-origin" });
      if (!res.ok) { showBanner("Preview expired or unavailable for download.", false); return; }
      const u = URL.createObjectURL(await res.blob());
      const a = el("a"); a.setAttribute("href", u); a.setAttribute("download", "vision_studio_output.html");
      document.body.appendChild(a); a.click(); document.body.removeChild(a); setTimeout(() => URL.revokeObjectURL(u), 1000);
    } catch (_err) { showBanner("Unable to download generated HTML.", false); }
  });
  renderInitialSdkLog(); updateHeader(status, "ready");
  if (status.turn_count >= 1) {
    updateBenchmark(status.first_turn_ttft_s, status.last_turn_ttft_s, status.turn_count, status.speedup_pct, status.speedup_factor, Boolean(status.prefix_cache_warm));
    populateFollowups();
    const stateDesc = status.prefix_cache_warm ? (isLT(status) ? "warm LiteRT-LM" : "persistent local") : "cold local";
    showBanner("Reconnected to " + stateDesc + " session (Turn " + status.turn_count + "). Click Reset Session for a fresh cold prefill.", true);
  }
})();
</script>
</body>
</html>
"""
# pylint: enable=line-too-long


# =============================================================================
# 6. CLI Entrypoints
# =============================================================================


async def run_one_shot_cli(
    config: LiteRTAgentConfig | LocalOpenAIAgentConfig,
    *,
    image_path: str,
    prompt: str,
    agent_factory: Callable[[Any], Any] = Agent,
    clock: Callable[[], float] = time.perf_counter,
) -> None:
  """Runs a single multimodal turn in the terminal via `Image.from_file()`."""
  resolved = os.path.abspath(os.path.expanduser(image_path))

  def _fail_image(reason: str, cause: BaseException | None = None) -> NoReturn:
    print(f"Error loading image '{resolved}': {reason}", file=sys.stderr)
    if cause is not None:
      raise SystemExit(2) from cause
    raise SystemExit(2)

  try:
    st = os.stat(resolved)
  except OSError as err:
    _fail_image(str(err), err)
  if not stat.S_ISREG(st.st_mode):
    _fail_image("Path is not a regular file.")
  if st.st_size > MAX_IMAGE_BYTES:
    _fail_image("Image exceeds the 6 MB size limit.")

  ext = pathlib.Path(resolved).suffix.lower()
  expected_mime = _IMAGE_EXT_MIMES.get(ext)
  if expected_mime is None:
    _fail_image(
        f"Unsupported image file extension '{ext or '(none)'}'. "
        "Only PNG and JPEG images (.png, .jpg, .jpeg) are supported."
    )
  if st.st_size == 0:
    _fail_image("Image file is empty.")

  try:
    with open(resolved, "rb") as image_file:
      header = image_file.read(12)
  except OSError as err:
    _fail_image(str(err), err)

  detected = detect_image_mime_from_magic_bytes(header)
  if detected is None:
    _fail_image("Image content does not match a valid PNG or JPEG header.")
  if detected != expected_mime:
    _fail_image(
        f"Image content header ({detected}) does not match file extension "
        f"MIME type ('{expected_mime}')."
    )

  try:
    media = types.Image.from_file(resolved)
  except (
      FileNotFoundError,
      IsADirectoryError,
      PermissionError,
      ValueError,
      OSError,
  ) as err:
    _fail_image(str(err), err)
  if (
      media.mime_type != expected_mime
      or len(media.data) > MAX_IMAGE_BYTES
      or detect_image_mime_from_magic_bytes(media.data[:12]) != expected_mime
  ):
    _fail_image("Image changed or did not match validated PNG/JPEG metadata.")

  effective_prompt = (
      prompt.strip()
      or "Build a clean, self-contained HTML page inspired by this image."
  )
  print(f"Image:  {resolved}\nPrompt: {effective_prompt}\n")

  start_time, ttft_s, in_thought = clock(), None, False
  with tempfile.TemporaryDirectory(prefix="vision_studio_cli_") as tmp_dir:
    cfg = (
        config.model_copy(update={"save_dir": tmp_dir})
        if config.save_dir is None
        else config
    )
    try:
      async with agent_factory(cfg) as agent:
        response: types.ChatResponse = await agent.chat(
            [effective_prompt, media]
        )
        async for chunk in response.chunks:
          if isinstance(chunk, types.Thought) and chunk.text:
            ttft_s = clock() - start_time if ttft_s is None else ttft_s
            if not in_thought:
              sys.stderr.write("[Reasoning...] ")
              sys.stderr.flush()
              in_thought = True
          elif isinstance(chunk, types.Text) and chunk.text:
            ttft_s = clock() - start_time if ttft_s is None else ttft_s
            if in_thought:
              sys.stderr.write("done.\n")
              sys.stderr.flush()
              in_thought = False
            sys.stdout.write(chunk.text)
            sys.stdout.flush()
        if in_thought:
          sys.stderr.write("done.\n")
          sys.stderr.flush()
        total_s = clock() - start_time
        effective_ttft = ttft_s if ttft_s is not None else total_s
        print(f"\n\n[Done] TTFT: {effective_ttft:.2f}s · Total: {total_s:.2f}s")
    except (
        RuntimeError,
        types.AntigravityConnectionError,
        types.AntigravityValidationError,
    ) as err:
      print(f"Error starting local agent session: {err}", file=sys.stderr)
      raise SystemExit(1) from err


async def run_studio_server(
    config: LiteRTAgentConfig | LocalOpenAIAgentConfig,
    *,
    provider: str,
    model_label: str,
    port: int,
    open_browser: bool,
) -> None:
  """Binds the loopback server first, then starts the persistent session."""
  loop = asyncio.get_running_loop()
  session = VisionStudioSession(
      config, provider=provider, model_label=model_label
  )
  try:
    server = VisionStudioHTTPServer(port, session, loop)
  except OSError as err:
    print(
        f"Error: Could not bind {LOOPBACK_HOST}:{port} ({err}). "
        "Try another port such as --port 8766 or --port 0.",
        file=sys.stderr,
    )
    raise SystemExit(1) from err

  server_started = False
  try:
    if provider == "litert":
      print(
          "Starting persistent LiteRT-LM session... (first GPU launch "
          "compiles shaders and may take 1-2 min)"
      )
    else:
      print("Starting persistent local OpenAI-compatible agent session...")
    try:
      await session.start()
    except (
        RuntimeError,
        types.AntigravityConnectionError,
        types.AntigravityValidationError,
    ) as err:
      print(f"Error starting local agent session: {err}", file=sys.stderr)
      raise SystemExit(1) from err

    threading.Thread(
        target=server.serve_forever, name="vision-studio-http", daemon=True
    ).start()
    server_started = True

    url = f"http://{LOOPBACK_HOST}:{server.bound_port}/"
    title = (
        "Antigravity Vision Studio (100% On-Device · LiteRT-LM)"
        if provider == "litert"
        else "Antigravity Vision Studio (Local OpenAI-Compatible Server)"
    )
    print(
        f"{'=' * 64}\n{title}\n{'=' * 64}\n"
        f"  URL:      {url}\n"
        f"  Provider: {provider}\n"
        f"  Model:    {model_label}\n"
        f"  Press Ctrl+C to stop.\n{'=' * 64}"
    )
    if open_browser:
      webbrowser.open(url)
    await asyncio.Event().wait()
  except (KeyboardInterrupt, asyncio.CancelledError):
    print("\nShutting down Antigravity Vision Studio...")
  finally:
    await session.cancel_active_turn()
    if server_started:
      await loop.run_in_executor(None, server.shutdown)
    server.server_close()
    await session.close()


async def async_main(args: argparse.Namespace) -> None:
  """Dispatches dry-run, one-shot CLI mode, or the local Vision Studio app."""
  config, model_label = build_agent_config(args)
  if config is None:
    raise SystemExit(1)
  if args.dry_run:
    print(
        "[Dry Run] Vision Studio configuration validated:\n"
        f"  Config type:      {type(config).__name__}\n"
        f"  Provider:         {args.provider}\n"
        f"  Model:            {model_label}\n"
        f"  Enabled tools:    {config.capabilities.enabled_tools}\n"
        f"  Agent behavior:   {config.capabilities.agent_behavior}\n"
        f"  Policies:         {[p.name or p.tool for p in config.policies]}\n"
        f"  Compaction:       {config.compaction_config}"
    )
    if isinstance(config, LiteRTAgentConfig):
      vb = config.vision_backend.value if config.vision_backend else "auto"
      print(f"  Backend:          {config.backend.value}")
      print(f"  Vision backend:   {vb}")
      if config.cache_dir:
        print(f"  Cache dir:        {config.cache_dir}")
    return
  if isinstance(config, LocalOpenAIAgentConfig):
    reach_err = _check_local_openai_reachable(args.base_url)
    if reach_err is not None:
      print(f"Error: {reach_err}", file=sys.stderr)
      raise SystemExit(1)
  if args.image:
    await run_one_shot_cli(config, image_path=args.image, prompt=args.prompt)
    return
  await run_studio_server(
      config,
      provider=args.provider,
      model_label=model_label,
      port=args.port,
      open_browser=not args.no_open,
  )


def main(argv: Sequence[str] | None = None) -> None:
  """CLI entry point for Local Vision Studio."""
  logging.basicConfig(
      level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
  )
  try:
    asyncio.run(async_main(parse_args(argv)))
  except KeyboardInterrupt:
    pass


if __name__ == "__main__":
  main()
