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

"""Hermetic unit and HTTP security tests for local_vision_studio."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncIterator, Mapping
import contextlib
import http
import http.client
import io
import json
import dataclasses
import os
import pathlib
import re
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

_APP_DIR = str(pathlib.Path(__file__).resolve().parent.parent)
if _APP_DIR not in sys.path:
  sys.path.insert(0, _APP_DIR)

from google.antigravity import LiteRTAgentConfig
from google.antigravity import LocalOpenAIAgentConfig
from google.antigravity import types
import local_vision_studio


@dataclasses.dataclass(frozen=True)
class _TempPath:
  full_path: str


class _UnittestCompatMixin(unittest.TestCase):
  """Minimal stdlib unittest helpers so tests run without extra dependencies."""

  def assertEmpty(self, container):
    self.assertEqual(len(container), 0)

  def assertLen(self, container, expected_len: int):
    self.assertEqual(len(container), expected_len)

  def assertStartsWith(self, actual: str, expected_prefix: str):
    self.assertTrue(
        actual.startswith(expected_prefix),
        f"{actual!r} does not start with {expected_prefix!r}",
    )

  def create_tempdir(self) -> _TempPath:
    tmp = tempfile.TemporaryDirectory(prefix="vision_studio_test_")
    self.addCleanup(tmp.cleanup)
    return _TempPath(full_path=tmp.name)

  def create_tempfile(
      self, *, file_path: str, content: str | bytes = ""
  ) -> _TempPath:
    tmp_dir = self.create_tempdir().full_path
    full = os.path.join(tmp_dir, file_path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    mode = "wb" if isinstance(content, bytes) else "w"
    kwargs = {} if isinstance(content, bytes) else {"encoding": "utf-8"}
    with open(full, mode, **kwargs) as f:
      f.write(content)
    return _TempPath(full_path=full)


def _named_cases(*cases: dict):
  """Expands named test cases using unittest.TestCase.subTest."""
  def _decorator(fn):
    def _wrapped(self):
      for case in cases:
        params = dict(case)
        name = params.pop("testcase_name")
        with self.subTest(name=name):
          fn(self, **params)
    _wrapped.__name__ = fn.__name__
    _wrapped.__doc__ = fn.__doc__
    return _wrapped
  return _decorator

# Minimal valid magic-byte payloads for supported (PNG/JPEG) and rejected
# (WebP/BMP) image format tests.
_VALID_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
_VALID_JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 16
_VALID_WEBP = b"RIFF\x14\x00\x00\x00WEBP" + b"\x00" * 8
_VALID_BMP = b"BM" + b"\x00" * 16


class _FakeClock:
  """Deterministic monotonic clock for zero-sleep TTFT/speedup tests."""

  def __init__(self, initial: float = 100.0):
    self._now = initial

  def __call__(self) -> float:
    return self._now

  def advance(self, seconds: float) -> None:
    self._now += seconds


class _FakeConversation:
  """In-memory fake matching SDK `Agent.conversation.cancel()`."""

  def __init__(self, cancel_release: asyncio.Event | None = None):
    self.cancel_calls = 0
    self._cancel_release = cancel_release

  async def cancel(self) -> None:
    self.cancel_calls += 1
    if self._cancel_release is not None:
      await self._cancel_release.wait()


class _FakeChatResponse:
  """In-memory fake mirroring real SDK `types.ChatResponse` semantics.

  Specifically mirrors SDK `types.ChatResponse` semantics: `CancelledError` marks
  `_is_done = True` so a subsequent `response.cancel()` is a no-op.
  """

  def __init__(
      self,
      chunks: list[types.StreamChunk],
      *,
      usage: types.UsageMetadata | None = None,
      clock: _FakeClock | None = None,
      ttft_step_s: float = 0.0,
      tail_step_s: float = 0.0,
      block_event: asyncio.Event | None = None,
      started_event: asyncio.Event | None = None,
  ):
    self._chunks = chunks
    self.usage_metadata = usage
    self._clock = clock
    self._ttft_step_s = ttft_step_s
    self._tail_step_s = tail_step_s
    self._block_event = block_event
    self._started_event = started_event
    self._is_done = False
    self.cancelled = False

  @property
  def chunks(self) -> AsyncIterator[types.StreamChunk]:
    async def _gen() -> AsyncIterator[types.StreamChunk]:
      try:
        for idx, chunk in enumerate(self._chunks):
          if idx == 0 and self._clock is not None and self._ttft_step_s > 0:
            self._clock.advance(self._ttft_step_s)
          if idx == 0 and self._started_event is not None:
            self._started_event.set()
          if idx == 1 and self._block_event is not None:
            await self._block_event.wait()
          yield chunk
        if self._clock is not None and self._tail_step_s > 0:
          self._clock.advance(self._tail_step_s)
      except (asyncio.CancelledError, Exception):
        self._is_done = True
        raise
      self._is_done = True

    return _gen()

  async def cancel(self) -> None:
    if not self._is_done:
      self.cancelled = True


class _FakeAgent:
  """In-memory fake Agent recording configs, prompts, and lifecycle state."""

  def __init__(
      self,
      config: LiteRTAgentConfig | LocalOpenAIAgentConfig,
      responses: list[_FakeChatResponse],
      received_prompts: list[types.Content],
      *,
      exit_error: Exception | None = None,
  ):
    self.config = config
    self._responses = responses
    self._received_prompts = received_prompts
    self._exit_error = exit_error
    self.conversation = _FakeConversation()
    self.entered = False
    self.exited = False

  async def __aenter__(self) -> _FakeAgent:
    self.entered = True
    return self

  async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
    del exc_type, exc_val, exc_tb
    self.exited = True
    if self._exit_error is not None:
      raise self._exit_error

  async def chat(self, prompt: types.Content) -> _FakeChatResponse:
    self._received_prompts.append(prompt)
    return self._responses.pop(0)


class LocalVisionStudioLogicTest(_UnittestCompatMixin):

  def test_build_agent_config_litert_dry_run_sets_least_privilege(self):
    args = local_vision_studio.parse_args([
        "--provider",
        "litert",
        "--model_path",
        "/nonexistent/gemma4-e2b/model.litertlm",
        "--vision_backend",
        "gpu",
        "--dry_run",
    ])
    config, label = local_vision_studio.build_agent_config(args)
    self.assertIsInstance(config, LiteRTAgentConfig)
    self.assertEqual("gemma4-e2b/model.litertlm", label)
    self.assertEmpty(config.capabilities.enabled_tools)
    self.assertFalse(config.capabilities.enable_subagents)
    self.assertEqual(
        types.AgentBehavior.MINIMAL, config.capabilities.agent_behavior
    )
    self.assertLen(config.policies, 1)
    vision_backend = config.vision_backend
    self.assertIsNotNone(vision_backend)
    self.assertEqual("gpu", vision_backend.value)

  def test_build_agent_config_litert_missing_model_returns_none(self):
    args = local_vision_studio.parse_args([
        "--provider",
        "litert",
        "--model_path",
        "/nonexistent/missing.litertlm",
    ])
    err_buf = io.StringIO()
    with contextlib.redirect_stderr(err_buf):
      config, label = local_vision_studio.build_agent_config(args)
    self.assertIsNone(config)
    self.assertEqual("missing.litertlm", label)
    self.assertIn("Model file not found", err_buf.getvalue())

  def test_build_agent_config_litert_rejects_non_vision_checkpoint(self):
    model_file = self.create_tempfile(file_path="model.litertlm", content="x")

    class _FakeModalities:
      def __init__(self, vision: bool):
        self.vision = vision

    class _FakeModelInfo:
      def __init__(self, path: str, *, vision: bool):
        self.path = path
        self.input_modalities = _FakeModalities(vision)

      def __enter__(self):
        return self

      def __exit__(self, *_exc):
        return False

    class _FakeLitertModule:
      def __init__(self, vision: bool):
        self._vision = vision

      def ModelInfo(self, path: str):  # pylint: disable=invalid-name
        return _FakeModelInfo(path, vision=self._vision)

    args = local_vision_studio.parse_args([
        "--provider",
        "litert",
        "--model_path",
        model_file.full_path,
    ])
    err_buf = io.StringIO()
    with mock.patch.dict(sys.modules, {"litert_lm": _FakeLitertModule(False)}):
      with contextlib.redirect_stderr(err_buf):
        config, label = local_vision_studio.build_agent_config(args)
    self.assertIsNone(config)
    self.assertTrue(label.endswith("/model.litertlm"), label)
    self.assertIn("does not advertise vision input support", err_buf.getvalue())
    self.assertIn("cache/huggingface/litert-community", err_buf.getvalue())

    with mock.patch.dict(sys.modules, {"litert_lm": _FakeLitertModule(True)}):
      config_ok, _ = local_vision_studio.build_agent_config(args)
    self.assertIsInstance(config_ok, LiteRTAgentConfig)

  def test_async_main_exits_nonzero_when_model_missing(self):
    args = local_vision_studio.parse_args([
        "--provider",
        "litert",
        "--model_path",
        "/nonexistent/missing.litertlm",
    ])
    err_buf = io.StringIO()
    with contextlib.redirect_stderr(err_buf):
      with self.assertRaises(SystemExit) as ctx:
        asyncio.run(local_vision_studio.async_main(args))
    self.assertEqual(1, ctx.exception.code)

  def test_async_main_exits_nonzero_when_local_openai_unreachable(self):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
      s.bind(("127.0.0.1", 0))
      unused_port = s.getsockname()[1]
    args = local_vision_studio.parse_args([
        "--provider",
        "local-openai",
        "--base_url",
        f"http://127.0.0.1:{unused_port}/v1",
    ])
    err_buf = io.StringIO()
    with contextlib.redirect_stderr(err_buf):
      with self.assertRaises(SystemExit) as ctx:
        asyncio.run(local_vision_studio.async_main(args))
    self.assertEqual(1, ctx.exception.code)
    self.assertIn("Could not reach local OpenAI-compatible server", err_buf.getvalue())

  def test_build_agent_config_litert_creates_cache_dir(self):
    model_file = self.create_tempfile(file_path="model.litertlm", content="x")
    cache_dir = os.path.join(self.create_tempdir().full_path, "litert_cache")
    args = local_vision_studio.parse_args([
        "--provider",
        "litert",
        "--model_path",
        model_file.full_path,
        "--cache_dir",
        cache_dir,
    ])
    config, _ = local_vision_studio.build_agent_config(args)
    self.assertIsInstance(config, LiteRTAgentConfig)
    self.assertTrue(os.path.isdir(cache_dir))
    self.assertIsNone(config.vision_backend)

  def test_build_agent_config_openai_applies_lightweight_and_denies_tools(self):
    args = local_vision_studio.parse_args([
        "--provider",
        "local-openai",
        "--model",
        "gemma4:e2b",
        "--base_url",
        "http://127.0.0.1:11434/v1",
    ])
    config, label = local_vision_studio.build_agent_config(args)
    self.assertIsInstance(config, LocalOpenAIAgentConfig)
    self.assertEqual("gemma4:e2b", label)
    self.assertEmpty(config.capabilities.enabled_tools)

  def test_status_snapshot_for_litert_and_openai_configs(self):
    default_litert_cfg = LiteRTAgentConfig(
        model_path=local_vision_studio.DEFAULT_GEMMA4_MODEL_PATH,
        cache_dir="/tmp/fake_cache",
        capabilities=types.CapabilitiesConfig(
            enabled_tools=types.BuiltinTools.none()
        ),
    )
    litert_session = local_vision_studio.VisionStudioSession(
        default_litert_cfg,
        provider="litert",
        model_label="gemma4-e2b/model.litertlm",
    )
    litert_snap = litert_session.status_snapshot
    self.assertEqual("gpu", litert_snap["backend"])
    self.assertEqual("auto", litert_snap["vision_backend"])
    self.assertEqual(
        "gemma4-e2b/model.litertlm", litert_snap["litert_store_rel"]
    )
    self.assertTrue(litert_snap["cache_dir_configured"])
    self.assertIsNone(litert_snap["endpoint_label"])

    custom_litert_cfg = LiteRTAgentConfig(
        model_path="/custom/path/my_model.litertlm",
        capabilities=types.CapabilitiesConfig(
            enabled_tools=types.BuiltinTools.none()
        ),
    )
    custom_snap = local_vision_studio.VisionStudioSession(
        custom_litert_cfg,
        provider="litert",
        model_label="my_model.litertlm",
    ).status_snapshot
    self.assertIsNone(custom_snap["litert_store_rel"])

    openai_cfg = LocalOpenAIAgentConfig(
        model="gemma-4-E2B-it",
        base_url="http://127.0.0.1:11434/v1",
        capabilities=types.CapabilitiesConfig(
            enabled_tools=types.BuiltinTools.none()
        ),
    ).lightweight()
    openai_snap = local_vision_studio.VisionStudioSession(
        openai_cfg,
        provider="local-openai",
        model_label="gemma-4-E2B-it",
    ).status_snapshot
    self.assertEqual("local-openai-http", openai_snap["backend"])
    self.assertIsNone(openai_snap["vision_backend"])
    self.assertEqual("http://127.0.0.1:11434/v1", openai_snap["endpoint_label"])

  @_named_cases(
      dict(
          testcase_name="png",
          raw_bytes=_VALID_PNG,
          mime_type="image/png",
          filename="sketch.png",
      ),
      dict(
          testcase_name="jpeg",
          raw_bytes=_VALID_JPEG,
          mime_type="image/jpeg",
          filename="photo.jpg",
      ),
  )
  def test_validate_uploaded_image_accepts_allowlisted_magic_bytes(
      self,
      raw_bytes: bytes,
      mime_type: str,
      filename: str,
  ):
    encoded = base64.b64encode(raw_bytes).decode("ascii")
    validated = local_vision_studio.validate_uploaded_image(
        encoded, mime_type, filename
    )
    self.assertEqual(raw_bytes, validated.data)
    self.assertEqual(mime_type, validated.mime_type)

  @_named_cases(
      dict(
          testcase_name="unsupported_svg_mime",
          payload=base64.b64encode(b"<svg></svg>").decode("ascii"),
          mime_type="image/svg+xml",
          filename="xss.svg",
          error_regex="Unsupported image type",
      ),
      dict(
          testcase_name="unsupported_webp_mime",
          payload=base64.b64encode(_VALID_WEBP).decode("ascii"),
          mime_type="image/webp",
          filename="banner.webp",
          error_regex="Only PNG and JPEG images are supported",
      ),
      dict(
          testcase_name="unsupported_bmp_mime",
          payload=base64.b64encode(_VALID_BMP).decode("ascii"),
          mime_type="image/bmp",
          filename="wireframe.bmp",
          error_regex="Only PNG and JPEG images are supported",
      ),
      dict(
          testcase_name="spoofed_webp_as_png",
          payload=base64.b64encode(_VALID_WEBP).decode("ascii"),
          mime_type="image/png",
          filename="banner.png",
          error_regex="does not match a valid PNG or JPEG",
      ),
      dict(
          testcase_name="spoofed_bmp_as_png",
          payload=base64.b64encode(_VALID_BMP).decode("ascii"),
          mime_type="image/png",
          filename="wireframe.png",
          error_regex="does not match a valid PNG or JPEG",
      ),
      dict(
          testcase_name="magic_byte_spoofing",
          payload=base64.b64encode(b"<html>not a png</html>").decode("ascii"),
          mime_type="image/png",
          filename="fake.png",
          error_regex="does not match a valid PNG or JPEG",
      ),
      dict(
          testcase_name="declared_mime_mismatch",
          payload=base64.b64encode(_VALID_JPEG).decode("ascii"),
          mime_type="image/png",
          filename="wrong.png",
          error_regex="does not match the declared MIME type",
      ),
      dict(
          testcase_name="extension_mime_mismatch",
          payload=base64.b64encode(_VALID_JPEG).decode("ascii"),
          mime_type="image/jpeg",
          filename="wrong_ext.png",
          error_regex="does not match declared MIME type",
          expected_status=http.HTTPStatus.BAD_REQUEST,
      ),
      dict(
          testcase_name="disallowed_extension",
          payload=base64.b64encode(_VALID_PNG).decode("ascii"),
          mime_type="image/png",
          filename="../../evil.html",
          error_regex="Unsupported image file extension",
      ),
      dict(
          testcase_name="invalid_base64",
          payload="not!valid!base64@@@",
          mime_type="image/png",
          filename="bad.png",
          error_regex="Invalid base64 image payload",
      ),
      dict(
          testcase_name="exceeds_max_image_bytes",
          payload=base64.b64encode(
              _VALID_PNG + b"\x00" * (local_vision_studio.MAX_IMAGE_BYTES + 1)
          ).decode("ascii"),
          mime_type="image/png",
          filename="huge.png",
          error_regex="exceeds the 6 MB upload limit",
      ),
  )
  def test_validate_uploaded_image_rejects_invalid_inputs(
      self,
      payload: str,
      mime_type: str,
      filename: str,
      error_regex: str,
      expected_status: int | None = None,
  ):
    with self.assertRaisesRegex(
        local_vision_studio.StudioRequestError, error_regex
    ) as cm:
      local_vision_studio.validate_uploaded_image(payload, mime_type, filename)
    if expected_status is not None:
      self.assertEqual(expected_status, cm.exception.status)

  @_named_cases(
      dict(
          testcase_name="fenced_html_with_script_stripped",
          raw_text=(
              "Built your hero page.\n```Html\n<!doctype html><html><body>"
              "<h1>Hello</h1><script>alert(1)</script></body></html>\n```"
          ),
          expected="<!doctype html><html><body><h1>Hello</h1></body></html>",
      ),
      dict(
          testcase_name="unclosed_script_stripped",
          raw_text=(
              "```html\n<!doctype html><html><body><h1>Truncated</h1>"
              "<script>alert(1)"
          ),
          expected="<!doctype html><html><body><h1>Truncated</h1>",
      ),
      dict(
          testcase_name="prefers_explicit_html_fence_over_earlier_fence",
          raw_text=(
              "Install:\n```\npip install google-antigravity\n```\n"
              "Preview:\n```html\r\n<!doctype html><html><body>"
              "<h1>Real Page</h1></body></html>\r\n```"
          ),
          expected=(
              "<!doctype html><html><body><h1>Real Page</h1></body></html>"
          ),
      ),
      dict(
          testcase_name="unclosed_generic_html_fence_after_closed_non_html",
          raw_text=(
              "Run:\n```bash\npip install litert-lm\n```\n"
              "Draft:\n```\n<!doctype html><html><body><h1>Streaming</h1>"
          ),
          expected="<!doctype html><html><body><h1>Streaming</h1>",
      ),
      dict(
          testcase_name="raw_doctype_html",
          raw_text="<!DOCTYPE html><html><body><p>OK</p></body></html>",
          expected="<!DOCTYPE html><html><body><p>OK</p></body></html>",
      ),
      dict(
          testcase_name="script_end_tag_with_whitespace",
          raw_text=(
              "```html\n<!doctype html><html><body><script>bad()</script >"
              "<h1>Safe</h1></body></html>\n```"
          ),
          expected="<!doctype html><html><body><h1>Safe</h1></body></html>",
      ),
      dict(
          testcase_name="inner_inline_backticks_do_not_truncate",
          raw_text=(
              "```html\n<!doctype html><html><body>"
              "<pre><code>```pip install google-antigravity```</code></pre>"
              "<footer>End</footer></body></html>\n```"
          ),
          expected=(
              "<!doctype html><html><body>"
              "<pre><code>```pip install google-antigravity```</code></pre>"
              "<footer>End</footer></body></html>"
          ),
      ),
      dict(
          testcase_name="plain_text_no_html",
          raw_text="Just a short text reply without markup.",
          expected=None,
      ),
  )
  def test_extract_html_document(self, raw_text: str, expected: str | None):
    self.assertEqual(
        expected, local_vision_studio.extract_html_document(raw_text)
    )

  @_named_cases(
      dict(
          testcase_name="strips_fenced_html",
          raw_text=(
              "Built a dark hero.\n```html\n<!doctype html><html></html>\n```"
          ),
          expected="Built a dark hero.",
      ),
      dict(
          testcase_name="strips_raw_unfenced_doctype",
          raw_text=(
              "Built a landing page.\n<!DOCTYPE html><html><body>"
              "<h1>Hi</h1></body></html>"
          ),
          expected="Built a landing page.",
      ),
      dict(
          testcase_name="fallback_when_html_only",
          raw_text="```html\n<!doctype html><html><body>Hi</body></html>\n```",
          has_html=True,
          expected="Generated updated HTML preview in the canvas.",
      ),
      dict(
          testcase_name="fallback_when_no_html",
          raw_text="",
          has_html=False,
          expected="Completed local response (no HTML preview returned).",
      ),
  )
  def test_summarize_assistant_reply(
      self, raw_text: str, expected: str, has_html: bool = True
  ):
    self.assertEqual(
        expected,
        local_vision_studio.summarize_assistant_reply(
            raw_text, has_html=has_html
        ),
    )

  @_named_cases(
      dict(
          testcase_name="injects_after_leading_doctype",
          raw_html="<!doctype html><html><head><title>T</title></head></html>",
          expected_prefix="<!doctype html>\n<meta http-equiv=",
      ),
      dict(
          testcase_name="ignores_fake_head_inside_comment",
          raw_html=(
              "<!doctype html><!-- <head> --><html><head></head>"
              "<body><img src=x onerror=alert(1)></body></html>"
          ),
          expected_prefix="<!doctype html>\n<meta http-equiv=",
      ),
      dict(
          testcase_name="does_not_skip_on_csp_comment_bypass",
          raw_html=(
              "<!-- Content-Security-Policy --><!doctype html><html><body>"
              "<img src=x onerror=alert(1)></body></html>"
          ),
          expected_prefix="<meta http-equiv=",
      ),
      dict(
          testcase_name="does_not_skip_on_permissive_csp_meta",
          raw_html=(
              '<!doctype html><meta http-equiv="Content-Security-Policy" '
              "content=\"script-src 'unsafe-inline'\"><body>Hi</body>"
          ),
          expected_prefix="<!doctype html>\n<meta http-equiv=",
      ),
      dict(
          testcase_name="prepends_when_fragment",
          raw_html="<div>Hi</div>",
          expected_prefix="<meta http-equiv=",
      ),
  )
  def test_build_downloadable_html_injects_strict_csp(
      self, raw_html: str, expected_prefix: str
  ):
    secured = local_vision_studio.build_downloadable_html(raw_html)
    self.assertIn(local_vision_studio.DOWNLOAD_CSP_META, secured)
    self.assertIn("default-src 'none'", secured)
    self.assertIn("script-src 'none'", secured)
    self.assertIn("object-src 'none'", secured)
    self.assertStartsWith(secured, expected_prefix)

  def test_render_studio_html_preserves_js_escapes_and_csp_invariants(self):
    rendered = local_vision_studio.render_studio_html(
        csp_nonce="testnonce123",
        csrf_token="csrf123",
        initial_status={
            "provider": "litert",
            "model": "gemma4-e2b/model.litertlm",
            "litert_store_rel": "gemma4-e2b/model.litertlm",
            "turn_count": 0,
            "prefix_cache_warm": False,
        },
    )
    self.assertNotIn("innerHTML", rendered)
    self.assertNotIn("outerHTML", rendered)
    self.assertNotIn("document.write", rendered)
    self.assertNotRegex(rendered, r"\sstyle=")
    self.assertIn('<link rel="icon" href="data:,">', rendered)
    self.assertIn(r'buf.split("\n")', rendered)
    self.assertIn(r"os.path.expanduser(", rendered)
    self.assertIn('accept="image/png,image/jpeg"', rendered)
    self.assertNotIn("image/webp", rendered)
    self.assertNotIn("image/bmp", rendered)

    style_match = re.search(r"<style[^>]*>(.*?)</style>", rendered, re.S)
    self.assertIsNotNone(style_match)
    css = style_match.group(1)
    for selector_match in re.finditer(r"([^{}]+)\{", css):
      selector = selector_match.group(1)
      if "progress" in selector:
        self.assertFalse(
            "-webkit-" in selector and "-moz-" in selector,
            f"Mixed vendor progress selector discarded by browsers: {selector}",
        )
    for expected_rule in (
        ".bench-progress-cold::-webkit-progress-value",
        ".bench-progress-cold::-moz-progress-bar",
        ".bench-progress-warm::-webkit-progress-value",
        ".bench-progress-warm::-moz-progress-bar",
        ".telemetry-cached .tel-progress::-webkit-progress-value",
        ".telemetry-cached .tel-progress::-moz-progress-bar",
    ):
      self.assertIn(expected_rule, css)

    handle_file_match = re.search(
        r"function handleFile\(file\)\s*\{(.*?)\n  \}", rendered, re.S
    )
    self.assertIsNotNone(handle_file_match)
    self.assertIn('$("file-input").value = ""', handle_file_match.group(1))
    self.assertIn("inferImageMime(file.name)", handle_file_match.group(1))


class LocalVisionStudioServerTest(
    unittest.IsolatedAsyncioTestCase, _UnittestCompatMixin
):

  async def asyncSetUp(self):
    self._clock = _FakeClock()
    self._received_prompts: list[types.Content] = []
    self._created_agents: list[_FakeAgent] = []
    self._queued_responses: list[_FakeChatResponse] = [
        # Turn 1: Real LiteRT profile — Thought + Text, usage=None, 1.2s TTFT.
        _FakeChatResponse(
            chunks=[
                types.Thought(
                    step_index=0,
                    text="Analyzing uploaded header palette and typography.",
                ),
                types.Text(
                    step_index=0,
                    text="Created a dark hero page.\n```html\n",
                ),
                types.Text(
                    step_index=0,
                    text=(
                        "<!doctype html><html><head><style>"
                        "body{background:#0b0e14;color:#eef3fb;}"
                        "</style></head><body><h1>Turn 1</h1>"
                        "<script>alert(1)</script></body></html>\n```"
                    ),
                ),
            ],
            usage=None,
            clock=self._clock,
            ttft_step_s=1.2,
            tail_step_s=0.4,
        ),
        # Turn 2: Real LiteRT profile — all-zero UsageMetadata suppressed.
        _FakeChatResponse(
            chunks=[
                types.Thought(step_index=1, text="Switching theme to light."),
                types.Text(
                    step_index=1,
                    text="Switched to light mode.\n```html\n",
                ),
                types.Text(
                    step_index=1,
                    text=(
                        "<!doctype html><html><body><h1>Turn 2</h1>"
                        "</body></html>\n```"
                    ),
                ),
            ],
            usage=types.UsageMetadata(
                prompt_token_count=0,
                cached_content_token_count=0,
                candidates_token_count=0,
                total_token_count=0,
            ),
            clock=self._clock,
            ttft_step_s=0.12,
            tail_step_s=0.3,
        ),
        # Turn 3 (post-reset): Non-zero usage reported (OpenAI-style).
        _FakeChatResponse(
            chunks=[
                types.Text(
                    step_index=0,
                    text=(
                        "Fresh session reply.\n```html\n"
                        "<!doctype html><html><body><h1>Reset</h1>"
                        "</body></html>\n```"
                    ),
                ),
            ],
            usage=types.UsageMetadata(
                prompt_token_count=460,
                cached_content_token_count=420,
                candidates_token_count=96,
                total_token_count=556,
            ),
            clock=self._clock,
            ttft_step_s=0.8,
            tail_step_s=0.2,
        ),
    ]

    def _agent_factory(config):
      agent = _FakeAgent(
          config, self._queued_responses, self._received_prompts
      )
      self._created_agents.append(agent)
      return agent

    # Use a real LiteRTAgentConfig (constructor does not require file on disk).
    config = LiteRTAgentConfig(
        model_path=local_vision_studio.DEFAULT_GEMMA4_MODEL_PATH,
        capabilities=types.CapabilitiesConfig(
            enabled_tools=types.BuiltinTools.none(),
            enable_subagents=False,
            agent_behavior=types.AgentBehavior.MINIMAL,
        ),
    )
    self._session = local_vision_studio.VisionStudioSession(
        config,
        provider="litert",
        model_label="gemma4-e2b/model.litertlm",
        agent_factory=_agent_factory,
        clock=self._clock,
    )
    await self._session.start()

    loop = asyncio.get_running_loop()
    self._server = local_vision_studio.VisionStudioHTTPServer(
        0, self._session, loop
    )
    self._port = self._server.bound_port
    self._thread = threading.Thread(
        target=self._server.serve_forever, daemon=True
    )
    self._thread.start()

  async def asyncTearDown(self):
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, self._server.shutdown)
    self._server.server_close()
    await self._session.close()

  def _http_request(
      self,
      method: str,
      path: str,
      *,
      headers: Mapping[str, str] | None = None,
      body: bytes | None = None,
  ) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(
        local_vision_studio.LOOPBACK_HOST, self._port, timeout=10
    )
    try:
      req_headers = {"Host": f"127.0.0.1:{self._port}"}
      if headers:
        req_headers.update(headers)
      conn.request(method, path, body=body, headers=req_headers)
      resp = conn.getresponse()
      data = resp.read()
      resp_headers = {k.lower(): v for k, v in resp.getheaders()}
      return resp.status, resp_headers, data
    finally:
      conn.close()

  async def _request(
      self,
      method: str,
      path: str,
      *,
      headers: Mapping[str, str] | None = None,
      body: bytes | None = None,
  ) -> tuple[int, dict[str, str], bytes]:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        None,
        lambda: self._http_request(method, path, headers=headers, body=body),
    )

  async def _bootstrap_session(self) -> tuple[str, str, dict[str, str], str]:
    status, headers, raw_html = await self._request("GET", "/")
    self.assertEqual(http.HTTPStatus.OK, status)
    html_text = raw_html.decode("utf-8")
    csrf_match = re.search(
        r'<meta name="csrf-token" content="([^"]+)">', html_text
    )
    self.assertIsNotNone(csrf_match)
    csrf_token = csrf_match.group(1)

    set_cookie = headers.get("set-cookie", "")
    cookie_match = re.search(r"vision_studio_session=([^;]+)", set_cookie)
    self.assertIsNotNone(cookie_match)
    cookie_header = f"vision_studio_session={cookie_match.group(1)}"
    return cookie_header, csrf_token, headers, html_text

  async def test_index_sets_strict_security_headers_and_cookie(self):
    _, _, headers, html_text = await self._bootstrap_session()
    csp = headers.get("content-security-policy", "")
    self.assertIn("default-src 'none'", csp)
    self.assertIn("frame-src 'self'", csp)
    self.assertIn("frame-ancestors 'none'", csp)
    self.assertNotIn("unsafe-inline", csp)
    self.assertNotIn("unsafe-eval", csp)
    self.assertEqual("nosniff", headers.get("x-content-type-options"))
    self.assertEqual("DENY", headers.get("x-frame-options"))
    self.assertEqual("no-store", headers.get("cache-control"))
    self.assertIn("camera=()", headers.get("permissions-policy", ""))
    self.assertIn("HttpOnly", headers.get("set-cookie", ""))
    self.assertIn("SameSite=Strict", headers.get("set-cookie", ""))
    self.assertIn('sandbox=""', html_text)
    self.assertNotIn("innerHTML", html_text)

  async def test_security_guards_and_payload_limits(self):
    cookie_header, csrf_token, _, _ = await self._bootstrap_session()
    valid_body = json.dumps({"prompt": "Hello"}).encode("utf-8")

    # Missing CSRF token.
    status, _, _ = await self._request(
        "POST",
        "/api/chat",
        headers={"Cookie": cookie_header, "Content-Type": "application/json"},
        body=valid_body,
    )
    self.assertEqual(http.HTTPStatus.FORBIDDEN, status)

    # Missing session cookie.
    status, _, _ = await self._request(
        "POST",
        "/api/chat",
        headers={
            "X-CSRF-Token": csrf_token,
            "Content-Type": "application/json",
        },
        body=valid_body,
    )
    self.assertEqual(http.HTTPStatus.FORBIDDEN, status)

    # Cross-origin Origin header.
    status, _, _ = await self._request(
        "POST",
        "/api/chat",
        headers={
            "Cookie": cookie_header,
            "X-CSRF-Token": csrf_token,
            "Origin": "https://evil.example",
            "Content-Type": "application/json",
        },
        body=valid_body,
    )
    self.assertEqual(http.HTTPStatus.FORBIDDEN, status)

    # DNS-rebinding Host header.
    status, _, _ = await self._request(
        "GET", "/", headers={"Host": "rebind.evil.example"}
    )
    self.assertEqual(http.HTTPStatus.FORBIDDEN, status)

    # Oversize Content-Length returns 413 without reading body.
    status, _, _ = await self._request(
        "POST",
        "/api/chat",
        headers={
            "Cookie": cookie_header,
            "X-CSRF-Token": csrf_token,
            "Content-Type": "application/json",
            "Content-Length": str(
                local_vision_studio.MAX_REQUEST_BODY_BYTES + 1
            ),
        },
        body=b"",
    )
    self.assertEqual(http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE, status)

    # Unauthenticated preview route returns 403; unknown token returns 404.
    status, _, _ = await self._request(
        "GET", "/api/preview/valid_looking_token_123456"
    )
    self.assertEqual(http.HTTPStatus.FORBIDDEN, status)
    status, _, _ = await self._request(
        "GET",
        "/api/preview/valid_looking_token_123456",
        headers={"Cookie": cookie_header},
    )
    self.assertEqual(http.HTTPStatus.NOT_FOUND, status)

    # Disallowed HTTP method returns 405.
    status, _, _ = await self._request("DELETE", "/api/reset")
    self.assertEqual(http.HTTPStatus.METHOD_NOT_ALLOWED, status)

  async def test_multiturn_vision_thoughts_preview_reset_and_save_dir_cleanup(
      self,
  ):
    cookie_header, csrf_token, _, _ = await self._bootstrap_session()
    auth_headers = {
        "Cookie": cookie_header,
        "X-CSRF-Token": csrf_token,
        "Origin": f"http://127.0.0.1:{self._port}",
        "Content-Type": "application/json",
    }

    first_save_dir = self._created_agents[0].config.save_dir
    self.assertIsNotNone(first_save_dir)
    self.assertTrue(os.path.isdir(first_save_dir))

    # Turn 1: Multimodal image + prompt (cold prefill, Thought + Text).
    turn1_payload = json.dumps({
        "prompt": "Build a landing page from this header.",
        "image_base64": base64.b64encode(_VALID_PNG).decode("ascii"),
        "mime_type": "image/png",
        "filename": "header.png",
    }).encode("utf-8")
    status, headers, body = await self._request(
        "POST", "/api/chat", headers=auth_headers, body=turn1_payload
    )
    self.assertEqual(http.HTTPStatus.OK, status)
    self.assertIn("text/event-stream", headers.get("content-type", ""))
    turn1_events = [
        json.loads(line[5:].strip())
        for line in body.decode("utf-8").splitlines()
        if line.startswith("data:")
    ]
    thought_events = [e for e in turn1_events if e["type"] == "thought"]
    self.assertLen(thought_events, 1)
    self.assertIn("Analyzing uploaded header", thought_events[0]["text"])

    turn1_done = [e for e in turn1_events if e["type"] == "done"][-1]
    self.assertEqual(1, turn1_done["turn_index"])
    self.assertFalse(turn1_done["prefix_cache_warm"])
    self.assertEqual(1.2, turn1_done["ttft_s"])
    self.assertEqual(1.6, turn1_done["total_s"])
    self.assertIsNone(turn1_done["usage"])
    self.assertIn("<h1>Turn 1</h1>", turn1_done["html"])
    self.assertNotIn("<script>", turn1_done["html"])
    self.assertNotIn("Analyzing uploaded header", turn1_done["html"])

    # Verify authenticated same-origin preview route serves styled HTML safely.
    preview_url = turn1_done["preview_url"]
    self.assertStartsWith(preview_url, "/api/preview/")
    prev_status, prev_headers, prev_body = await self._request(
        "GET", preview_url, headers={"Cookie": cookie_header}
    )
    self.assertEqual(http.HTTPStatus.OK, prev_status)
    self.assertEqual("SAMEORIGIN", prev_headers.get("x-frame-options"))
    self.assertEqual("nosniff", prev_headers.get("x-content-type-options"))
    prev_csp = prev_headers.get("content-security-policy", "")
    self.assertIn("script-src 'none'", prev_csp)
    self.assertIn("style-src 'unsafe-inline'", prev_csp)
    self.assertIn("sandbox", prev_csp)
    self.assertIn(b"background:#0b0e14", prev_body)

    # Verify download endpoint injects strict CSP and attachment headers.
    dl_status, dl_headers, dl_body = await self._request(
        "GET", f"{preview_url}?download=1", headers={"Cookie": cookie_header}
    )
    self.assertEqual(http.HTTPStatus.OK, dl_status)
    self.assertIn(
        'attachment; filename="vision_studio_output.html"',
        dl_headers.get("content-disposition", ""),
    )
    self.assertIn(
        local_vision_studio.DOWNLOAD_CSP_META.encode("utf-8"), dl_body
    )

    # Verify real SDK types.Image was passed on Turn 1.
    self.assertLen(self._received_prompts, 1)
    first_prompt = self._received_prompts[0]
    self.assertIsInstance(first_prompt, list)
    self.assertIsInstance(first_prompt[1], types.Image)
    self.assertEqual(_VALID_PNG, first_prompt[1].data)

    # Turn 2: Deterministic 90.0% / 10.0x speedup; all-zero usage suppressed.
    turn2_payload = json.dumps({"prompt": "Make it light mode."}).encode(
        "utf-8"
    )
    status, _, body = await self._request(
        "POST", "/api/chat", headers=auth_headers, body=turn2_payload
    )
    self.assertEqual(http.HTTPStatus.OK, status)
    turn2_events = [
        json.loads(line[5:].strip())
        for line in body.decode("utf-8").splitlines()
        if line.startswith("data:")
    ]
    turn2_done = [e for e in turn2_events if e["type"] == "done"][-1]
    self.assertEqual(2, turn2_done["turn_index"])
    self.assertTrue(turn2_done["prefix_cache_warm"])
    self.assertEqual(0.12, turn2_done["ttft_s"])
    self.assertEqual(90.0, turn2_done["speedup_pct"])
    self.assertEqual(10.0, turn2_done["speedup_factor"])
    self.assertIsNone(turn2_done["usage"])
    self.assertLen(self._created_agents, 1)

    # Status snapshot reflects reloadable speedup metrics.
    status, _, snap_body = await self._request(
        "GET", "/api/status", headers={"Cookie": cookie_header}
    )
    self.assertEqual(http.HTTPStatus.OK, status)
    snap = json.loads(snap_body.decode("utf-8"))
    self.assertEqual(90.0, snap["speedup_pct"])
    self.assertEqual(10.0, snap["speedup_factor"])

    # Reset clears session, cleans up temp save_dir, and clears preview store.
    status, _, reset_body = await self._request(
        "POST", "/api/reset", headers=auth_headers, body=b"{}"
    )
    self.assertEqual(http.HTTPStatus.OK, status)
    reset_json = json.loads(reset_body.decode("utf-8"))
    self.assertEqual(0, reset_json["turn_count"])
    self.assertFalse(reset_json["prefix_cache_warm"])
    self.assertLen(self._created_agents, 2)
    self.assertTrue(self._created_agents[0].exited)
    self.assertFalse(os.path.exists(first_save_dir))

    stale_status, _, _ = await self._request(
        "GET", preview_url, headers={"Cookie": cookie_header}
    )
    self.assertEqual(http.HTTPStatus.NOT_FOUND, stale_status)

    # Post-reset turn verifies non-zero usage reporting.
    turn3_payload = json.dumps({"prompt": "Start fresh."}).encode("utf-8")
    status, _, body = await self._request(
        "POST", "/api/chat", headers=auth_headers, body=turn3_payload
    )
    self.assertEqual(http.HTTPStatus.OK, status)
    turn3_events = [
        json.loads(line[5:].strip())
        for line in body.decode("utf-8").splitlines()
        if line.startswith("data:")
    ]
    turn3_done = [e for e in turn3_events if e["type"] == "done"][-1]
    self.assertEqual(460, turn3_done["usage"]["prompt_tokens"])
    self.assertEqual(420, turn3_done["usage"]["cached_tokens"])

  async def test_concurrent_chat_returns_409_and_cancel_clears_cache_warmth(
      self,
  ):
    cookie_header, csrf_token, _, _ = await self._bootstrap_session()
    auth_headers = {
        "Cookie": cookie_header,
        "X-CSRF-Token": csrf_token,
        "Origin": f"http://127.0.0.1:{self._port}",
        "Content-Type": "application/json",
    }

    # Complete Turn 1 so prefix_cache_warm becomes True.
    turn1_body = json.dumps({"prompt": "First turn"}).encode("utf-8")
    status, _, _ = await self._request(
        "POST", "/api/chat", headers=auth_headers, body=turn1_body
    )
    self.assertEqual(http.HTTPStatus.OK, status)
    self.assertTrue(self._session.status_snapshot["prefix_cache_warm"])

    # Queue a blocking Turn 2 to test concurrent 409 Conflict + mid-stream
    # cancellation releasing lock and clearing _cache_warm.
    started = asyncio.Event()
    release = asyncio.Event()
    blocking_response = _FakeChatResponse(
        chunks=[
            types.Thought(step_index=1, text="Thinking..."),
            types.Text(step_index=1, text="Never reached"),
        ],
        block_event=release,
        started_event=started,
    )
    followup_response = _FakeChatResponse(
        chunks=[
            types.Text(
                step_index=2,
                text="Recovered.\n```html\n<!doctype html><h1>OK</h1>\n```",
            )
        ],
    )
    self._queued_responses[:] = [blocking_response, followup_response]

    async def _consume_turn2():
      async with contextlib.aclosing(
          self._session.stream_turn("Second turn")
      ) as events:
        async for _ in events:
          pass

    turn2_task = asyncio.create_task(_consume_turn2())
    await asyncio.wait_for(started.wait(), timeout=2.0)

    # Concurrent HTTP POST /api/chat MUST receive deterministic 409 Conflict.
    conflict_status, _, _ = await self._request(
        "POST",
        "/api/chat",
        headers=auth_headers,
        body=json.dumps({"prompt": "Concurrent"}).encode("utf-8"),
    )
    self.assertEqual(http.HTTPStatus.CONFLICT, conflict_status)

    # Cancelling Turn 2 mid-stream invokes agent.conversation.cancel() even
    # though ChatResponse._is_done became True on CancelledError, releases lock,
    # and marks prefix_cache_warm=False (matching LiteRTOpenAIServer).
    turn2_task.cancel()
    with self.assertRaises(asyncio.CancelledError):
      await turn2_task
    self.assertFalse(blocking_response.cancelled)
    self.assertEqual(1, self._created_agents[0].conversation.cancel_calls)
    self.assertFalse(self._session.status_snapshot["busy"])
    self.assertFalse(self._session.status_snapshot["prefix_cache_warm"])

    # Subsequent turn succeeds cleanly.
    status, _, body = await self._request(
        "POST",
        "/api/chat",
        headers=auth_headers,
        body=json.dumps({"prompt": "After cancel"}).encode("utf-8"),
    )
    self.assertEqual(http.HTTPStatus.OK, status)
    self.assertIn(b"Recovered.", body)

  async def test_cookie_parser_tolerates_sibling_localhost_cookies(self):
    cookie_header, _, _, _ = await self._bootstrap_session()
    dirty_cookie = f"bad[name]=1; foo=bar baz; {cookie_header}"
    status, _, _ = await self._request(
        "GET", "/api/status", headers={"Cookie": dirty_cookie}
    )
    self.assertEqual(http.HTTPStatus.OK, status)

  async def test_malformed_content_length_and_deep_json_return_400(self):
    cookie_header, csrf_token, _, _ = await self._bootstrap_session()
    base_headers = {
        "Cookie": cookie_header,
        "X-CSRF-Token": csrf_token,
        "Origin": f"http://127.0.0.1:{self._port}",
        "Content-Type": "application/json",
    }

    # Negative Content-Length returns 400 (not 413).
    status, _, _ = await self._request(
        "POST",
        "/api/chat",
        headers={**base_headers, "Content-Length": "-5"},
        body=b"",
    )
    self.assertEqual(http.HTTPStatus.BAD_REQUEST, status)

    # Duplicate Content-Length headers return 400.
    def _send_duplicate_cl() -> int:
      conn = http.client.HTTPConnection(
          local_vision_studio.LOOPBACK_HOST, self._port, timeout=10
      )
      try:
        conn.putrequest("POST", "/api/chat")
        conn.putheader("Host", f"127.0.0.1:{self._port}")
        for k, v in base_headers.items():
          conn.putheader(k, v)
        conn.putheader("Content-Length", "2")
        conn.putheader("Content-Length", "2")
        conn.endheaders(b"{}")
        return conn.getresponse().status
      finally:
        conn.close()

    dup_status = await asyncio.get_running_loop().run_in_executor(
        None, _send_duplicate_cl
    )
    self.assertEqual(http.HTTPStatus.BAD_REQUEST, dup_status)

    # Deeply nested JSON triggers RecursionError and returns 400 (not 500).
    deep_json = (b"[" * 4000) + (b"]" * 4000)
    status, _, _ = await self._request(
        "POST", "/api/chat", headers=base_headers, body=deep_json
    )
    self.assertEqual(http.HTTPStatus.BAD_REQUEST, status)

  async def test_submit_reserved_holds_reservation_until_cleanup_finishes(self):
    loop = asyncio.get_running_loop()
    entered = asyncio.Event()
    release_cleanup = asyncio.Event()

    async def _slow_cleanup_coro():
      try:
        entered.set()
        await asyncio.Future()
      finally:
        await release_cleanup.wait()

    token = self._session.try_reserve_turn()
    self.assertIsNotNone(token)
    fut = self._session.submit_reserved(loop, token, _slow_cleanup_coro)
    await asyncio.wait_for(entered.wait(), timeout=2.0)

    # Cancelling the concurrent.futures.Future must NOT release the reservation
    # before the event-loop coroutine finishes its finally cleanup.
    fut.cancel()
    self.assertTrue(self._session.status_snapshot["busy"])
    self.assertIsNone(self._session.try_reserve_turn())

    release_cleanup.set()
    # Yield to let the event-loop task finish unwinding and release `token`.
    for _ in range(5):
      if not self._session.status_snapshot["busy"]:
        break
      await asyncio.sleep(0)
    self.assertFalse(self._session.status_snapshot["busy"])

  async def test_reset_clears_state_and_previews_even_when_close_fails(self):
    cookie_header, csrf_token, _, _ = await self._bootstrap_session()
    auth_headers = {
        "Cookie": cookie_header,
        "X-CSRF-Token": csrf_token,
        "Origin": f"http://127.0.0.1:{self._port}",
        "Content-Type": "application/json",
    }
    status, _, body = await self._request(
        "POST",
        "/api/chat",
        headers=auth_headers,
        body=json.dumps({"prompt": "Turn 1"}).encode("utf-8"),
    )
    self.assertEqual(http.HTTPStatus.OK, status)
    done = [
        json.loads(line[5:].strip())
        for line in body.decode("utf-8").splitlines()
        if line.startswith("data:")
    ][-1]
    preview_url = done["preview_url"]
    self.assertTrue(self._session.status_snapshot["prefix_cache_warm"])

    # Simulate harness exit failure inside Agent.__aexit__.
    self._created_agents[0]._exit_error = RuntimeError("harness exit 1")
    with self.assertRaisesRegex(RuntimeError, "harness exit 1"):
      await self._session.reset(on_cleared=self._server.preview_store.clear)

    snap = self._session.status_snapshot
    self.assertEqual(0, snap["turn_count"])
    self.assertFalse(snap["prefix_cache_warm"])
    self.assertFalse(snap["busy"])
    stale_status, _, _ = await self._request(
        "GET", preview_url, headers={"Cookie": cookie_header}
    )
    self.assertEqual(http.HTTPStatus.NOT_FOUND, stale_status)

  async def test_rate_limiter_enforces_429_when_exceeded(self):
    self._server.rate_limiter = local_vision_studio.SlidingWindowRateLimiter(
        max_requests=1, window_seconds=60.0
    )
    cookie_header, csrf_token, _, _ = await self._bootstrap_session()
    auth_headers = {
        "Cookie": cookie_header,
        "X-CSRF-Token": csrf_token,
        "Content-Type": "application/json",
    }
    first_status, _, _ = await self._request(
        "POST", "/api/reset", headers=auth_headers, body=b"{}"
    )
    self.assertEqual(http.HTTPStatus.OK, first_status)

    second_status, _, _ = await self._request(
        "POST", "/api/reset", headers=auth_headers, body=b"{}"
    )
    self.assertEqual(http.HTTPStatus.TOO_MANY_REQUESTS, second_status)

  async def test_run_one_shot_cli_rejects_non_image_and_handles_thought_only(
      self,
  ):
    config = LiteRTAgentConfig(
        model_path=local_vision_studio.DEFAULT_GEMMA4_MODEL_PATH,
        capabilities=types.CapabilitiesConfig(
            enabled_tools=types.BuiltinTools.none()
        ),
    )
    bad_file = self.create_tempfile(file_path="notes.txt", content="hello")
    with self.assertRaises(SystemExit) as cm:
      await local_vision_studio.run_one_shot_cli(
          config, image_path=bad_file.full_path, prompt="Describe"
      )
    self.assertEqual(2, cm.exception.code)

    png_file = self.create_tempfile(file_path="sketch.png", content=_VALID_PNG)
    clock = _FakeClock()
    prompts: list[types.Content] = []
    responses = [
        _FakeChatResponse(
            chunks=[types.Thought(step_index=0, text="Only reasoning")],
            clock=clock,
            ttft_step_s=0.5,
            tail_step_s=0.25,
        )
    ]
    stderr_buf = io.StringIO()
    stdout_buf = io.StringIO()
    with (
        contextlib.redirect_stderr(stderr_buf),
        contextlib.redirect_stdout(stdout_buf),
    ):
      await local_vision_studio.run_one_shot_cli(
          config,
          image_path=png_file.full_path,
          prompt="Analyze",
          agent_factory=lambda cfg: _FakeAgent(cfg, responses, prompts),
          clock=clock,
      )
    self.assertIn("[Reasoning...] done.\n", stderr_buf.getvalue())
    self.assertIn("TTFT: 0.50s", stdout_buf.getvalue())
    self.assertLen(prompts, 1)

    # Startup failure exits cleanly with code 1 and stderr message.
    class _FailingAgent:

      async def __aenter__(self):
        raise RuntimeError("litert-lm not installed")

      async def __aexit__(self, *args):
        del args

    err_buf = io.StringIO()
    with contextlib.redirect_stderr(err_buf):
      with self.assertRaises(SystemExit) as cm_start:
        await local_vision_studio.run_one_shot_cli(
            config,
            image_path=png_file.full_path,
            prompt="Analyze",
            agent_factory=lambda _cfg: _FailingAgent(),
        )
    self.assertEqual(1, cm_start.exception.code)
    self.assertIn("litert-lm not installed", err_buf.getvalue())

  async def test_run_one_shot_cli_rejects_webp_bmp_and_accepts_jpeg(self):
    config = LiteRTAgentConfig(
        model_path=local_vision_studio.DEFAULT_GEMMA4_MODEL_PATH,
        capabilities=types.CapabilitiesConfig(
            enabled_tools=types.BuiltinTools.none()
        ),
    )

    def _unexpected_agent(_cfg):
      raise AssertionError("Agent must not start for rejected CLI images.")

    rejected_cases = [
        ("banner.webp", _VALID_WEBP, "Only PNG and JPEG images"),
        ("wireframe.bmp", _VALID_BMP, "Only PNG and JPEG images"),
        ("spoofed.png", _VALID_WEBP, "does not match a valid PNG or JPEG"),
        ("wrong.png", _VALID_JPEG, "does not match file extension MIME type"),
    ]
    for fname, content, expected_msg in rejected_cases:
      with self.subTest(filename=fname):
        img_file = self.create_tempfile(file_path=fname, content=content)
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
          with self.assertRaises(SystemExit) as cm:
            await local_vision_studio.run_one_shot_cli(
                config,
                image_path=img_file.full_path,
                prompt="Build HTML",
                agent_factory=_unexpected_agent,
            )
        self.assertEqual(2, cm.exception.code)
        self.assertIn(expected_msg, err_buf.getvalue())

    jpg_file = self.create_tempfile(file_path="photo.jpg", content=_VALID_JPEG)
    clock = _FakeClock()
    prompts: list[types.Content] = []
    responses = [
        _FakeChatResponse(
            chunks=[
                types.Text(step_index=0, text="<html><body>OK</body></html>")
            ],
            clock=clock,
            ttft_step_s=0.4,
            tail_step_s=0.2,
        )
    ]
    stdout_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf):
      await local_vision_studio.run_one_shot_cli(
          config,
          image_path=jpg_file.full_path,
          prompt="Build HTML",
          agent_factory=lambda cfg: _FakeAgent(cfg, responses, prompts),
          clock=clock,
      )
    self.assertLen(prompts, 1)
    self.assertIn("<html><body>OK</body></html>", stdout_buf.getvalue())

  async def test_run_one_shot_cli_validates_before_from_file(self):
    config = LiteRTAgentConfig(
        model_path=local_vision_studio.DEFAULT_GEMMA4_MODEL_PATH,
        capabilities=types.CapabilitiesConfig(
            enabled_tools=types.BuiltinTools.none()
        ),
    )
    oversize_dir = self.create_tempdir().full_path
    oversize_path = os.path.join(oversize_dir, "oversize.png")
    with open(oversize_path, "wb") as f:
      f.write(_VALID_PNG)
      f.truncate(local_vision_studio.MAX_IMAGE_BYTES + 1)
    txt_file = self.create_tempfile(file_path="notes.txt", content="hello")
    svg_file = self.create_tempfile(
        file_path="vector.svg", content=b"<svg></svg>"
    )
    subdir = self.create_tempdir().full_path

    cases = [
        ("oversize_png", oversize_path, "6 MB"),
        ("txt_file", txt_file.full_path, "Only PNG and JPEG images"),
        ("svg_file", svg_file.full_path, "Only PNG and JPEG images"),
        ("directory", subdir, "not a regular file"),
    ]
    with mock.patch.object(
        types.Image,
        "from_file",
        side_effect=AssertionError("from_file must not be called"),
    ):
      for name, path, expected_msg in cases:
        with self.subTest(case=name):
          err_buf = io.StringIO()
          with contextlib.redirect_stderr(err_buf):
            with self.assertRaises(SystemExit) as cm:
              await local_vision_studio.run_one_shot_cli(
                  config, image_path=path, prompt="Describe"
              )
          self.assertEqual(2, cm.exception.code)
          self.assertIn(expected_msg, err_buf.getvalue())
          self.assertNotIn("ValidationError", err_buf.getvalue())


if __name__ == "__main__":
  unittest.main()
