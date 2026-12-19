#!/usr/bin/env bash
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

# Runs Antigravity Local Vision Studio on 127.0.0.1:8765 (zero cloud API keys).
#
#   ./run.sh --backend cpu --vision_backend cpu
#                                                 runs Gemma 4 E2B on CPU (walkthrough)
#   ./run.sh                                      starts web studio (gemma4-e2b, GPU default)
#   LITERT_MODEL_PATH=/path/to/model.litertlm ./run.sh
#                                                 uses an explicit checkpoint path
#   ./run.sh --dry_run                            validates SDK config only
#   ./run.sh --image sketch.png --prompt "..."    runs one-shot headless CLI mode
#   ./run.sh --provider local-openai              uses a local OpenAI-compatible server on localhost
#
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: Python 3.10+ is required, but python3 was not found in PATH." >&2
  exit 1
fi
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
  echo "error: Python 3.10+ is required (found $(python3 -V 2>&1))." >&2
  exit 1
fi

EXTRA_ARGS=()
HAS_MODEL_PATH=0
SKIP_PKILL=0
PROVIDER="litert"
EXPECT_PROVIDER=0
for arg in "$@"; do
  if [[ "$EXPECT_PROVIDER" -eq 1 ]]; then
    PROVIDER="$arg"
    EXPECT_PROVIDER=0
    continue
  fi
  case "$arg" in
    --model_path|--model_path=*)
      HAS_MODEL_PATH=1
      ;;
    --dry_run|--help|-h)
      SKIP_PKILL=1
      ;;
    --provider)
      EXPECT_PROVIDER=1
      ;;
    --provider=*)
      PROVIDER="${arg#--provider=}"
      ;;
  esac
done

SETUP_CLEANUP_VENV=0
cleanup_partial_venv() {
  if [[ "$SETUP_CLEANUP_VENV" -eq 1 ]]; then
    rm -rf ./.venv
  fi
}
trap cleanup_partial_venv EXIT

NEED_INSTALL=0
if [[ "$PROVIDER" == "local-openai" ]]; then
  if [[ ! -x ./.venv/bin/python || ( ! -f ./.venv/.installed-local-openai && ! -f ./.venv/.installed-litert ) ]]; then
    if [[ -x ./.venv/bin/python ]] && ./.venv/bin/python -c "from google.antigravity import LocalOpenAIAgentConfig, from_bytes" >/dev/null 2>&1; then
      touch ./.venv/.installed-local-openai
    else
      NEED_INSTALL=1
    fi
  fi
else
  if [[ ! -x ./.venv/bin/python || ! -f ./.venv/.installed-litert ]]; then
    if [[ -x ./.venv/bin/python ]] && ./.venv/bin/python -c "import litert_lm; from google.antigravity import LiteRTAgentConfig, from_bytes; assert hasattr(litert_lm, 'ModelInfo')" >/dev/null 2>&1; then
      touch ./.venv/.installed-litert
    else
      NEED_INSTALL=1
    fi
  fi
fi

if [[ "$NEED_INSTALL" -eq 1 ]]; then
  if [[ ! -x ./.venv/bin/python ]] || ! ./.venv/bin/pip --version >/dev/null 2>&1; then
    echo "==> Creating virtual environment (.venv) and installing dependencies..."
    rm -rf ./.venv
    SETUP_CLEANUP_VENV=1
    python3 -m venv .venv
    ./.venv/bin/pip install --upgrade pip -q
  else
    echo "==> Installing missing dependencies into existing .venv..."
  fi
  if [[ "$PROVIDER" == "local-openai" ]]; then
    ./.venv/bin/pip install "google-antigravity>=0.1.24"
    touch ./.venv/.installed-local-openai
  else
    ./.venv/bin/pip install -r requirements.txt
    touch ./.venv/.installed-litert
  fi
  SETUP_CLEANUP_VENV=0
fi
trap - EXIT

if [[ "$SKIP_PKILL" -eq 0 ]]; then
  # Reap any stale localharness left behind by a previous run of this checkout only.
  APP_DIR="$(pwd -P)"
  RESOLVED_PWD_RE="$(python3 -c 'import os, re, sys; print(re.escape(os.path.realpath(sys.argv[1])))' "$APP_DIR")"
  pkill -f "^${RESOLVED_PWD_RE}/\.venv/.*localharness" 2>/dev/null || true
fi

if [[ "$HAS_MODEL_PATH" -eq 0 ]]; then
  if [[ -n "${LITERT_MODEL_PATH:-}" ]]; then
    EXTRA_ARGS+=(--model_path "$LITERT_MODEL_PATH")
  elif [[ -n "${MODEL:-}" ]]; then
    MODEL_LOWER="$(printf '%s' "$MODEL" | tr '[:upper:]' '[:lower:]')"
    EXTRA_ARGS+=(--model_path "$HOME/.litert-lm/models/gemma4-${MODEL_LOWER}/model.litertlm")
  fi
fi

if [[ "${#EXTRA_ARGS[@]}" -gt 0 ]]; then
  exec ./.venv/bin/python -u local_vision_studio.py "${EXTRA_ARGS[@]}" "$@"
else
  exec ./.venv/bin/python -u local_vision_studio.py "$@"
fi
