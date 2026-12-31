<div align="center">

<img src="assets/banner.svg" alt="Antigravity Local Vision Studio: On-device multimodal vision and automatic KV prefix caching with Gemma 4 (LiteRT-LM)" width="100%" />

<br/>

[![Google Antigravity SDK](https://img.shields.io/badge/Google_Antigravity_SDK-%3E%3D0.1.24-3186FF?style=for-the-badge)](https://pypi.org/project/google-antigravity/)
[![LiteRT-LM](https://img.shields.io/badge/Gemma_4_(LiteRT--LM)-%3E%3D0.19.1-24C1E0?style=for-the-badge)](https://pypi.org/project/litert-lm/)
[![100% On-Device](https://img.shields.io/badge/100%25_On--Device-Zero_API_Keys-00B95C?style=for-the-badge)](#quickstart)

</div>

---

**Antigravity Local Vision Studio** is a standalone, single-file multimodal web app and CLI. Its studio shell UI is pre-baked HTML/CSS/JS served by Python's stdlib `http.server`, while all on-device multimodal generation and multi-turn edits inside the studio are powered at runtime by [`google-antigravity`](https://pypi.org/project/google-antigravity/) (`>= 0.1.24`) and [`litert-lm`](https://pypi.org/project/litert-lm/) (`>= 0.19.1`). It runs Gemma 4 on-device with zero cloud API keys and zero frontend build step, turning UI sketches, wireframes, or screenshots into sandboxed HTML/CSS previews while demonstrating automatic multi-turn KV prefix caching.

## Video Walkthrough

![Antigravity Local Vision Studio Walkthrough](assets/demo.gif)

> **Full 1080p walkthrough video (silent, with burned-in captions):** [`assets/demo.mp4`](assets/demo.mp4) (`1920x1080`, 30 fps, `2m 16s`, `3.61 MB`; inline preview [`assets/demo.gif`](assets/demo.gif) is `1200x675`, 5 fps, `4.55 MB`; link opens the GitHub file page for download).
> Recorded end to end against unmodified `local_vision_studio.py` using `LiteRTAgentConfig` (`google-antigravity` 0.1.24, `litert-lm` 0.20.1) and official `litert-community/gemma-4-E2B-it-litert-lm` (`gemma-4-E2B-it.litertlm`, staged at `~/.litert-lm/models/gemma4-e2b/model.litertlm`) on a CPU-only 96-vCPU x86_64 Linux machine with no GPU attached (`--backend cpu --vision_backend cpu`, `--cache_dir ~/.litert-lm/cache`). Long CPU startup and inference waits (>10s) are sped up 4x to 12x and noted in the captions; all UI interactions, Turn 2 warm Time to First Token (TTFT), and session reset play at 1x.

---

## What It Demonstrates

1. **On-Device Multimodal Vision (`LiteRTAgentConfig`, `from_bytes()`, `types.Image.from_file()`)**:
   Upload, drag-and-drop, or paste a PNG or JPEG image (or click one of three built-in visual starters) to generate a self-contained HTML/CSS page locally. Headless `--image` mode uses `types.Image.from_file()` directly from the terminal.
2. **Automatic Multi-Turn KV Prefix Caching**:
   Keeps one persistent `Agent` session open across follow-up edits so `LiteRTAgentConfig` reuses its in-memory KV cache automatically instead of re-prefilling the image and conversation history on every turn. A pinned TTFT comparison bar compares Turn 1 (cold multimodal prefill) against Turn 2 (warm prefix cache).
3. **Live Reasoning & HTML Streaming (`response.chunks`)**:
   Streams `types.Thought` reasoning blocks and `types.Text` output over Server-Sent Events (SSE), updating the **HTML Code** tab live as tokens arrive and rendering the sandboxed **Preview** iframe when the turn completes.
4. **Live SDK Call Inspector**:
   The **SDK Call** tab shows a copy-pasteable `LiteRTAgentConfig` setup and the per-turn `agent.chat()` calls executed behind the UI. `cache_dir` lines (with `os.path.expanduser()` and `os.makedirs(..., exist_ok=True)`) appear only when `--cache_dir` is passed, and `--cache_dir` plus any model paths outside `~/.litert-lm/models/` are shown as sanitized placeholders rather than literal host paths.

### Verified Walkthrough Measurements (Gemma 4 E2B on CPU)

Measured live during the walkthrough recording in [`assets/demo.mp4`](assets/demo.mp4) on a CPU-only 96-vCPU x86_64 Linux machine with no GPU attached, using `gemma-4-E2B-it.litertlm` (`~/.litert-lm/models/gemma4-e2b/model.litertlm`) with `--backend cpu --vision_backend cpu` and `--cache_dir ~/.litert-lm/cache`. Startup and reset timings were measured by the recording harness rather than printed inside the app UI (startup excludes the preceding `--dry_run` check, which completed in `0.96s`).

| Step | Measured Result | What Happened |
| :--- | :--- | :--- |
| **Startup + Warmup** | `12.04s` | Initialized persistent `LiteRTAgentConfig` session from server launch to HTTP 200 on `127.0.0.1:8765`, excluding `--dry_run` (measured by recording harness) |
| **Turn 1 (Cold Prefill)** | **TTFT `23.08s`** (`192.87s` total) | Encoded 33,405 B PNG via `from_bytes()`, streamed `2,482` thought chars + dark-theme HTML preview |
| **Turn 2 (KV Prefix Cache Warm)** | **TTFT `6.39s`** (`193.30s` total) | Follow-up light-theme + stacked `pip install` quickstart snippet edit in the same persistent `Agent` session (`1,556` thought chars): **`72.3% faster` (`3.6x`)** TTFT |
| **Reset Session** | `10.07s` | Exited `Agent` context, cleared KV cache and temp state, restored `Ready · Cold Session` (measured by recording harness) |

Hardware accelerators (such as Apple Silicon Metal or NVIDIA CUDA GPUs) reduce prefill and decode latency compared to CPU-only execution.

---

## Requirements

| Requirement | Details |
| :--- | :--- |
| **Python** | Python 3.11+ recommended (`litert-lm` 0.21.0 requires Python 3.11+; Python 3.10 is still supported via `litert-lm` 0.20.1). |
| **LiteRT-LM wheels** | For `--provider litert`, `litert-lm-api` (0.21.0+) publishes desktop wheels for Apple Silicon macOS (`macosx_12_0_arm64`), Linux (`manylinux_2_27_x86_64`, `manylinux_2_27_aarch64`), Windows x64 (`win_amd64`), and Windows ARM64 (`win_arm64`, Python 3.11+). Intel Macs (`x86_64`) and Windows ARM64 on Python 3.10 do not have `litert-lm-api` wheels; on those machines, use `--provider local-openai` to connect via `LocalOpenAIAgentConfig` to a local OpenAI-compatible server on `localhost` such as Ollama or LM Studio (`google-antigravity` publishes wheels for all of them; no cloud API key is used). |
| **Shell / OS** | `./run.sh` requires Bash (macOS or Linux). On Windows, run commands in PowerShell or Command Prompt using `.venv\Scripts\python local_vision_studio.py` on a single line without `\` line continuations. |
| **Memory & Disk** | ~2.5 GB (`2.48 GB`) disk space for the default Gemma 4 E2B checkpoint (`gemma-4-E2B-it.litertlm`). Larger Gemma 4 vision checkpoints (`E4B`, `12B`, `26B-A4B`, `31B`) use `3.36 GB` to `20.13 GB` of disk space and require proportionally more unified memory or GPU VRAM (see [Using Other Gemma 4 Vision Checkpoints](#using-other-gemma-4-vision-checkpoints)). |
| **Hugging Face** | No Hugging Face account or token is required. Gemma 4 checkpoints are ungated under the Apache License 2.0. |

On macOS, if `litert-lm import` fails with an SSL certificate error, install `certifi` in the same environment and run `export SSL_CERT_FILE=$(.venv/bin/python -c "import certifi; print(certifi.where())")` before retrying.

---

## Quickstart

### 1. Clone and install dependencies

```bash
git clone https://github.com/google-gemma/cookbook.git
cd cookbook/apps/antigravity-local-vision-studio
python3 -m venv .venv
.venv/bin/pip install -U -r requirements.txt
```

On macOS or Linux, you can also run `./run.sh --dry_run` to create `.venv` and install `requirements.txt` automatically on Python 3.10+. Passing `--provider local-openai` to `./run.sh` installs only `google-antigravity>=0.1.24` and skips `litert-lm` (for running against a local OpenAI-compatible server on `localhost` such as Ollama or LM Studio, still 100% local with no cloud API key). On Windows, replace `.venv/bin/...` with `.venv\Scripts\...` (for example, `python -m venv .venv` followed by `.venv\Scripts\pip install -U -r requirements.txt`).

### 2. Import the Gemma 4 E2B LiteRT-LM vision checkpoint

Import the compact Gemma 4 E2B checkpoint (~2.5 GB, CPU or GPU; end-to-end tested in `assets/demo.mp4`):

```bash
.venv/bin/litert-lm import \
  --from-huggingface-repo=litert-community/gemma-4-E2B-it-litert-lm \
  gemma-4-E2B-it.litertlm gemma4-e2b
```

> If you previously cached an older text-only checkpoint with the same filename, delete the stale cached file under `~/.litert-lm/cache/huggingface/litert-community/` before re-running `litert-lm import`.

### 3. Launch Antigravity Local Vision Studio

**To reproduce the walkthrough (Gemma 4 E2B on CPU at `http://127.0.0.1:8765`):**

```bash
./run.sh --backend cpu --vision_backend cpu --cache_dir ~/.litert-lm/cache
```

Alternatively, launch on GPU (on Gemma 4 E2B, pass `--vision_backend gpu` explicitly so the vision encoder also runs on GPU instead of defaulting to CPU):

```bash
./run.sh --backend gpu --vision_backend gpu
```

Alternatively, invoke the virtual environment Python directly with an explicit checkpoint path:

```bash
.venv/bin/python local_vision_studio.py \
  --model_path ~/.litert-lm/models/gemma4-e2b/model.litertlm \
  --backend cpu \
  --vision_backend cpu \
  --cache_dir ~/.litert-lm/cache
```

### Other Modes

```bash
# Validate SDK configuration without loading model weights:
.venv/bin/python local_vision_studio.py --dry_run

# One-shot headless CLI turn using types.Image.from_file():
.venv/bin/python local_vision_studio.py \
  --image path/to/sketch.png \
  --prompt "Build a responsive landing page from this wireframe."

# Still 100% local (no OpenAI cloud API): connect via LocalOpenAIAgentConfig
# to a local OpenAI-compatible server already running on localhost (Ollama,
# LM Studio, or vLLM). Replace --model with your server's exact vision tag.
./run.sh --provider local-openai \
  --model gemma4:e2b \
  --base_url http://localhost:11434/v1
```

### Using Other Gemma 4 Vision Checkpoints

Quickstart defaults to **Gemma 4 E2B** (`gemma4-e2b`), which runs on both CPU and GPU. On machines with sufficient unified memory or discrete GPU VRAM, you can import larger Gemma 4 vision checkpoints (unified or GPU-specific `-gpu.litertlm`) and launch them with `MODEL=<alias>`:

| Model | Disk Size | Hugging Face Repo & Vision Checkpoints | Import Alias & GPU Launch |
| :--- | :---: | :--- | :--- |
| **Gemma 4 E2B** *(default)* | `2.48 GB` *(unified)*<br>`2.39 GB` *(GPU-specific)* | [`litert-community/gemma-4-E2B-it-litert-lm`](https://huggingface.co/litert-community/gemma-4-E2B-it-litert-lm)<br>`gemma-4-E2B-it.litertlm` or `gemma-4-E2B-it-gpu.litertlm` | `gemma4-e2b`<br>`./run.sh --backend gpu --vision_backend gpu` |
| **Gemma 4 E4B** | `3.49 GB` *(unified)*<br>`3.36 GB` *(GPU-specific)* | [`litert-community/gemma-4-E4B-it-litert-lm`](https://huggingface.co/litert-community/gemma-4-E4B-it-litert-lm)<br>`gemma-4-E4B-it.litertlm` or `gemma-4-E4B-it-gpu.litertlm` | `gemma4-e4b`<br>`MODEL=e4b ./run.sh --backend gpu --vision_backend gpu` |
| **Gemma 4 12B** | `6.41 GB` *(GPU-specific)*<br>`6.88 GB` *(unified)* | [`litert-community/gemma-4-12B-it-litert-lm`](https://huggingface.co/litert-community/gemma-4-12B-it-litert-lm)<br>`gemma-4-12B-it-gpu.litertlm` or `gemma-4-12B-it.litertlm` | `gemma4-12b`<br>`MODEL=12b ./run.sh --backend gpu --vision_backend gpu` |
| **Gemma 4 26B A4B** *(MoE)* | `16.66 GB` *(GPU-specific)*<br>`16.91 GB` *(unified)* | [`litert-community/gemma-4-26B-A4B-it-litert-lm`](https://huggingface.co/litert-community/gemma-4-26B-A4B-it-litert-lm)<br>`gemma-4-26B-A4B-it-gpu.litertlm` or `gemma-4-26B-A4B-it.litertlm` | `gemma4-26b`<br>`MODEL=26b ./run.sh --backend gpu --vision_backend gpu` |
| **Gemma 4 31B** | `20.13 GB` *(GPU-specific)* | [`litert-community/gemma-4-31B-it-litert-lm`](https://huggingface.co/litert-community/gemma-4-31B-it-litert-lm)<br>`gemma-4-31B-it-gpu.litertlm` | `gemma4-31b`<br>`MODEL=31b ./run.sh --backend gpu --vision_backend gpu` |

For example, to import and launch **Gemma 4 12B** (GPU-specific):

```bash
.venv/bin/litert-lm import \
  --from-huggingface-repo=litert-community/gemma-4-12B-it-litert-lm \
  gemma-4-12B-it-gpu.litertlm gemma4-12b

MODEL=12b ./run.sh --backend gpu --vision_backend gpu --cache_dir ~/.litert-lm/cache
```

> **Choosing a checkpoint variant:** See each [`litert-community`](https://huggingface.co/litert-community) model card on Hugging Face for current platform coverage, backend guidance (unified vs. `-gpu.litertlm`), and minimum `litert-lm` version requirements.

---

## CLI Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--provider` | `litert` | Local backend: `litert` (in-process on-device `LiteRTAgentConfig`) or `local-openai` (`LocalOpenAIAgentConfig` talking to a local OpenAI-compatible HTTP server on `localhost`, such as Ollama or LM Studio; never OpenAI's cloud API). |
| `--model_path` | `~/.litert-lm/models/gemma4-e2b/model.litertlm` | Path to local `.litertlm` checkpoint (`litert` provider). |
| `--backend` | `gpu` | LiteRT accelerator backend for text generation (`gpu`, `cpu`, `npu`). |
| `--vision_backend` | `auto` | LiteRT accelerator backend for the vision encoder (`auto`, `gpu`, `cpu`, `npu`). |
| `--cache_dir` | *(empty)* | Optional directory for LiteRT compiled shader/weight caches (created automatically if missing; not created under `--dry_run`). |
| `--model` | `gemma-4-E2B-it` | Model name for `--provider local-openai` (local server on `localhost`). |
| `--base_url` | `http://localhost:11434/v1` | Base URL for `--provider local-openai` (local server on `localhost`). |
| `--port` | `8765` | Loopback TCP port on `127.0.0.1` (`0` selects an ephemeral port). |
| `--no_open` | `false` | Start the web server without opening the system browser. |
| `--image` | *(empty)* | Run a single headless multimodal CLI turn on a local PNG or JPEG image file (`<= 6 MB`). |
| `--prompt` | *(empty)* | Prompt text paired with `--image` (applies only with `--image`; uses a built-in default when omitted). |
| `--dry_run` | `false` | Validate SDK config and exit without loading the model (does not require `--model_path` to exist). |

When launching with `./run.sh` without an explicit `--model_path`, you can also set `LITERT_MODEL_PATH` to point to a specific `.litertlm` file (or set `MODEL` to resolve `~/.litert-lm/models/gemma4-<MODEL>/model.litertlm`).

---

## Architecture & Security Design

```text
Browser (http://127.0.0.1:8765/)
  ├── Session Cookie (HttpOnly, SameSite=Strict) + CSRF Token (X-CSRF-Token)
  ├── POST /api/chat   ──► Magic-byte image check (PNG/JPEG, <= 6 MB)
  │                    ──► Persistent Agent(LiteRTAgentConfig)
  │                          • BuiltinTools.none() + policy.deny_all()
  │                          • Turn 1: agent.chat([prompt, from_bytes(...)])
  │                          • Turn 2+: same session reuses KV prefix cache
  │                    ◄── SSE stream: types.Thought + types.Text + TTFT metrics
  ├── GET /api/preview/<token>
  │                    ◄── Isolated sandboxed CSP (script-src 'none'; sandbox)
  │                        rendered inside <iframe sandbox="">
  ├── GET /api/preview/<token>?download=1
  │                    ◄── Prepends strict <meta http-equiv="Content-Security-Policy">
  └── POST /api/reset  ──► Closes Agent context, clears KV cache & temp state
```

Key security invariants covered by the unit test suite:
- **Loopback-only server**: Binds strictly to `127.0.0.1` with per-process random session cookie, `X-CSRF-Token` validation, request size caps, and rate limiting.
- **Least-privilege agent**: Runs with `BuiltinTools.none()`, `enable_subagents=False`, `AgentBehavior.MINIMAL`, and `[policy.deny_all()]`, so the local model cannot invoke shell or filesystem tools.
- **Isolated preview rendering**: Model-generated HTML is served from an authenticated same-origin `/api/preview/<token>` route with `script-src 'none'` and `sandbox` CSP headers inside `<iframe sandbox="">`, and downloaded HTML has a strict CSP `<meta>` tag prepended to block script execution even when opened via `file://`.
- **Magic-byte image validation**: Allows only PNG and JPEG images up to 6 MB, rejecting unsupported formats (such as SVG, WebP, and BMP) and mismatched headers or extensions before passing bytes to `from_bytes()` (web uploads) or calling `Image.from_file()` (CLI `--image` mode).

---

## Project Structure & Tests

```text
antigravity-local-vision-studio/
├── local_vision_studio.py            # Self-contained web app, SSE server, HTML/JS UI, and CLI
├── run.sh                            # Auto-bootstrapping launcher (.venv + dependencies)
├── requirements.txt                  # google-antigravity>=0.1.24, litert-lm>=0.19.1
├── tests/
│   └── test_local_vision_studio.py   # Hermetic unit & HTTP security suite (stdlib unittest)
├── assets/
│   ├── banner.svg                    # Project banner
│   ├── demo.gif                      # Inline walkthrough preview
│   └── demo.mp4                      # Full 1080p30 captioned walkthrough video
├── LICENSE                           # Apache License 2.0
└── NOTICE
```

Run the hermetic test suite (no model weights or network required):

```bash
.venv/bin/python -m unittest discover -s tests -v
```

---

## Honest Limitations

- **First-launch shader compilation**: The first GPU launch on a new machine compiles LiteRT-LM shaders and can take 1 to 2 minutes. Passing `--cache_dir` (or using LiteRT-LM's default cache next to `model_path`) speeds up subsequent launches.
- **CPU vs. GPU speed**: Gemma 4 E2B works on CPU-only machines for testing (about 3.2 minutes per full HTML generation on a 96-vCPU x86_64 Linux host in `assets/demo.mp4`, with 6s to 23s TTFT); hardware accelerators (such as Apple Silicon Metal or NVIDIA CUDA GPUs) provide significantly lower latency.
- **Token usage telemetry**: `LiteRTAgentConfig` currently does not emit OpenAI-style token usage counts from `litert-lm`, so the UI focuses on live wall-clock TTFT, turn duration, and cold vs. cached speedup rather than synthetic token estimates.
- **Single-user local session**: Designed for single-developer local use on `127.0.0.1`; concurrent chat requests return HTTP `409 Conflict` while a turn is streaming.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE); see [`NOTICE`](NOTICE).

---

This is not an officially supported Google product. This project is not eligible for the [Google Open Source Software Vulnerability Rewards Program](https://bughunters.google.com/open-source-security).
