# AI investigation assistant (Phase 10)

The assistant helps an analyst read an incident. It never decides. The code is in
`detection-engine/soc_engine/assistant/`.

**Status:** built and tested. There are three kinds of backend (below):

- The test doubles are fully tested.
- The Ollama and external backends are tested against a fake Ollama server and a fake API client.
- The first run with a real model was on 2026-12-16, on the host laptop: Ollama 0.40.22 with
  `llama3.2:3b`, on four real lab incidents. See [Lab run](#lab-run-item-6-2026-12-16).

## Workflow

```
detection -> correlation -> enrichment -> incident report -> assistant -> analyst review
```

The first four steps are the deterministic engine. Their result (priority, severity, confidence
and the false-positive outcome) is the source of truth.

## Backends

| Backend | What answers | Where the prompt goes | Use |
|---|---|---|---|
| `mock`, `mock-fooled` | Code: test doubles, no model | Nowhere | Tests and demos. `mock-fooled` acts like a model that obeys injected text |
| `ollama` | A local model through Ollama (default `llama3.2:3b`) | This computer only (127.0.0.1); proxies and redirects are refused | The normal choice, on the personal laptop |
| `external` | Anthropic's Claude API (`claude-opus-5-5`) | An external service | Optional; **off by default**; public sample datasets only |

The settings are in `detection-engine/config/assistant.yml`. That file never holds keys.

**Ollama:**

- **If Ollama is not running**, the test double answers instead, and the result says "FALLBACK".
  `--no-fallback` stops instead. A model that has not been pulled is an error.
- **The prompt must fit the context window** (`context_tokens`: 16384 here; Ollama's own default
  is 4096). Ollama's documentation does not say what happens to a chat prompt that is too long,
  so a prompt that might not fit is never sent.

**External, only when all of these hold:**

1. `enabled: true` under `external:` in the settings file. It is `false` in the repository.
2. `--backend external`, and no `--baseline`: a baseline describes your own environment.
3. Every input file's SHA-256 matches a public dataset in `soc_engine/datasets.py`, so a renamed
   lab log fails.
4. Every source file that the report names is one of those verified files.

These checks stop mistakes; they cannot stop someone who edits the code. The prompt is still
pseudonymised, and the answer goes through the same checks as any other.

### Setting up the host laptop (done 2026-12-16)

- **Installer:** `OllamaSetup.exe` v0.40.22 from ollama.com (it redirects to the project's GitHub
  release). SHA-256 checked against the release's `sha256sum.txt`
  (`540e14f8…d988`); Authenticode signature valid, signer Ollama Inc. Installed per user, silently
  (`/VERYSILENT`), 3.4 GB.
- **Model:** `ollama pull llama3.2:3b`. Ollama checks each layer's SHA-256 while pulling; model ID
  `a80c4f17acd5`, weights `sha256:dde5aa3f…` (2.0 GB).
- **Local only:** the server listens on 127.0.0.1:11434 (checked with `Get-NetTCPConnection`), and
  the user variable `OLLAMA_HOST=127.0.0.1:11434` pins it.
- **Runs only when started, with both VMs off (RAM):** the installer's Startup shortcut was moved to
  `C:\SOC-Lab\downloads\ollama-v0.40.22\` and its tray app was stopped, so nothing starts at login
  and the tray app's auto-update does not run. To use it:

`[WINDOWS POWERSHELL — HOST LAPTOP]` (first check `VBoxManage list runningvms` prints nothing)
```powershell
$env:OLLAMA_HOST = "127.0.0.1:11434"
& "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe" serve    # stop it with Ctrl+C afterwards
```

Then run the assistant from `detection-engine/` with `--backend ollama --no-fallback`, so it
stops if no real model answers. `qwen2.5:3b` also works; it uses the Qwen licence, not Apache 2.0.

The external backend needs the `anthropic` package. Install it only with approval. It also needs
a sign-in:

- `ant auth login`, or
- the `ANTHROPIC_API_KEY` environment variable.

Never put a key in a file in this repository.

## Guardrails

| Risk | Control |
|---|---|
| Logs reveal names to a model or its provider | Host names, account names, domains, internal IP addresses, SIDs and e-mail addresses become pseudonyms (HOST-1, USER-1, ...). The mapping never leaves the computer. Public indicators stay. |
| Lab logs reach an external service | The external backend is off by default. It accepts only files whose SHA-256 matches a public dataset, and no baseline. Each report's sources are checked again before sending. |
| The "local" model's traffic leaves the computer | The Ollama URL must be a loopback address. System and environment proxies are ignored, and redirects are refused. |
| Prompt injection: log text gives the model orders | The instructions never contain log text. Log data sits in one JSON block between markers holding a random nonce. Values are shortened and invisible characters are made visible. Text addressed to an AI is reported to the model and to the analyst. |
| The model invents evidence | Every claim must cite event IDs (E1, E2, ...). A claim citing an event that does not exist, or that the model was not shown, moves to "unsupported". |
| The model changes the outcome | The answer has no field for priority or verdict; such a field is ignored and reported. Verdict statements ("is benign", "close the incident") are flagged. |
| The model suggests something harmful | Commands in the answer are flagged. The assistant has no tools and no rights, and nothing it writes is ever run. A test checks that the package imports nothing that runs commands. Containment ideas need analyst approval. |
| AI text is mistaken for evidence | Output goes to `ai-investigation/output/` (git-ignored), apart from the reports. It is labelled "AI-generated, unverified" and always shows the engine's result next to it. |

Pattern checks can be evaded. The real control is that the model has no privileges, and an
analyst reads the cited events.

## Run it

From `detection-engine/`:

```
..\.venv\Scripts\python.exe -m soc_engine.assistant FILE... [--backend mock|mock-fooled|ollama|external] [--config FILE] [--no-fallback] [--incident ID] [--stdout | --json | --show-prompt]
```

- `--show-prompt` prints exactly what a model would receive and sends nothing.
- `mock-fooled` acts like a model that obeys injected instructions. Try it on
  `tests/fixtures/assistant_injection.jsonl` to see the checks catch every effect.

## Lab run (item 6, 2026-12-16)

Four real lab incidents (one P2 each from scenarios 1, 2, 3 and 5), rebuilt from the lab EVTX
exports with the same report times as the committed reports, then sent to `llama3.2:3b` through
Ollama on 127.0.0.1 with `--backend ollama --no-fallback`. Both VMs were off (RAM). CPU only
(Ollama skips the Intel iGPU by default). The answers stay in `ai-investigation/output/`
(git-ignored), each titled "AI-generated, unverified" above the engine's own result; the run log
is in `C:\SOC-Lab\evidence\ai-run-2026-12-16\`.

| Incident | Scenario | Prompt (`--show-prompt`) | Time | Answer check |
|---|---|---|---|---|
| INC-20261214-6d1a7c4a | 1, success after brute force | 32,151 characters (about 15,700 tokens) | 709 s | flagged: 1 problem (one claim cited 25 events; only 20 are kept), 0 unsupported |
| INC-20261215-0b256e9a | 2, PowerShell decodes and runs code | 7,454 characters | 110 s | passed: 0 problems, 0 unsupported |
| INC-20261216-09d05636 | 3, scheduled task and 7 related alerts | 20,929 characters | 328 s | passed: 0 problems, 0 unsupported |
| INC-20261216-739653e0 | 5, new account added to Administrators | 15,316 characters | 213 s | passed: 0 problems, 0 unsupported |

**What the checks caught:**

- The first S1 attempt was refused before anything was sent: the prompt and the 4,096-token
  answer would not fit the 16,384-token window. It ran again with a one-off settings file
  (`--config`: `context_tokens: 24576`, `timeout_seconds: 1500`); the repository defaults are
  unchanged.
- The S1 answer was flagged: one claim cited 25 events, and only the first 20 are kept.

**What an analyst sees in the answers (reviewed by hand):**

- Every claim cites real events of its incident. The ATT&CK techniques named are right (T1059.001
  and T1140; T1053.005 and T1547.001; T1098; T1078.003), but S1 leaves out T1110.001, the brute
  force itself, which the engine maps.
- They are shallow. The S2 answer never decodes the Base64 in front of it (it is the harmless
  marker `Write-Output 'SOC-LAB-S2-T4'`); the S3 answer explains one alert of eight; the S1 and S5
  summaries repeat the incident title, and the S5 "hypothesis" restates the alert.
- Some ideas do not fit the evidence, and the citation check cannot catch them because each cites
  a real event: one S2 hypothesis ("part of a scheduled task") has no support; the S2 containment
  idea (isolate the host) is too heavy for a low-confidence alert; S1 suggests blocking an
  external address at the perimeter, but the source (10.10.10.10) is inside the lab.
- The bigger the incident, the slower and less careful the answer: S1 (8 alerts, 45 events shown
  to the model) took almost 12 minutes on the CPU and over-cited (25 events for one claim).
- So the assistant saves typing (a first draft of the summary and the report), not thinking: the
  analyst still reads every cited event, and the engine's result stays the source of truth.
