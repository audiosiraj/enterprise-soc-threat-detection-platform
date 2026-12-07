# AI investigation assistant (Phase 10)

The assistant helps an analyst read an incident. It never decides. The code is in
`detection-engine/soc_engine/assistant/`.

**Status:** built and tested. There are three kinds of backend (below):

- The test doubles are fully tested.
- The Ollama and external backends are tested against a fake Ollama server and a fake API client.
- The first run with a real model happens on the personal laptop. Ollama is not installed on the
  university laptop.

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

### Setting up the personal laptop (later)

Install Ollama from https://ollama.com. Then, in the laptop's shell (to be confirmed in Phase 13):

```
ollama pull llama3.2:3b
ollama list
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
| AI text is mistaken for evidence | Output goes to `ai-investigation/output/` (git-ignored), apart from the reports. It is labelled "AI-generated - unverified" and always shows the engine's result next to it. |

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
