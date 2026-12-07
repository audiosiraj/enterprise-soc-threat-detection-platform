# AI investigation assistant (Phase 10)

The assistant helps an analyst read an incident. It never decides. The code is in
`detection-engine/soc_engine/assistant/`.

**Status:** built and tested with **mock backends only**. A mock backend is a test double: code
writes the answer, and no language model is involved. Choosing a real model is still an open
decision for the project owner:

- the default option is a local model;
- an external API is used only with explicit authorisation.

## Workflow

```
detection -> correlation -> enrichment -> incident report -> assistant -> analyst review
```

The first four steps are the deterministic engine. Their result (priority, severity, confidence
and the false-positive outcome) is the source of truth.

## Guardrails

| Risk | Control |
|---|---|
| Logs reveal names to a model or its provider | Host names, account names, domains, internal IP addresses, SIDs and e-mail addresses become pseudonyms (HOST-1, USER-1, ...). The mapping never leaves the computer. Public indicators stay. |
| Prompt injection: log text gives the model orders | The instructions never contain log text. Log data sits in one JSON block between markers holding a random nonce. Values are shortened and invisible characters are made visible. Text addressed to an AI is reported to the model and to the analyst. |
| The model invents evidence | Every claim must cite event IDs (E1, E2, ...). A claim citing an event that does not exist, or that the model was not shown, moves to "unsupported". |
| The model changes the outcome | The answer has no field for priority or verdict; such a field is ignored and reported. Verdict statements ("is benign", "close the incident") are flagged. |
| The model suggests something harmful | Commands in the answer are flagged. The assistant has no tools and no rights, and nothing it writes is ever run. Containment ideas need analyst approval. |
| AI text is mistaken for evidence | Output goes to `ai-investigation/output/` (git-ignored), apart from the reports. It is labelled "AI-generated - unverified" and always shows the engine's result next to it. |

Pattern checks can be evaded. The real control is that the model has no privileges, and an
analyst reads the cited events.

## Run it

From `detection-engine/`:

```
..\.venv\Scripts\python.exe -m soc_engine.assistant FILE... [--backend mock|mock-fooled] [--incident ID] [--stdout | --json | --show-prompt]
```

- `--show-prompt` prints exactly what a model would receive and sends nothing.
- `mock-fooled` acts like a model that obeys injected instructions. Try it on
  `tests/fixtures/assistant_injection.jsonl` to see the checks catch every effect.
