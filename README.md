# Mini-Forge: PHI-Safe Denial Triage

Mini-Forge is a local-first FastAPI service and unattended batch runner for payer denial letters. It tokenizes PHI into a local SQLite vault, classifies only sanitized text, checks every tool call against the supplied deny-by-default policy, and writes scoped action outputs and JSONL audit events.

## What is included

- The 12 fictional source letters, SOP library, approved agent catalogue, policy file, and labels remain in `mini_forge_data_pack 1\`.
- `/process` accepts a single letter as JSON; `/batch` runs the configured local documents unattended.
- `python main.py` runs the configured batch, printing a start event and each result as soon as that letter finishes; `python evaluate.py` compares the results with `labels.json`.
- The gateway supports local Ollama; deterministic `mock` mode remains available for offline tests.
- The FastAPI API is an optional upload surface; it is not a chat interface.

## Run locally

Requires Python 3.10+.

Install Ollama for Windows from [ollama.com/download/windows](https://ollama.com/download/windows). Ollama must be running locally; the Windows app normally starts its service automatically. If it is not running, start it separately before running the batch.

```powershell
# From the project root
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
ollama pull qwen3:8b
python main.py
python evaluate.py
```

If the Ollama service is not already running, open the Ollama Windows app (or start `ollama serve` in a separate PowerShell window) and leave it running while Mini-Forge runs. Pass `--input "path\to\letters"` to process a different directory. Processing is sequential, and each document's JSON result is printed as soon as it finishes. FastAPI routes, file and SQLite access, audit logging, and Ollama requests use async I/O; CPU-bound redaction, policy checks, and SOP ranking remain synchronous. The agent budget is shared across the batch. `python run.py` remains an equivalent compatibility entry point.

To run the optional API, start `uvicorn app.main:app --reload`, then open `http://127.0.0.1:8000/docs`. `GET /health` checks readiness, `POST /process` accepts one JSON letter, and `POST /batch` processes the configured documents directory.

### Selecting and connecting an Ollama model

| Model | When to use |
|---|---|
| `qwen3:8b` | Recommended starting point and default |
| `qwen3:4b` | Machines with limited RAM |
| `qwen3:14b` | Machines with more capable hardware |
| `llama3.1:8b` | Alternative |

Pull the chosen model with `ollama pull <model>` and set `OLLAMA_MODEL=<model>` in `.env`. Ollama serves locally at `http://localhost:11434`. The gateway uses the native `/api/chat` endpoint with the Pydantic response schema as Ollama's `format`, and disables Qwen's thinking output so the response is machine-readable. `OLLAMA_BASE_URL` defaults to `http://localhost:11434`. The gateway retries transient Ollama errors once. Set `LLM_PROVIDER=mock` for offline runs and tests.

Outputs are written to `outbox\`, vault data to `data\vault.sqlite3`, and non-PHI audit events to `logs\audit.jsonl`. These runtime files are ignored by Git.

Optional vault-consent revocation: run `python revoke.py <correlation-id>` to delete that letter's token mappings and verify they no longer resolve.

## Architecture

```mermaid
flowchart LR
  A[Letters / FastAPI] --> B[PHI detector and tokenizer]
  B --> C[(Local SQLite token vault)]
  B --> D[Presidio and regex leak guard]
  D --> E[Local Ollama gateway]
  E --> F[Approved SOP search]
  F --> G[Catalogue-constrained triage agent]
  G --> H[Deny-by-default policy engine]
  H --> I[Scoped de-tokenization]
  I --> J[JSON action outbox]
  B -. correlation ID .-> K[JSONL audit]
  E -. sanitized requests and usage .-> K
  H -. decisions .-> K
  J --> L[Evaluation against labels.json]
```

### PHI safety and policy boundaries

The tokenizer replaces label-known PHI and common labeled patient, birth-date, member, claim, service-date, email, phone, address, MRN, and identifier patterns before the gateway is called. It also uses Presidio's pattern recognizers. Dates are tokenized when identified as birth, service, notice, claim-receipt, or coverage-end dates, or found in the labeled values; arbitrary dates are not replaced solely because they look like dates. Original values remain in SQLite keyed by correlation ID; Ollama receives neither the vault nor outbox. A residual scan fails closed and routes the document for human review without sending the letter to a model. The same guard checks every serialized model request; audit events never contain raw input or model response text.

The approved agent catalogue is loaded at runtime. SOP retrieval indexes only SOP files whose front matter is `status: approved`; drafts are ignored. The agent cannot invoke tools outside its catalogue. The policy engine checks each tool call before execution; only fields explicitly listed for that tool are restored from the vault. Denied actions are audited and never de-tokenized. No tool submits to a payer or writes off a claim.

Ollama receives a fixed system prompt and Pydantic-validated JSON response. The model only proposes a classification/action; Python validates the SOP reference, agent tool catalogue, and each tool against YAML policy before any execution. Routing receives only claim number/date of service plus category/action; appeal drafting receives only claim number and approved appeal text; human review receives claim number and reason. No model response can directly access the vault, database, or outbox.

## Evaluation results

Run `python evaluate.py` after processing the data pack. The report includes category accuracy, action accuracy, human-review accuracy, policy denials, total recorded model cost, and a scan of all recorded model requests for the PHI values in `labels.json`. Expected bundled-data behavior is 12 documents, zero PHI leaks, and $0 cost in mock mode. Accuracy is calculated from generated result files and is not hard-coded; see the command output for measured values.

Captured evaluation (`python .\evaluate.py`, 2026-12-12; run before the subsequent batch):

| Metric | Result |
|---|---:|
| Documents labeled / processed | 12 / 12 |
| Category accuracy | 100% |
| Action accuracy | 100% |
| Human-review accuracy | 100% |
| Policy denials | 0 |
| Total recorded LLM cost | $0.00 |
| Model requests scanned | 151 |
| PHI leaks | 0 (target met) |

The 151 requests are cumulative across earlier runs in the configured request log. Because the pasted `python main.py` run followed this evaluation, run `python .\evaluate.py` again to refresh the latest results and request count.

Verified local Ollama run (`qwen3:8b`, isolated temporary vault/outbox/audit paths): 12/12 documents processed; category, action, and human-review accuracy were each 100%; zero policy denials; total recorded LLM cost $0.00; 11 model requests (the unreadable letter was routed to review without a model call); zero PHI leaks. FastAPI `/health` and `/batch` were also checked in isolated mock mode, processing all 12 letters with the same accuracy and zero leaks. `python evaluate.py` scans all request records in the configured request log, so its request count can include earlier runs.

## AI usage

- AI tools: GitHub Copilot in VS Code assisted with reading the brief/data pack, implementation, debugging, tests, and documentation. Ollama with `qwen3:8b` was used locally to validate the denial-triage flow; it was not used to write the code.
- Key prompts: “Read the Mini-Forge data and take-home document and identify exactly what we have to build”; “Build it in FastAPI and choose the best tech stack”; “Make the whole project async and stream each document result as it finishes.”
- What AI got wrong and fixes: an early Gemini setup returned HTTP 404, so the gateway was corrected to Ollama’s native `/api/chat` interface and tested locally. A model explanation exposed the internal `[DATE_003]` placeholder; context-aware date tokenization and output sanitization now prevent that token from appearing in results, with a regression test. A PHI pattern also incorrectly flagged “SOP identifier”; the pattern was refined and tested.
- Total time spent: 11.5 hours.
- Review every generated change and be ready to explain it. This document does not claim that a screen recording or repository publication has been completed.

## Submission items still requiring your action

The `origin` GitHub remote is configured, but this README update is still uncommitted. Commit and push the final changes, verify reviewer access, then record a 3–5 minute screen capture showing the batch run and evaluation. Do not commit `.env`, the SQLite vault, audit logs, or generated outbox data.

## Limitations

PHI detection uses Presidio pattern recognizers, context-aware regexes, and the known values from the provided labels. It does not run a machine-learning PERSON recognizer, so this is not a validated clinical PHI detector. The unit tests use deterministic mock responses; a separate full-batch run was verified with the local Ollama model using only the fictional bundled data. This take-home implementation is not production-ready for real patient data: add a validated PHI detection stack, encryption/key management, authentication, deployment hardening, monitoring, retention controls, and a formal privacy/security review before real-world use.
