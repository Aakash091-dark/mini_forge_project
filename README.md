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

Install Ollama for Windows from [ollama.com/download/windows](https://ollama.com/download/windows).

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
ollama pull qwen3:8b
ollama run qwen3:8b
# Try: Explain why an insurance claim can be denied because medical records are missing.
# Press Ctrl+C to exit Ollama, then run the project:
python main.py
python evaluate.py
```

Pass `--input "path\to\letters"` to process a different directory. Processing is sequential, and each document's JSON result is printed as soon as it finishes. FastAPI routes, file and SQLite access, audit logging, and Ollama requests use async I/O; CPU-bound redaction, policy checks, and SOP ranking remain synchronous. The agent budget is shared across the batch. `python run.py` remains an equivalent compatibility entry point.

### Selecting and connecting an Ollama model

| Model | When to use |
|---|---|
| `qwen3:8b` | Recommended starting point and default |
| `qwen3:4b` | Machines with limited RAM |
| `qwen3:14b` | Machines with more capable hardware |
| `llama3.1:8b` | Alternative |

Pull the chosen model with `ollama pull <model>` and set `OLLAMA_MODEL=<model>` in `.env`. Ollama serves locally at `http://localhost:11434`. The gateway uses the native `/api/chat` endpoint with the Pydantic response schema as Ollama's `format`, and disables Qwen's thinking output so the response is machine-readable. `OLLAMA_BASE_URL` defaults to `http://localhost:11434`. The gateway retries transient Ollama errors once. Set `LLM_PROVIDER=mock` for offline runs and tests.

Outputs are written to `outbox\`, vault data to `data\vault.sqlite3`, and non-PHI audit events to `logs\audit.jsonl`. These runtime files are ignored by Git.

Start the API with `uvicorn app.main:app --reload`. `POST /process` accepts `{"document_id":"DOC-NEW","text":"..."}`; `POST /batch` processes the configured documents directory. `GET /health` reports service readiness.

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

Verified sample run (offline mock mode): 12/12 documents processed; category, action, and human-review accuracy were each 100%; zero policy denials; total LLM cost $0.00; 11 model calls per batch (the unreadable letter was routed to review without a model call); zero PHI leaks. The checked-in-style local audit currently contains two verification batches, so `python evaluate.py` scans 22 requests cumulatively.

## AI usage

- AI tool: Copilot-assisted coding in VS Code, used to inspect the brief/data pack and implement the application, tests, and documentation.
- Representative prompts: “read miniforge data and document … see what exactly we have to make”; “check everything and make it in fast api and best tech stack”.
- Decisions checked/fixed during implementation: do not index the draft write-off SOP; ignore instructions embedded in letters; do not auto-draft appeals above the configured limit; do not expose PHI in audit or model requests.
- Time spent: not automatically tracked; enter the actual time before submission.
- Review every generated change and be ready to explain it. This document does not claim that a screen recording or repository publication has been completed.

## Submission items still requiring your action

This local workspace is not itself a published GitHub repository. Publish it to your GitHub account, then record a 3–5 minute screen capture showing the batch run and evaluation. Do not commit `.env`, the SQLite vault, audit logs, or generated outbox data.

## Limitations

PHI detection uses Presidio pattern recognizers, context-aware regexes, and the known values from the provided labels. It does not run a machine-learning PERSON recognizer, so this is not a validated clinical PHI detector. The local Ollama server was not called as part of these tests; test mode is offline. This take-home implementation is not production-ready for real patient data: add a validated PHI detection stack, encryption/key management, authentication, deployment hardening, monitoring, retention controls, and a formal privacy/security review before real-world use.
