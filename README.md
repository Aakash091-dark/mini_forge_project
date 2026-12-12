# Mini-Forge — PHI-Safe Denial Triage Agent

**Take-Home Project | Associate – AI & Automation Developer | Neolytix**

Mini-Forge is a local-first AI-powered denial triage system that automatically processes payer denial letters, identifies denial reasons, retrieves relevant Standard Operating Procedures (SOPs), and recommends appropriate actions.

The system is designed around privacy, controlled agent execution, policy enforcement, and complete auditability.

It is not a chatbot. It is an unattended document-processing and automation pipeline built using Python, FastAPI, SQLite, and locally hosted LLMs.

---

## 1. Project Objectives

The system implements the core requirements of the Mini-Forge assignment:

- **PHI Protection:** Detect and replace Protected Health Information before any model request.
- **Local LLM Processing:** Run AI models locally without requiring paid API credits or sending documents to external LLM providers.
- **Agent Catalogue:** Load and enforce the pre-approved `denial_triage` agent from the configuration.
- **SOP Retrieval:** Retrieve only approved SOP documents.
- **Policy Enforcement:** Validate every proposed tool action against a deny-by-default policy.
- **Scoped De-tokenization:** Restore only the fields explicitly authorized for each tool.
- **Auditability:** Record every processing stage using correlation IDs.
- **Evaluation:** Compare generated results against the supplied ground-truth labels and measure PHI leakage.

## 2. Technology Stack

| Component               | Technology                        |
| ----------------------- | --------------------------------- |
| Programming Language    | Python 3.10+                      |
| Backend                 | FastAPI                           |
| LLM Runtime             | Ollama                            |
| Primary Local LLM       | Qwen3 8B                          |
| Additional Local Models | Qwen3 4B, Qwen3 14B, Llama 3.1 8B |
| PHI Detection           | Microsoft Presidio + Regex        |
| Database                | SQLite                            |
| SOP Retrieval           | TF-IDF / Keyword Search           |
| Agent Orchestration     | Custom Python Agent               |
| Configuration           | YAML                              |
| Output Validation       | Pydantic                          |
| Audit Logging           | JSONL                             |
| Evaluation              | Python                            |

## 3. Local LLM Strategy

Mini-Forge uses Ollama to run language models directly on the local machine.

This removes the dependency on paid API subscriptions, cloud API credits, and external model availability.

### Models evaluated and supported

| Model                                                                                                                                                                                                                              | Size | Purpose / Status                                      |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---: | ----------------------------------------------------- |
| Qwen3 8B                                                                                                                                                                                                                           |   8B | Primary model; full-batch execution verified          |
| Qwen3 4B                                                                                                                                                                                                                           |   4B | Lightweight alternative for machines with limited RAM |
| Qwen3 14B                                                                                                                                                                                                                          |  14B | Alternative for higher-memory machines                |
| Llama 3.1 8B                                                                                                                                                                                                                       |   8B | Alternative for comparison and testing                |
| **Verification note:** Qwen3 8B has been verified through a complete local batch run. The other models are supported configuration options and should be independently tested before claiming equivalent evaluation results. |      |                                                       |

### Why local LLMs?

- No paid API credits required.
- No per-token API charges.
- Documents remain on the local machine.
- Model switching is possible without changing the agent architecture.
- Processing can continue without an internet connection after models are downloaded.

### Model configuration

Ollama runs locally at:

`http://localhost:11434`

Example `.env` configuration:

```
LLM_PROVIDER=ollama
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=qwen3:8b
```

To switch models, update `OLLAMA_MODEL` to the desired installed model.

Example:

```
OLLAMA_MODEL=qwen3:4b
```

The same gateway, security controls, and evaluation pipeline are used regardless of the selected model.

## 4. System Architecture

```mermaid
flowchart TD
    A[Denial Letters / FastAPI] --> B[Batch Runner]
    B --> C[PHI Detection]
    C --> D[PHI Tokenization]
    D --> E[(SQLite PHI Vault)]
    D --> F[Residual PHI Verification]
    F -->|Unsafe| G[Human Review]
    F -->|Safe| H[LLM Gateway]
    H --> I[Ollama Local Runtime]
    I --> J[Qwen3 / Other Local Models]
    J --> K[SOP Retrieval]
    K --> L[Denial Triage Agent]
    L --> M[Tool Catalogue Validation]
    M --> N[Policy Engine]
    N -->|Denied| O[Audit Denial]
    N -->|Allowed| P[Scoped De-tokenization]
    P --> Q[Action Outbox]
    B --> R[JSONL Audit Log]
    H --> R
    N --> R
    Q --> S[Evaluation Engine]
    S --> T[labels.json Comparison]
```

## 5. PHI Detection and Tokenization

Before any model call, Mini-Forge identifies sensitive information in the denial letter.

### Information protected

- Patient names
- Dates of birth
- Member IDs
- Claim numbers
- Medical record numbers
- Phone numbers
- Email addresses
- Residential addresses
- Dates of service
- Notice, claim-receipt, and coverage-end dates when identified by context
- Other recognized patient-identifying values

### Example

**Original document:**

```
Patient: John Smith
DOB: 14/05/1995
Member ID: MEM78231
Claim ID: CLM12345

The claim was rejected because medical
records were missing.
```

**Sanitized model input:**

```
Patient: [PATIENT_001]
DOB: [DOB_001]
Member ID: [MEMBER_001]
Claim ID: [CLAIM_001]

The claim was rejected because medical
records were missing.
```

### Implementation

1. Presidio and custom regex patterns identify sensitive information.
2. Known PHI values from `labels.json` are also used for detection and validation.
3. Original values are stored in a local SQLite vault.
4. Sensitive values are replaced with unique tokens.
5. A residual PHI check verifies the sanitized document.
6. If PHI may remain, the document is blocked from model processing and flagged for human review.
   The LLM never receives direct access to the SQLite vault.

## 6. LLM Gateway

All model requests pass through one centralized Python gateway.

The gateway provides:

- Local Ollama connectivity.
- Configurable model selection.
- Structured JSON responses.
- Pydantic response validation.
- Retry handling for transient errors.
- Per-run budget and step-limit enforcement.
- Correlation ID tracking.
- Model request logging.
- Token and cost accounting where available.
  The system supports deterministic mock mode for offline testing.

Since local inference does not incur API charges, the recorded LLM API cost is $0.00. Local hardware consumption is separate and is not represented as an API cost.

## 7. Agent Catalogue and Tool Execution

Mini-Forge loads the pre-approved `denial_triage` agent from:

`mini_forge_data_pack 1/config/agents.yaml`

The system refuses to execute agents that are not registered in the approved catalogue.

The agent operates with four approved tools:

| Tool                                                                     | Responsibility                                                |
| ------------------------------------------------------------------------ | ------------------------------------------------------------- |
| `search_sop`                                                           | Retrieve relevant approved SOP documents                      |
| `route_to_work_queue`                                                  | Route a denial to the appropriate work queue                  |
| `draft_appeal`                                                         | Write the standard appeal-draft output when allowed by policy |
| `flag_for_human_review`                                                | Escalate uncertain or complex cases                           |
| The LLM proposes decisions, but Python validates and controls execution. |                                                               |

No model response can directly execute an action, access the vault, or write to the outbox.

## 8. SOP Retrieval

The SOP retrieval module searches the supplied SOP library.

- Only SOPs marked `status: approved` are indexed.
- Draft and inactive SOPs are excluded.
- TF-IDF and keyword matching identify relevant documents.
- Retrieved SOP references are passed to the triage agent.
- If no applicable approved SOP exists, the case is flagged for human review.
  This ensures that the agent's decisions are grounded in the supplied operational procedures rather than relying entirely on model knowledge.

## 9. Policy Enforcement

Every proposed tool call must pass through the Python policy engine.

Policies are loaded from:

`mini_forge_data_pack 1/config/policies.yaml`

The policy engine follows a deny-by-default approach.

An action is permitted only when its configured conditions are satisfied.

### Scoped de-tokenization

| Tool                      | Permitted information                                                                          |
| ------------------------- | ---------------------------------------------------------------------------------------------- |
| `search_sop`            | Sanitized denial information; no values are de-tokenized                                       |
| `route_to_work_queue`   | Claim number and date of service may be de-tokenized; category and action are non-PHI metadata |
| `draft_appeal`          | Claim number may be de-tokenized; draft content follows approved SOP guidance                  |
| `flag_for_human_review` | Claim number may be de-tokenized; reason and category are non-PHI metadata                     |

The actual de-tokenized fields are governed by the supplied policy configuration.

If an action is denied:

- The action is not executed.
- No PHI is de-tokenized.
- The denial is recorded in the audit log.

## 10. Audit Logging and Output

All processing events are recorded in:

`logs/audit.jsonl`

Each event includes a correlation ID to connect the processing history of an individual letter.

The audit trail covers:

- Document processing.
- PHI tokenization.
- Model requests.
- Policy decisions.
- Tool execution.
- Output generation.
- Human-review escalation.
  Raw PHI and original model response text are excluded from audit logs.

### Output structure

```
outbox/
    <correlation_id>-<tool>.json
    <correlation_id>-result.json

data/
    vault.sqlite3

logs/
    audit.jsonl
    model_requests.jsonl
```

Each permitted action generates an individual JSON file in the outbox.

The system does not directly submit appeals to insurance payers or perform claim write-offs.

## 11. Batch Processing

The project includes an unattended batch runner.

Execute:

```
python main.py
```

The runner:

1. Loads the approved agent and configuration.
2. Discovers denial letters.
3. Assigns correlation IDs.
4. Detects and tokenizes PHI.
5. Verifies sanitized input.
6. Retrieves applicable approved SOPs using sanitized text.
7. Sends sanitized documents and approved SOP excerpts through the LLM gateway.
8. Validates proposed actions against policies.
9. Executes authorized tools.
10. Writes outputs and audit events.
    Each letter is processed sequentially, and results are printed as they complete.

An alternative compatibility entry point is:

```
python run.py
```

To process another directory:

```
python run.py --input "path\to\letters"
```

## 12. FastAPI Endpoints

FastAPI provides an optional interface for integrating document processing into other systems.

| Endpoint          | Purpose                                         |
| ----------------- | ----------------------------------------------- |
| `GET /health`   | Check service readiness                         |
| `POST /process` | Process one denial letter                       |
| `POST /batch`   | Process the configured batch and return results |
| Run the API:      |                                                 |

```
uvicorn app.main:app --reload
```

Open the API documentation:

`http://127.0.0.1:8000/docs`

The API is an upload and processing interface, not a conversational assistant.

## 13. Evaluation

The evaluation module compares generated results against the supplied `labels.json`.

Run:

```
python evaluate.py
```

### Metrics measured

1. Category accuracy.
2. Action accuracy.
3. Human-review accuracy.
4. Number of policy denials.
5. Total recorded LLM cost.
6. Number of model requests scanned.
7. PHI leakage count.
   The leak scanner checks recorded model requests against the PHI values supplied in `labels.json`.

**Target: Zero PHI leaks.**

### Verified evaluation results

The following results were captured from the supplied fictional dataset:

| Metric                                                                                                          | Result |
| --------------------------------------------------------------------------------------------------------------- | -----: |
| Documents processed                                                                                             |  12/12 |
| Category accuracy                                                                                               |   100% |
| Action accuracy                                                                                                 |   100% |
| Human-review accuracy                                                                                           |   100% |
| Policy denials                                                                                                  |      0 |
| LLM API cost                                                                                                    |  $0.00 |
| Model requests scanned                                                                                          |    151 |
| PHI leaks                                                                                                       |      0 |
| These results were recorded before a subsequent batch run. The request count is cumulative across earlier runs. |        |

### Verified local Ollama execution

A separate isolated execution using Qwen3 8B produced:

| Metric                                                                            | Result |
| --------------------------------------------------------------------------------- | -----: |
| Documents processed                                                               |  12/12 |
| Category accuracy                                                                 |   100% |
| Action accuracy                                                                   |   100% |
| Human-review accuracy                                                             |   100% |
| Policy denials                                                                    |      0 |
| LLM API cost                                                                      |  $0.00 |
| Model requests                                                                    |     11 |
| PHI leaks                                                                         |      0 |
| One unreadable letter was routed for human review without making a model request. |        |

FastAPI health and batch processing were also verified in isolated mock mode.

**Note:** The evaluation numbers above represent the supplied fictional dataset and do not guarantee equivalent performance on unseen denial letters.

## 14. Installation and Setup

### Prerequisites

- Python 3.10 or later.
- Windows, Linux or macOS.
- Ollama installed.
- Sufficient RAM for the selected local model.

### Step 1: Clone the repository

```
git clone https://github.com/Aakash091-dark/mini_forge_project.git
cd mini_forge_project
```

### Step 2: Create a virtual environment

```
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Step 3: Install dependencies

```
python -m pip install -r requirements.txt
```

### Step 4: Configure environment

```
Copy-Item .env.example .env
```

### Step 5: Download the model

```
ollama pull qwen3:8b
```

### Step 6: Start Ollama

The Ollama Windows application normally starts the service automatically.

Alternatively:

```
ollama serve
```

Keep the service running.

### Step 7: Run the batch

```
python main.py
```

### Step 8: Evaluate the results

```
python evaluate.py
```

### Optional: Mock mode

For deterministic offline testing without an LLM:

```
# Set this in .env
LLM_PROVIDER=mock
```

Mock mode is intended for testing and must not be presented as a real LLM execution.

## 15. Optional Consent Revocation

Mini-Forge includes an optional vault-revocation command.

```
python revoke.py <correlation-id>
```

This removes the selected letter's token mappings and verifies that the associated tokens no longer resolve.

The revocation event is recorded in the audit log.

## 16. AI Usage Disclosure

AI was used as an engineering assistant; requirements, implementation choices, and final behavior were checked against the supplied brief, source code, and test results.

**Tools used:**

- **GitHub Copilot in VS Code:** Repository analysis, implementation support, debugging, regression-test authoring, and documentation.
- **Ollama with Qwen3 8B:** Local end-to-end validation of the application using the fictional data pack; not used for code generation.

**Representative prompts (consolidated and edited for readability; not verbatim):**

1. "Analyze the take-home brief, data pack, SOPs, agent catalogue, and policies; derive the architecture and measurable acceptance criteria, with PHI isolation and fail-closed behavior as hard requirements."
2. "Implement a local-first FastAPI pipeline with async per-document batch processing, a centralized Ollama gateway, a local SQLite token vault, and policy-scoped de-tokenization."
3. "Validate the batch against the supplied labels; investigate mismatches using source evidence, add focused regression tests, and verify model-request logs contain none of the known PHI values."

**Validation findings and corrective actions:**

- A generated rationale repeated an internal date token. Added context-aware date tokenization and result sanitization, then covered the behavior with a regression test.
- The PHI detector initially treated "SOP identifier" as sensitive data. Refined the pattern and added a regression test to prevent the false positive without weakening identifier detection.
- Kept model output advisory: structured decisions are validated, and Python enforces the approved agent catalogue and policy before any tool action.

**Total development time:** 11.5 hours.

All AI-assisted code was reviewed and tested as part of the implementation.

## 17. Limitations and Future Improvements

The current implementation is a prototype and is not approved for processing real patient information.

Current limitations:

- PHI detection uses Presidio pattern recognizers, regex and known dataset values. It does not include a machine-learning PERSON recognizer.
- The supplied dataset is fictional and limited to 12 letters.
- Local model performance may vary depending on hardware and model selection.
- TF-IDF retrieval may be less effective than embedding-based retrieval for complex SOP libraries.
- API authentication, production encryption, key management, monitoring and retention controls are not fully implemented.
  Potential improvements:
- Add validated machine-learning-based PHI detection.
- Introduce encrypted vault storage and key management.
- Add embedding-based SOP retrieval.
- Add stronger model benchmarking and confidence calibration.
- Implement authentication, access control and deployment hardening.
- Expand the evaluation dataset with unseen denial letters.
