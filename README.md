# ⚡ DAST-Agent v1.0

> **A Production-Grade, Autonomous, Multi-Agent Dynamic Application Security Testing (DAST) System**

DAST-Agent is an intelligent security scanner that mimics the workflows of a human penetration tester. Instead of mindlessly blasting payloads, it uses **7 specialized language-model-driven agents** to observe, understand, plan, execute, and verify attacks.

## 🌟 Key Features

* **🧠 Multi-Agent Architecture:** Specialized AI agents handle specific phases of the kill chain (Recon, Planning, Exploit, Verification, Analysis).
* **🕸️ Javascript-Rendered Crawling:** Uses Playwright to render SPA frameworks (React, Streamlit, Vue), capture XHR/fetch API calls, and interact with the DOM dynamically.
* **🔐 Interactive Authentication:** Automatically detects login forms, prompts for credentials, and injects session tokens/cookies for authenticated deep-scanning.
* **🛡️ Scope Enforcer:** A centralized proxy layer that ensures all HTTP traffic strictly adheres to rate limits (token bucket) and scope boundaries, actively blocking out-of-scope or private IP traffic.
* **📦 Auto-Repo Analysis:** Can auto-detect linked GitHub/GitLab repositories from the live app, clone them, and synthesize API routes, secrets, and database queries from the source code directly into the attack pipeline.
* **🤖 LLM-Driven Adaptability:** Uses LLMs not just for reporting, but to dynamically suggest and execute follow-up tests based on initial scan findings (Phase 3.5).
* **🎯 Deep Endpoint Testing:** Exhaustively tests every discovered endpoint, auto-probing common API parameters (`id`, `token`, `user`, etc.) and injecting JSON body payloads.

---

## 🏗️ Architecture & Data Flow

Our system uses an **Observe-Decide-Act** loop driven by the Coordinator Agent. 

### The 7 Agents
1. **`DASTCoordinator`**: The orchestrator. Manages the pipeline, budgets, and state.
2. **`ReconAgent`**: Drives `BrowserCrawler` (Playwright) and `RepoAnalyzer` (Git) to map the attack surface.
3. **`PlannerAgent`**: Uses the `RiskProfiler` and Unified Schema to build an ordered `AttackPlan`.
4. **`ScannerAgent`**: Instantiates and executes specific attack modules (XSS, SQLi, CSRF, etc.).
5. **`ExploitAgent`**: Attempts to confidently exploit vulnerabilities to prove impact.
6. **`AnalyzerAgent`**: Correlates findings, strips duplicates, and filters False Positives.
7. **`ReportGenerator`**: Produces rich CLI outputs and JSON/HTML reports.

### The Attack Pipeline Data Flow
```mermaid
graph TD
    A["Phase 1: Recon (httpx)"] --> B["Phase 1.5: Browser Crawl (Playwright)"]
    B --> C["Phase 1.7: Auto-Repo Clone & Source Analysis"]
    C --> D["Phase 1.8: Per-Endpoint Missing-Auth Checks"]
    D --> E{"Login Form Found?"}
    
    E -->|Yes| F["Phase 1.6: Interactive Login (Extract Cookies)"]
    E -->|No| G
    F --> G["Phase 2: Planner builds AttackSequence"]
    
    G --> H["Phase 3: Scanner executes Attack Modules"]
    
    H --> I["Phase 3.5: LLM Analyzes Results → Suggests New Tests"]
    I --> J["Phase 4: Exploit Verification"]
    
    J --> K["Phase 5: False Positive Filtering"]
    K --> L["Final Report Generation"]
```

### Intelligence Modules
* **`BrowserCrawler`**: Spins up headless Chromium, interacts with the DOM, grabs `<form>` inputs (via `name` or `aria-label`), and captures `/api/` network requests + POST bodies.
* **`RepoAnalyzer`**: Uses regex/AST to find hardcoded secrets, database schemas, and framework-specific API routes.
* **`RiskProfiler`**: Analyzes endpoints to determine which attack modules (XSS, SQLi, IDOR, SSRF, CSRF, Secure Headers, Auth Bypass) apply.

---

## 🛠️ Developer Guide: How to Extend the Agent

### 1. Project Structure
```text
DAST-Agent/
├── main.py                    # Entry point / CLI
├── core/
│   ├── models.py              # Central data structures (ScanResult, Finding, EndpointInfo)
│   ├── llm_provider.py        # Centralized LLM interface (OpenAI, Ollama, Gemini)
│   ├── scope_enforcer.py      # Rate limiting & domain locking HTTP wrapper
│   ├── agents/                # The 7 AI Agents
│   ├── intelligence/          # Crawlers, analyzers, inferrers
│   └── attacks/               # Attack modules
```

### 2. Creating a New Attack Module
All attack modules live in `core/attacks/` and inherit from `BaseAttack`. `BaseAttack` automatically handles HTTP routing through `ScopeEnforcer` and JSON/Query param injection.

**Steps:**
1. Create a new file (e.g., `core/attacks/ssti.py`).
2. Inherit from `BaseAttack`.
3. Provide `name`, `display_name`, `cwe_id`, and `owasp_category`.
4. Implement `get_payloads()`.
5. Implement `detect_vulnerability(result: AttackResult, payload: str) -> bool`.

```python
from .base_attack import BaseAttack, AttackResult

class SSTIAttack(BaseAttack):
    name = "ssti"
    display_name = "Server-Side Template Injection"
    cwe_id = "CWE-1336"
    
    def get_payloads(self, mutation_level: str = "medium") -> list[str]:
        return ["${7*7}", "{{7*7}}", "<%= 7*7 %>"]

    def detect_vulnerability(self, result: AttackResult, payload: str) -> bool:
        # If the math resolved in the response body, it's vulnerable
        return "49" in result.response_body and payload not in result.response_body
```
*(The module will automatically be discovered and loaded by `ScannerAgent` if applicable).*

### 3. Understanding State (Unified Schema)
All raw intelligence (URLs, params, repo paths, tech stack) is merged into the **`UnifiedSchema`** (see `schema_inferrer.py`). 

* `EndpointInfo`: Represents a testable endpoint. It has a `parameters` list.
* `attack_sequence`: A list constructed by the Planner Agent dictating exactly which `module` tests which `EndpointInfo`.

---

## 🚀 Quick Start

DAST-Agent supports two modes:
- **Simple Mode**: Direct execution using Python threads (no external dependencies)
- **Enterprise Mode**: Distributed scanning with Celery workers, Redis, PostgreSQL

### Simple Mode (Recommended for Testing)

#### Prerequisites
* Python 3.10+
* Playwright browsers: `playwright install chromium`

#### Environment Setup
Copy `.env.example` to `.env` and configure your LLM provider (Ollama, OpenAI, or Gemini).

```bash
# Example .env configuration
LLM_PROVIDER=openai
OPENAI_API_KEY=sk-your-key
OPENAI_MODEL=gpt-4o
```

#### Running a Scan
Run against an application. If the app uses JS/React/Streamlit, the browser crawler will automatically parse it. If credentials are required, it will prompt you interactively in the CLI.

```bash
# CLI scan
python main.py --url https://target.app --scan-type standard

# API server (simple mode)
python main.py --api --port 8000
```

**Include Repository Analysis:**
Force the agent to clone a repository and cross-reference API routes and secrets:
```bash
python main.py --url https://target.app --repo https://github.com/user/repo
```

### Enterprise Mode (Production Deployment)

Enterprise mode enables:
- **Distributed Scanning**: Multiple Celery workers for parallel attack execution
- **Persistent Storage**: PostgreSQL for scan results and audit logs
- **State Management**: Redis for distributed state and checkpointing
- **RBAC & Governance**: Role-based access control and audit ledgers
- **SARIF Output**: CI/CD-compatible security reports
- **Human-in-the-Loop**: Approval workflows for high-risk actions

#### Prerequisites
* Docker & Docker Compose
* 4GB+ RAM recommended

#### Setup & Run
```bash
# 1. Configure environment
cp .env.example .env
# Edit .env with your API keys and settings

# 2. Start full stack (PostgreSQL, Redis, API, Workers)
cd docker
docker compose up -d

# 3. Check status
docker compose ps
docker compose logs -f api

# 4. Access API
curl http://localhost:8000/
# Shows: "mode": "enterprise (Celery)"

# 5. Submit scan via API
curl -X POST http://localhost:8000/scan/quick \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -d '{"target_url": "https://target.app", "scan_type": "standard"}'

# 6. Get results
curl http://localhost:8000/scan/{scan_id}/results \
  -H "X-API-Key: your-api-key"
```

#### Enterprise Architecture
```
┌─────────────┐      ┌──────────────┐      ┌─────────────┐
│  API Server │─────>│ Redis Broker │<─────│ Celery      │
│  (FastAPI)  │      │   (Celery)   │      │ Workers x2  │
└─────────────┘      └──────────────┘      └─────────────┘
       │                                           │
       │             ┌──────────────┐             │
       └────────────>│  PostgreSQL  │<────────────┘
                     │  (Findings)  │
                     └──────────────┘
```

#### Production Features
- **SARIF Export**: `GET /scan/{scan_id}/results?format=sarif`
- **Webhook Notifications**: Jira, Slack, PagerDuty integration
- **Kubernetes Ready**: See `k8s/` directory for manifests
- **Auto-scaling**: HPA configured for worker pods
