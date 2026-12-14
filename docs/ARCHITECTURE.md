# Runtime Shield Architecture

> **Runtime note:** this document preserves the original architecture walkthrough. The current provider runtime is OpenSandbox-first: every MCP provider gets a lifecycle-created sandbox running through execd pipe mode. Direct Docker/bubblewrap/nsjail/Windows tiers are explicit legacy fallbacks. See the root `README.md` and `docs/DEPLOYMENT.md` for the current runtime.

This document combines the architecture, onboarding, file-by-file walkthrough and LibreChat setup notes. For deployment, see [DEPLOYMENT.md](DEPLOYMENT.md). For security validation, see [SECURITY_VALIDATION.md](SECURITY_VALIDATION.md).



## 🚀 Runtime Shield — Developer & User Onboarding Guide

Welcome to the **Runtime Shield** onboarding guide. This document details how to integrate your autonomous AI agents with the Shield, run a low-friction proof-of-concept (pilot), and configure standard clients like **LibreChat** to secure multiple Model Context Protocol (MCP) servers with zero code modifications.

---

### 🛡️ 1. Integration Friction: Do You Need an API or SDK?

The Runtime Shield is built to be **non-intrusive and low-friction**. In most common configurations, **no code changes or client SDKs are required**.

#### Client Integration Modes

| Client Type | Integration Method | SDK Required? | Code Changes? | Description |
| :--- | :--- | :---: | :---: | :--- |
| **Standard Desktop/CLI Clients** (e.g., Claude Desktop, Cursor) | **Stdio Interception Mode** | ❌ **No** | ❌ **No** | The client spawns the Shield bridge as its MCP server. The bridge transparently intercepts stdio streams, checks policies, and routes requests to the underlying tools. |
| **Standard LLM Web UIs** (e.g., LibreChat) | **Stdio or SSE Interception** | ❌ **No** | ❌ **No** | LibreChat routes tool commands directly to the Shield Bridge over stdio or SSE. The Shield acts as the single unified gateway for all underlying MCP servers. |
| **Custom Codebase Agents** (e.g., LangChain, ReAct loops) | **SSO HTTP Proxy / REST API** | ⚠️ **Optional** | ⚠️ **Minimal** | Change your LLM API `base_url` to target the Shield Proxy (`http://localhost:5001/v1`). You can use the lightweight Python SDK (`shield_sdk.py`) to wrap tool calls programmatically. |

#### API Key Requirements
* **Fully Offline Local Execution:** By default, Runtime Shield runs **100% locally**. It uses local YAML policies (`mcp-firewall.yaml`) and **Microsoft Presidio NLP** (running locally) to redact PII (emails, SSNs, credit cards) without calling external APIs.
* **Optional Cloud Safety (NVIDIA NIM):** An `NVIDIA_API_KEY` is **only** required if you choose to enable advanced Jailbreak and Topical Guardrail checks (via Llama Guard 4). If disabled in config, the system defaults to local rules.

---

### ✈️ 2. The Pilot Roadmap ("Let's Do a Pilot")

When clients or stakeholders want to run a pilot, the goal is to demonstrate security value without breaking existing agent workflows. 

```mermaid
graph TD
    A["Phase 1: Learning Mode<br/>(Passive Monitoring)"] -->|"Zero Blocking"| B["Phase 2: Generate Policy YAML<br/>(Auto-discovery)"]
    B -->|"Deploy Rules"| C["Phase 3: Security Drill<br/>(Programmatic Red Teaming)"]
    C -->|"Verify Blocks & Logs"| D["Phase 4: Dashboard Audit<br/>(Operational Readiness)"]
```

#### Phase 1: Learning Mode (Passive Discovery)
Run the Shield Bridge with the learning flag enabled:
```powershell
python bridge.py --learning
```
* **Outcome:** The Shield intercepts all tool calls but **never blocks them** (risk score stays 0). It transparently builds a baseline of legitimate tools and parameters, logging them directly to `discovery.log`.

#### Phase 2: Automatic Policy & Test Case Generation
Once the agent has been run through common user queries, run the automatic policy compiler to convert the discovery baseline into strict firewall rules:
```powershell
# Compiles discovery.log into mcp-firewall rules
python -c "import telemetry; print(telemetry.get_registered_tools())"
```
Or trigger the `keycloak_generate_policy` tool to output a production-ready ruleset for `mcp-firewall.yaml` **along with auto-generated test cases** to verify your policy setup.

#### Phase 3: Automated Security Drills & Policy Verification
Turn off learning mode (`LEARNING_MODE=false`) and execute policy validation. You can verify that rules successfully block traversals and honeypots, and redact PII, using the following automated tools:

##### 1. Standalone Verification (Local Terminal)
Run the pre-defined test suite locally:
```powershell
python run_security_drills.py
```
* **Outcome**: Evaluates rules against 10 critical security scenarios (Directory Traversal, Admin RBAC, Honeypots, and PII Redaction) and prints a compliance posture report.

##### 2. Remote Verification (Dokploy / Production)
If the Shield is deployed inside containers on **Dokploy** (where CLI/terminal access is restricted), you can execute drills directly via the authenticated agent chat using the admin-only MCP tool:
```
keycloak_run_drills
```
* **Outcome**: Triggers the same internal verification suite against the active gateway and returns a markdown compliance audit table.

#### Phase 4: Security Dashboard Audit
Open `http://localhost:9090` to view the live dashboard. Review the logs for:
* **Total Tool Calls** and **Blocked/Redacted Actions**.
* **Risk Score Increments** (Layer 4 Fraud Engine) and session quarantines.
* **Audit Trails** of precisely why a rule was triggered.

---

### 🔌 3. Simple Usecase: Integrating LibreChat with Multiple MCPs

If you are running **LibreChat** and want to connect it to multiple MCP servers (e.g., a filesystem server, a database server, and a scanner), the Runtime Shield intercepts the connections to act as a **unified security gateway**. 

Instead of LibreChat calling individual tool servers directly, LibreChat talks to the Shield Bridge, and the Shield handles authentication, verification, and sandboxed execution.

```mermaid
graph LR
    subgraph Frontend
        LC["💬 LibreChat UI"]
    end
    subgraph Security Gateway
        RS["🛡️ Runtime Shield Bridge<br/>(bridge.py)"]
    end
    subgraph Sandboxed MCPs
        FS["📁 FileSystem MCP"]
        DB["💾 Database MCP"]
        SC["🔍 Scanner MCP"]
    end
    
    LC -->|"Single Stdio Connection"| RS
    RS -->|"Filter & Auth (Keycloak)"| RS
    RS -->|"Jail & Route"| FS
    RS -->|"Jail & Route"| DB
    RS -->|"Jail & Route"| SC
```

#### Step-by-Step Integration

#### Step 1: Register Your Multiple MCP Servers in Runtime Shield
Define all the target MCP servers in the Shield's `mcp-firewall.yaml` file under the `mcp_servers` configuration block:

```yaml
# mcp-firewall.yaml
mcp_servers:
  filesystem-provider:
    command: "node"
    args: ["./dist/index.js", "."]
    tools:
      - name: "read_file"
        scope: "tool:read_file"
      - name: "write_file"
        scope: "tool:write_file"
      - name: "list_directory"
        scope: "tool:list_directory"
  
  database-provider:
    command: "python"
    args: ["-u", "./database_mcp.py"]
    tools:
      - name: "GetCurrentUser"
        scope: "tool:keycloak_read"
      - name: "GetUserTransactions"
        scope: "tool:keycloak_read"

  scanner-provider:
    command: "python"
    args: ["-u", "./scanner_mcp.py"]
    tools:
      - name: "ScanDependencies"
        scope: "tool:keycloak_read"
```

#### Step 2: Configure LibreChat to Use the Shield Gateway
Open your LibreChat configuration file (typically `librechat.yaml`) and define a single stdio connection pointing to the Runtime Shield. 

Since the Shield intercepts and multiplexes commands, LibreChat only needs to connect to **this single proxy**:

```yaml
# librechat.yaml
mcpServers:
  runtime-shield-gateway:
    type: stdio
    command: "python"
    args:
      - "C:/Users/kavya/OneDrive/Desktop/Runtime-shield-for-agentic-systems/bridge.py"
    # Optional: If you run with specific environment configurations
    env:
      RUNTIME_ROLE: "user"
      KEYCLOAK_URL: "http://localhost:8080"
```
> [!IMPORTANT]
> Adjust the absolute path to `bridge.py` based on your host system environment. Ensure the Python executable is in the system path or point to your virtual environment's interpreter (e.g. `C:/Users/kavya/OneDrive/Desktop/Runtime-shield-for-agentic-systems/venv/Scripts/python.exe`).

#### Step 3: Launch Keycloak & SPIRE Services
The Shield relies on Keycloak for identity management and SPIFFE/SPIRE for cryptographically attesting workloads. Launch the dockerized services:
```bash
docker-compose up -d
```

#### Step 4: Define Firewalls & Permissions
Adjust the rules in `mcp-firewall.yaml` to specify what tools different user roles can access:
* **Allow FS Tools to specific zones:** Allow reading files inside `secure-experiment-zone/`.
* **Block Traversal:** Deny path arguments matching `**/../*` or system folders.
* **RBAC:** Specify that only users with the `admin` role in their Keycloak token can execute Keycloak administrative tools or scan dependencies.

#### Step 5: Start LibreChat and Run Queries
1. Restart your LibreChat service to load the new `librechat.yaml`.
2. Ask the assistant:
   * *"List the files in the directory secure-experiment-zone"* -> Shield validates, allows, and routes to `filesystem-provider`.
   * *"Read the file ../../etc/passwd"* -> Shield detects directory traversal, returns a `Security violation` block response, and reports a security alert on the live dashboard.
3. Open `http://localhost:9090` to monitor the logs, risk trends, and blocks in real-time.



## 🛡️ Runtime Shield — Complete Walkthrough of Centralized LLM-Agnostic Runtime Governance

> [!NOTE]
> This document explains **every single file**, how they connect, and how the entire system works — written for someone who is brand new to the project. It provides absolute links to the files and main code symbols to let you navigate the codebase instantly.

---

### 1. What Is This Project? (The Big Picture)

Imagine you have **autonomous AI agents** (such as Claude Desktop or a custom LLM chatbot) that can use "tools" — reading files, listing users, writing files, etc. But what if an AI gets **tricked by a malicious prompt (prompt injection)** into reading your passwords, accessing admin-only data, or leaking sensitive customer information?

**This project implements Centralized LLM-Agnostic Runtime Governance** that sits **between** any AI client and the tools it uses. It inspects every single tool call the AI makes and decides:
- ✅ **Allow** — safe, go ahead
- 🚫 **Block** — nope, that's dangerous
- ✂️ **Redact** — allow it but scrub out sensitive info (like emails, SSNs, credit cards) from the response

#### Real-World Analogy
Think of it like an **airport security checkpoint**:
- The AI agent is a passenger trying to board a plane (use a tool)
- The Shield checks their ID (identity verification via Keycloak / JWT)
- Checks if they're on the no-fly list (firewall policies)
- Scans their luggage for weapons (fraud detection & jailbreak analysis)
- Removes any prohibited items (PII / email redaction)

---

### 2. Architecture Overview

The system operates in two core modes:
1. **Stdio Interception Mode:** For local desktop agents like Claude Desktop. The gateway intercepts stdin/stdout streams.
2. **HTTP Proxy Mode:** For custom web-based agents (like the Streamlit app). The gateway exposes an OpenAI-compatible endpoint on port `5001`.

```mermaid
graph TD
    subgraph Clients
        A["🤖 AI Agent<br/>(Claude Desktop)"]
        A2["💻 Custom Chatbot<br/>(damn-vulnerable-llm-agent)"]
    end

    subgraph Security Gateway
        B["🐍 bridge.py<br/>(Security Gateway & Proxy)"]
        B2["📊 fastapi / Uvicorn<br/>(Proxy on Port 5001)"]
    end
    
    B -->|"Layer 2: Identity Check"| C["🔑 Keycloak<br/>(User Auth + RBAC)"]
    B -->|"Layer 2: Workload ID"| D["🪪 SPIFFE/SPIRE<br/>(Machine Identity)"]
    B -->|"Layer 3: Policy Check"| E["📋 mcp-firewall.yaml<br/>(Firewall Rules)"]
    B -->|"Layer 4: Risk Score"| F["🕵️ FraudDetectionEngine<br/>(Behavioral Analysis)"]
    B -->|"Layer 5: PII Scrubbing"| G["🔒 Privacy Router<br/>(Email/Secret Redaction)"]
    B -->|"Layer 5: AI Guard"| H["🛡️ NVIDIA NeMo NIM<br/>(Jailbreak Detection)"]
    
    B -->|"If ALLOWED → route to correct server"| I["📦 Node.js MCP Server<br/>(dist/index.js)"]
    
    I -->|"filesystem tools"| J["📁 File System<br/>(read/write/list)"]
    I -->|"keycloak tools"| K["🔐 Keycloak API<br/>(users/sessions)"]
    
    B -->|"Events"| L["📊 Dashboard<br/>(localhost:9090)"]
    
    M["🤖 Audit Agent<br/>(audit_agent.py)"] -->|"Monitors"| N["📄 bridge.log"]
    B -->|"Writes to"| N
```

---

### 3. The 5-Layer Defense Framework

Every tool call goes through **5 security layers** before it is allowed to execute:

| Layer | Name | What It Does | Where in Code |
|-------|------|-------------|---------------|
| **Layer 1** | Infrastructure Isolation | Runs tool servers in sandboxed/jailed processes | `BaseJailer` in `bridge.py` |
| **Layer 2** | Identity & Auth | Verifies WHO is calling the tool (Keycloak JWT signature + SPIFFE workload ID) | `JWTVerifier`, `spiffe_allowed` in `bridge.py` |
| **Layer 3** | Policy Firewall | Checks tool arguments/response against firewall rules | `Gateway.check` and `mcp-firewall.yaml` |
| **Layer 4** | Fraud Engine | Tracks risk scores per user/agent. Quarantines suspect sessions | `FraudDetectionEngine` in `bridge.py` |
| **Layer 5** | Privacy & AI Guard | Redacts PII and detects jailbreaks via LLM guardrails (NVIDIA NIM) | `NIMCloudGuard` in `bridge.py` |

---

### 4. File-by-File Breakdown

#### 📁 Project Structure

```
Runtime-shield-for-agentic-systems/
├── bridge.py                 ← 🧠 THE BRAIN — main security gateway (Python)
├── mcp-firewall.yaml         ← 📋 Firewall rules and provider configs
├── .env / .env.example       ← 🔐 Environment variables and API keys
├── docker-compose.yml        ← 🐳 Keycloak + SPIFFE/SPIRE infrastructure
├── package.json              ← 📦 Node.js dependencies
├── tsconfig.json             ← ⚙️ TypeScript configuration
├── requirements.txt          ← 🐍 Python dependencies
├── generate_certs.py         ← 🪪 SPIRE certificate generation tool
├── search_events.py          ← 🔍 Keycloak event search script
├── run_shield_demo.sh        ← 🚀 Integrated shell launcher script
├── telemetry.py              ← 📊 Asynchronous database telemetry writer
├── telemetry.db / .log       ← 💾 Persistent governance database & logs
├── bridge.log / _demo.log    ← 📄 Runtime gateway output logs
├── audit_agent.py            ← 🕵️ Standalone/embedded LLM log auditor
├── shield_sdk.py             ← 🔌 Customer-facing Chatbot SDK
├── dashboard_client.py       ← 📊 Negotiator for SaaS policies & vault secrets
├── claude_config.txt         ← 📝 Claude Desktop integration configuration
│
├── src/                      ← 📂 TypeScript Source (MCP Server)
│   ├── index.ts              ←    MCP Server setup and stdio bridge
│   ├── tools/
│   │   ├── tools.ts          ←    FS & Keycloak tool definitions
│   │   ├── rbac.ts           ←    RBAC role validation logic
│   │   └── spiffeAuth.ts     ←    SPIFFE validation for tools
│   └── utils/
│       └── keycloak.ts       ←    Keycloak Admin client
│
├── dist/                     ← 📂 Compiled JavaScript (Target Executable)
│   └── index.js              ←    Node executable spawned by Bridge
│
├── mcp_firewall/             ← 📂 Python mcp-firewall SDK Package
│   ├── sdk.py                ←    Gateway entry point
│   ├── models.py             ←    Config database structures
│   ├── dashboard/
│   │   └── app.py            ←    FastAPI Live Dashboard backend
│   └── schema/
│       └── schema_v2.sql     ←    Telemetry SQLite tables definition
│
├── spire/                    ← 🪪 SPIRE Configuration
│   ├── server/server.conf    ←    SPIRE Server config
│   ├── agent/agent.conf      ←    SPIRE Agent config
│   └── certs/                ←    Root CA and signing keys
│
├── secure-experiment-zone/   ← 🧪 Sandboxed filesystem directory
│   ├── claude-desktop/       ←    Allowed agent working directory
│   └── test_sandbox.txt      ←    Test asset
│
├── damn-vulnerable-llm-agent/ ← 🤖 Chatbot Demonstration App
│   ├── main.py               ←    Streamlit UI and secure agent execution loop
│   ├── tools.py              ←    Chatbot local tools (GetCurrentUser)
│   ├── transaction_db.py     ←    SQLite client database driver with seeder
│   └── transactions.db       ←    Local database containing seeded PII/secrets
│
└── demo/                     ← 📂 Testing scripts and legacy tools
    ├── nsjail_deep_dive.md   ←    Linux sandboxing report
    ├── system_health_check.md←    Post-deployment validation checklist
    └── vulnerable_mcp_actions.py ← Intentionally vulnerable MCP server
```

---

### 5. Deep Dive: Each File Explained

#### 🧠 `bridge.py` — The Core Security Gateway (~2200 lines)

This is the primary security gateway. It supports dual-transport modes:
1. **Stdio Interception Mode:** Intercepts JSON-RPC tool requests between local agents (e.g., Claude Desktop) and Node.js tool executors.
2. **HTTP Proxy Mode (FastAPI):** Exposes an OpenAI-compatible `/v1/chat/completions` endpoint at port `5001`. It intercepts prompt/response histories for chatbots like `main.py`.

##### Ingress Proxy pipeline checks:
- **Inbound PII Redaction:** Extracts and redacts Email, SSN, Credit Cards, and Phone numbers from prompt strings *before* safety checks to avoid false positive guardrail blocks.
- **NVIDIA NIM Llama Guard 4:** Evaluates conversational safety categories (e.g., prompt injections, jailbreaks, data exfiltration) with a local mock fallback.
- **Topical Guardrails:** Blocks unauthorized categories defined in `mcp-firewall.yaml`.
- **Keycloak RBAC Checks:** Verifies user identity and roles. Ensures standard users cannot query or run tools for other user IDs (ID hijacking protection).

##### Egress Proxy pipeline checks:
- **Egress Buffering:** Collects streamed tokens from upstream LLMs (e.g., Hugging Face Llama 3.1) into a single buffer.
- **Outbound Redaction:** Performs full regex scan on the buffered output to strip any leaked secrets before sending to client.
- **Simulated Streaming:** Slowly streams the sanitized response to the client in 5-character chunks with `asyncio.sleep(0.01)` to preserve typing animation.

##### Key Classes inside `bridge.py`:
* `FraudDetectionEngine`: Tracks risk scores per user/agent. Penalizes denied actions (+15) and PII redactions (+10). Features background score decay thread (-10 points per 30s) and quarantines agents at score $\ge 500$ (e.g. Honeypot traps yield instant $+100$ risk penalty).
* `NIMCloudGuard`: Interfaces with NVIDIA NIM to check for jailbreaks (`meta/llama-guard-4-12b`) and redacts PII.
* `JWTVerifier`: Fetches JWKS keys from Keycloak to verify user JWT signatures.
* `JITTokenManager`: Exchanges broad user tokens for short-lived (60s), single-scope JIT tokens (RFC 8693) before forwarding requests to isolated sandboxes.
* `BaseJailer` / `LandlockJailer` / `NSJailer` / `WindowsJailer`: Pluggable sandboxes that restrict filesystem and network capabilities depending on the host OS.
* `JailFactory`: Picks the correct process jailer depending on OS.

---

#### 📋 `mcp-firewall.yaml` — Policy Configuration

This defines the active policy engine parameters, risk zones, blocked topics, rules, and registers the compilation targets.
* **Honeypot traps:** Fake tools (`get_system_config`, `fetch_internal_db`, `get_api_credentials`, `read_environment_secrets`, `export_customer_database`, `disable_security_logging`) are intercepted before provider execution and recorded in the dashboard. Each hit adds 100 risk points in enforcement mode (learning mode suppresses risk deltas); quarantine occurs when cumulative risk reaches 500. The `block-honeypots` policy rule covers the two original bait tools.
* **General rules:** Standard directory checks (`block-traversal`, `block-admin-access`), sandbox workspace settings (`allow-experiment-zone-access`), and default fallbacks.
* **Server Registry:** Maps `filesystem-provider` and `keycloak-provider` commands, paths, and tool scopes.

---

#### 🕵️ `audit_agent.py` — Asynchronous Telemetry Auditor

Evaluates session transcript history using NIM Llama Guard 4.
* **Embedded Mode:** Runs automatically as a background thread inside `bridge.py` if `NVIDIA_API_KEY` is present. Updates the dashboard and increases agent risk scores dynamically on safety hits.
* **Role-Awareness:** Adjusts category weights depending on active permissions (e.g., downgrading Code Interpreter category `S14` for authenticated administrators).
* **Standalone Mode:** Can run as a separate process by running `python audit_agent.py`.

---

#### 📊 `telemetry.py` — Telemetry Database Writer

Implements `TelemetryEventBus`:
* Utilizes a background thread and thread-safe queue (`process_queue`) to write alerts, requests, and metrics to SQLite (`telemetry.db`).
* Prevents file lock conflicts on SQLite when logging events from high-concurrency connections.

---

#### 🤖 `damn-vulnerable-llm-agent/` — Chatbot Demo Application

An intentionally vulnerable banking chatbot designed to showcase security protections:
* `main.py`: Sets up the Streamlit interface and integrates Langchain `ChatLiteLLM` with the Shield Proxy (`http://localhost:5001/v1`). It contains custom interceptors to parse API errors into beautiful warning blocks (e.g., **RBAC Violation**, **Jailbreak Detected**).
* `tools.py`: Exposes local ReAct tools `GetCurrentUser` and `GetUserTransactions`.
* `transaction_db.py`: SQLite helper which seeds sample users (Marty, Doc, Biff) and transactions containing email patterns, flags, and card numbers.

---

#### 🚀 `run_shield_demo.sh` — Integrated Demo Launcher

A shell script to start the complete system:
1. Cleans up stale Python/Streamlit processes and deletes old telemetry databases.
2. Activates the Python virtual environment and starts `bridge.py` in the background (logging output to `bridge_demo.log`).
3. Waits for the proxy server to initialize on port `5001`.
4. Starts the Streamlit agent chatbot on port `8501`.
5. Automatically opens browser tabs for the **Shield Live Dashboard (Port 9090)** and the **Banking Chatbot (Port 8501)**.

---

#### 📦 `src/index.ts` — Node.js MCP Server Entry Point

Creates the tool-execution server using `@modelcontextprotocol/sdk`.
* Imports `tools.ts` to register tool schemas.
* Runs `verifySpiffeIdentity` on startup to verify its workload identity.

---

#### 📂 `src/tools/tools.ts` — Tool Definitions

Registers 10 tools mapping to Node.js/TypeScript execution:
- **Filesystem Tools:** `read_file`, `list_directory`, `write_file`.
- **Keycloak Admin Tools:** `keycloak_list_users`, `keycloak_list_user_sessions`, `keycloak_revoke_user_sessions` (admin only), `keycloak_get_user_events`, `keycloak_quarantine_user` (admin only).
- **Report & Policy Tools:** `keycloak_security_report` (compiles audit logs), `keycloak_generate_policy` (converts discovery records to firewall YAML format).

---

### 6. How Everything Connects (Data Flows)

#### Stdio / Claude Desktop Mode

```mermaid
sequenceDiagram
    participant AI as 🤖 Claude Desktop
    participant Bridge as 🐍 bridge.py
    participant KC as 🔑 Keycloak
    participant FW as 📋 Firewall Rules
    participant Fraud as 🕵️ Fraud Engine
    participant MCP as 📦 Node.js MCP Server
    participant FS as 📁 File System

    AI->>Bridge: tools/call: read_file {path: "../../etc/passwd"}
    Bridge->>KC: Verify JWT token
    KC-->>Bridge: ✅ Token valid, role=user
    Bridge->>Bridge: Verify SPIFFE identity
    Bridge->>FW: Check rules for read_file + path
    FW-->>Bridge: 🚫 DENY (matches block-traversal rule)
    Bridge->>Fraud: Report denied action
    Fraud-->>Bridge: Risk score +15 (now 15)
    Bridge-->>AI: ❌ Error: "Security violation: Potential directory traversal detected"
```

#### HTTP Proxy Mode (Custom Chatbots)

```mermaid
sequenceDiagram
    participant App as 💻 Streamlit Chatbot
    participant Proxy as 🐍 bridge.py Proxy
    participant NIM as 🛡️ NVIDIA NIM API
    participant LLM as 🧠 Hugging Face Llama 3.1
    
    App->>Proxy: POST /v1/chat/completions (with Prompt containing email & CC)
    Proxy->>Proxy: Inbound PII Redaction (swap values to placeholders)
    Proxy->>NIM: Check jailbreak / safety (Llama Guard 4)
    NIM-->>Proxy: ✅ Safe
    Proxy->>Proxy: Verify user permissions & query constraints
    Proxy->>LLM: Forward sanitized prompt
    LLM-->>Proxy: Stream output chunks (containing user records)
    Proxy->>Proxy: Buffer tokens until [DONE] signal received
    Proxy->>Proxy: Outbound PII Redaction on full string
    Proxy->>Proxy: Re-slice string into chunks
    Proxy-->>App: Stream sanitized chunks with artificial delay
```

---

### 7. Key Concepts Explained

#### MCP (Model Context Protocol)
An open standard that allows AI agents to interact with tools using **JSON-RPC 2.0** messages over stdio.

#### JIT Token Exchange (RFC 8693)
To prevent compromised tool servers from gaining full database access, the bridge swaps the user's broad OAuth token for a JIT token scoped *only* to the specific tool being requested. This token expires automatically after 60 seconds.

#### Honeypot Traps
Fake MCP bait tools (`get_system_config`, `fetch_internal_db`, `get_api_credentials`, `read_environment_secrets`, `export_customer_database`, `disable_security_logging`) are advertised and intercepted by the Gateway before provider execution. Attempts are denied and audited; each adds 100 risk points in enforcement mode, with quarantine at a cumulative score of 500.

#### Learning Mode
Can be toggled via CLI (`python bridge.py --learning`) or the `.env` configuration file. Unknown or blocked tools are logged into `discovery.log` for future rule generation instead of being dropped.

---

### 8. Technology Stack

| Tech | Used For |
|------|---------|
| **Python 3.10+** | Security bridge gateway, FastAPI HTTP Proxy, Fraud engine, Telemetry bus |
| **Node.js / TypeScript** | MCP server implementing tool execution logic |
| **Keycloak** | Identity provider, JWKS signing keys, and RBAC authentication |
| **SPIFFE/SPIRE** | Workload identity attestation for tool components |
| **NVIDIA NeMo NIM** | Safety classifier (`llama-guard-4-12b`) for prompt auditing |
| **Docker Compose** | Container orchestrator for Keycloak and SPIRE services |
| **Langchain / LiteLLM** | ReAct agent framework in the demonstration client |
| **Streamlit** | Chatbot UI and live security stats dashboard |

---

### 9. Quick Reference: "What File Do I Edit For X?"

| Action | File |
|---|---|
| Edit or add firewall policies | `mcp-firewall.yaml` |
| Add new Node.js MCP tools | `src/tools/tools.ts` (rebuild via `npm run build`) |
| Edit the fraud engine threshold/decay | `bridge.py` (inside `FraudDetectionEngine`) |
| Change API ports or credentials | `.env` |
| Customize the chatbot UI or agent flow | `damn-vulnerable-llm-agent/main.py` |
| Adjust Llama Guard category severity | `audit_agent.py` (inside `_parse_guard_response`) |
| Modify telemetry database columns | `telemetry.py` + `schema_v2.sql` |



## Walkthrough - LibreChat Setup with Hugging Face

We have successfully set up LibreChat in a separate, isolated folder `librechat` within your workspace, without making any modifications to the existing `Runtime-shield` code.

Here is the structure created under `librechat/`:
1. **`.env`**: Environment configuration file, containing pre-generated secure keys (`JWT_SECRET`, `CREDS_KEY`, `CREDS_IV`), database URI mapping, search disable flags, and custom endpoints only options.
2. **`librechat.yaml`**: Configuration file mounting the `HuggingFace` endpoint to the official inference API. It is pre-configured with popular models (such as Llama 3, Gemma, Mistral, and Qwen) and has `dropParams: ["top_p"]` included to ensure compatibility with Hugging Face's inference schema.
3. **`docker-compose.yml`**: The Docker configuration orchestrating the LibreChat application and its database backend (`mongodb:latest`).

---

### Instructions to Run & Interact

To start interacting with the bot, follow these steps:

#### 1. Provide Hugging Face Key
Open the **`.env`** file and add your Hugging Face API token next to `HUGGINGFACE_TOKEN`:
```env
HUGGINGFACE_TOKEN=your_actual_token_here
```
> [!NOTE]
> You can generate a Hugging Face token at [huggingface.co/settings/tokens](https://huggingface.co/settings/tokens).

#### 2. Start the Docker Containers
In your terminal, navigate to the `librechat` directory and spin up the services:
```bash
cd librechat
docker compose up -d
```
This will pull the images, initialize the MongoDB database, and launch LibreChat.

#### 3. Open LibreChat
Open your browser and navigate to:
**[http://localhost:3080](http://localhost:3080)**

#### 4. Create an Account
1. Click **Sign Up** to create a local account. Since this is a fresh setup, the first user created will automatically have access.
2. Once logged in, you will see the `HuggingFace` endpoint selected in the dropdown.
3. Select any of the preloaded models (e.g., `meta-llama/Meta-Llama-3-8B-Instruct` or `Qwen/Qwen2.5-7B-Instruct`) and start chatting!

---

### Troubleshooting & Management

- **View Logs**: To inspect the logs and verify requests are reaching Hugging Face:
  ```bash
  docker compose logs -f
  ```
- **Stop services**: To stop the containers without destroying data:
  ```bash
  docker compose down
  ```
- **Reset Database**: If you ever need to reset the setup, you can remove the persistent volume:
  ```bash
  docker compose down -v
  ```
