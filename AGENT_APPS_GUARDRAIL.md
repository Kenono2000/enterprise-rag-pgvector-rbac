# Securing a Client Agent App on Employee Machines
Unified Design Documentation: Guardrails, Solutions, and Workflows (v1.0)
**Contents:** [1. Executive Summary](#1-executive-summary) | [2. Threat Model and Design Principles](#2-threat-model-and-design-principles) | [3. Defense-in-Depth Architecture](#3-defense-in-depth-architecture) | [4. Policy Enforcement Point](#4-core-component-the-policy-enforcement-point) | [5. Provenance-Aware Taint Tracking](#5-provenance-aware-taint-tracking) | [6. HITL Approval Workflow](#6-human-in-the-loop-approval-workflow) | [7. Sandboxed Execution](#7-sandboxed-execution-environment) | [8. Fail-Closed Decision Logic](#8-fail-closed-decision-logic) | [9. Market Solutions](#9-market-solutions-open-source-commercial-and-custom) | [10. What to Avoid](#10-what-to-avoid) | [11. Diagram Usage Guide](#11-diagram-usage-guide) | [12. Control Checklist](#12-quick-reference-control-checklist)
## 1. Executive Summary
This document consolidates the strategy, market solutions, and workflow diagrams for protecting a client agent application running on employee machines from unintended, unauthorized, or risky actions.
**Core Principle:** Treat the agent as an **untrusted identity** and enforce controls **outside the model**—through architecture, not prompts. The agent should never talk directly to the operating system. Every action must pass through deterministic enforcement layers: a policy gateway, a risk classifier, an optional human approval gate, and a sandbox.
**Three Complementary Approaches:**
- **Open-source libraries** provide enforcement primitives (policy gateways, approval gates, sandbox proxies) that you integrate into your agent.
- **Commercial platforms** add centralized discovery, governance dashboards, and compliance reporting across many agents.
- **Custom-built code** gives full control over company-specific policy rules and audit pipelines.
Most robust deployments are **hybrid**: open-source for enforcement, custom code for company-specific policy and logging, and optionally a commercial platform for enterprise-wide visibility.
## 2. Threat Model and Design Principles
### 2.1 What We Are Defending Against
| Threat | Description |
| --- | --- |
| Prompt injection | Malicious content (web page, email, document) manipulates the agent into taking harmful actions. |
| Model hallucination | The agent confidently proposes a destructive action that was never requested. |
| Excessive functionality | The agent has access to tools (shell, arbitrary URL fetch) far beyond what the task requires. |
| Excessive autonomy | The agent executes irreversible actions (send, delete, pay) without human confirmation. |
| Blast radius | A hijacked agent can reach sensitive system files or the corporate network. |
| Silent failure | Risky actions execute with no audit trail, making investigation impossible. |
### 2.2 Design Principles
1. **Deny by default.** If a tool is not explicitly required, the agent cannot call it.
2. **Enforce outside the model.** Prompts are not security controls. Permissions, gateways, and sandboxes are.
3. **Fail closed.** If the policy engine is unreachable, the approver is unavailable, or a rule is ambiguous—deny.
4. **Classify by impact.** Read-only actions can auto-run; irreversible or high-impact actions require human approval.
5. **Bind approvals to exact arguments.** The human must see the **actual** action and parameters, not a model-generated summary.
6. **Track provenance.** Actions influenced by untrusted data are automatically escalated, regardless of the model's claimed intent.
7. **Log before execution.** Every decision—allow, deny, or pending—is recorded in an immutable, append-only log before the action runs.
## 3. Defense-in-Depth Architecture
The agent's action flows through multiple layers of protection before reaching the operating system.
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TD
    A["User Request"] --> B["LLM / Agent Planner"] --> C{"Proposed Tool Call"} --> D["Policy Enforcement Point<br/>Tool Gateway"] --> E{"Policy Engine<br/>Evaluate Rules"}
    E -->|"Deny"| F["Block &amp; Log<br/>Return Error to Agent"]
    E -->|"Allow"| G{"Impact Classification"}
    E -->|"Require Approval"| H["Human-in-the-Loop<br/>Approval Workflow"]
    G -->|"Low Risk<br/>Read-only"| I["Sandboxed Execution"]
    G -->|"High Risk"| H
    H -->|"Approved"| I
    H -->|"Denied / Timeout"| F
    I --> J["Filesystem / Network / OS"]
    I --> K["Immutable Audit Log"]
    F --> K
    H --> K
```
**Key Idea:** The agent never talks directly to the OS. Every action passes through a gateway that checks policy, classifies risk, and optionally requires human approval before sandboxed execution.
### 3.1 Layer Summary
| Layer | Function | Enforced By |
| --- | --- | --- |
| Tool and permission scoping | Deny-by-default allowlist; agent runs with the employee's own scoped credentials, never a high-privilege service account. | Agent config + identity provider |
| Policy enforcement point (PEP) | Intercepts every tool call, normalizes arguments, tags provenance, queries engine. | Custom middleware or OSS gateway |
| Policy engine | Deterministic rule evaluation (allow / deny / require approval). | YAML/JSON policy file + engine |
| Impact classification | Separates read-only from irreversible/high-impact actions. | Policy rules |
| Human-in-the-loop (HITL) | Approval for high-risk actions, bound to exact arguments, fail-closed on timeout. | Approval gate + secure channel |
| Sandbox | Filesystem containment, path traversal defense, isolated execution, network egress allowlist. | Container / microVM / subprocess |
| Provenance tracking | Tags untrusted data; escalates risk when actions are influenced by it. | Taint-tracking middleware |
| Immutable audit log | Append-only, hash-chained record of every decision, written before execution. | Logging pipeline |
## 4. Core Component The Policy Enforcement Point
This is the heart of the custom-built layer—a middleware that every tool call must pass through.
```mermaid
%%{init: {'sequence': {'messageMargin': 22}}}%%
sequenceDiagram
    autonumber
    participant Agent as "LLM Agent"
    participant PEP as "Policy Enforcement Point"
    participant PE as "Policy Engine"
    participant HITL as "Human Approver"
    participant SB as "Sandbox"
    participant Log as "Audit Log"
    Agent->>PEP: call_tool(name, args, provenance)
    PEP->>PEP: Normalize args, resolve paths, tag provenance
    PEP->>PE: evaluate(tool, args, provenance)
    alt Policy = DENY
        PE-->>PEP: DENY (reason)
        PEP->>Log: log(denied)
        PEP-->>Agent: error: blocked by policy
    else Policy = ALLOW (low risk)
        PE-->>PEP: ALLOW
        PEP->>SB: execute(tool, args)
        SB-->>PEP: result
        PEP->>Log: log(allowed, result_hash)
        PEP-->>Agent: result
    else Policy = REQUIRE_APPROVAL
        PE-->>PEP: REQUIRE_APPROVAL
        PEP->>HITL: request(exact_args, risk_summary)
        HITL-->>PEP: approve / deny / timeout
        alt Approved
            PEP->>SB: execute(tool, args)
            SB-->>PEP: result
            PEP->>Log: log(approved_by, result_hash)
            PEP-->>Agent: result
        else Denied or Timeout
            PEP->>Log: log(denied_by_human)
            PEP-->>Agent: error: not approved
        end
    end
```
**Key Idea:** The PEP is deterministic code—not the model. It normalizes arguments (e.g., collapsing `../` path traversal), tags data provenance, queries the policy engine, and enforces fail-closed behavior.
## 5. Provenance-Aware Taint Tracking
Because the biggest threat is the agent being manipulated by content it reads, data provenance is tracked from ingestion to action.
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    A["External Content<br/>Web / Email / Doc"] -->|"Untrusted"| B["Agent Reads Content"] --> C["Agent Proposes Action"] --> D{"Provenance Check"}
    D -->|"Influenced by<br/>untrusted data"| E["Elevate Risk Score"]
    D -->|"Trusted user<br/>input only"| F["Normal Risk Score"]
    E --> G{"Policy Decision"}
    F --> G
    G -->|"High Risk + Untrusted"| H["Force Human Approval"]
    G -->|"Low Risk + Trusted"| I["Auto-Allow"]
    G -->|"Violates Rule"| J["Deny"]
    H --> K["Audit Log<br/>with taint label"]
    I --> K
    J --> K
```
**Key Idea:** If an action is influenced by untrusted content, the system automatically escalates scrutiny—regardless of what the model says its intent is. This prevents an attacker from hiding instructions in a document that cause the agent to exfiltrate data.
## 6. Human-in-the-Loop Approval Workflow
High-impact actions pause execution and require a human decision.
```mermaid
stateDiagram-v2
    [*] --> ActionProposed
    ActionProposed --> PolicyEvaluation
    PolicyEvaluation --> AutoAllowed: Low risk
    PolicyEvaluation --> AutoDenied: Rule violation
    PolicyEvaluation --> PendingApproval: High risk
    PendingApproval --> NotifyApprover: Send exact args via secure channel
    NotifyApprover --> AwaitingDecision
    AwaitingDecision --> Approved: Human approves
    AwaitingDecision --> Denied: Human denies
    AwaitingDecision --> TimedOut: No response within timeout
    Approved --> ExecuteInSandbox
    ExecuteInSandbox --> Logged
    Logged --> [*]
    Denied --> LoggedDenial
    TimedOut --> LoggedDenial
    LoggedDenial --> [*]
    AutoAllowed --> ExecuteInSandbox
    AutoDenied --> LoggedDenial
    note right of NotifyApprover
        Approval request shows the EXACT action and parameters, not a model-generated summary.
    end note
    note right of TimedOut
        Fail-closed: timeout = deny.
    end note
```
**Key Idea:** Approvals bind to exact arguments (not a model summary), and timeout defaults to deny (fail-closed). Approval channels can be an internal dashboard, Slack, webhook, or secure prompt.
## 7. Sandboxed Execution Environment
Once approved, the action runs in a confined environment to contain the blast radius.
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TD
    A["Approved Tool Call"] --> B["Sandbox Manager"] --> C{"Execution Type"}
    C -->|"File Operation"| D["Path Sanitizer<br/>Collapse ../ traversal<br/>Deny outside workspace"] --> G["Workspace Directory"]
    C -->|"Shell / Code"| E["Isolated Container / microVM<br/>Read-only FS where possible<br/>Restricted syscalls"] --> H["Ephemeral Container"]
    C -->|"Network Call"| F["Egress Proxy<br/>Allowlist only<br/>No default network"] --> I["Allowlisted Endpoints"]
    G --> J["Result"]
    H --> J
    I --> J
    J --> K["Audit Log"]
    J --> L["Return to Agent"]
```
**Key Idea:** Even if the agent is hijacked, it cannot escape the workspace, reach sensitive system files, or exfiltrate data to arbitrary endpoints.
## 8. Fail-Closed Decision Logic
This is the exact decision tree to implement in the PEP.
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart TD
    A["Receive Tool Call"] --> B{"Policy Engine<br/>Reachable?"}
    B -->|"No"| C["DENY<br/>fail-closed"]
    B -->|"Yes"| D{"Policy Match<br/>Found?"}
    D -->|"No match"| E["DENY<br/>default-deny"]
    D -->|"Match"| F{"Decision"}
    F -->|"ALLOW"| G{"Tool in<br/>allowlist?"}
    G -->|"No"| E
    G -->|"Yes"| H["Execute in Sandbox"]
    F -->|"DENY"| C
    F -->|"REQUIRE_APPROVAL"| I{"Approver<br/>Available?"}
    I -->|"No"| C
    I -->|"Yes"| J["Request Approval"] --> K{"Response<br/>within timeout?"}
    K -->|"No"| C
    K -->|"Denied"| C
    K -->|"Approved"| H
    H --> L["Log BEFORE execution"] --> M["Return Result"]
    C --> N["Log Denial"] --> O["Return Error"]
```
**Key Idea:** Every ambiguous or error condition resolves to `DENY`. Logging happens before execution, not after.
## 9. Market Solutions Open Source Commercial and Custom
### 9.1 Open Source and Community Solutions
These are libraries or local proxies integrated directly into the agent's architecture to enforce guardrails at the tool-call level.
| Tool | What It Does |
| --- | --- |
| DinoGuard | Local guardrail/observability daemon between the agent harness and real actions. Fail-closed policy engine answering "allow / instruct / deny" before every tool call. Ships ~50 built-in policies (self-protection, secrets, dangerous commands, AI failure modes); custom policies in Python. |
| parlok | Lightweight runtime firewall wrapping agent tool calls (e.g., Slack, Postgres). Normalizes calls, evaluates against a YAML policy file, and Allow / Rewrite (redact PII) / Approve (HITL) / Deny. Unmatched calls fail closed. |
| levin-guard | Provable-safety approach: define what each tool may do in JSON; a "prover" checks whether any sequence of allowed calls could break your goals (e.g., "never write after reading secrets"). Gate sits in front of MCP servers and issues signed receipts per decision. |
| Toran | Runtime human-approval gatekeeper. Evaluates tool calls against YAML policies and pauses risky actions (e.g., external email) for approval via Slack, webhook, or dashboard. |
| viewport-hitl | Human approval and policy gates before agent side effects. Binds every approval to the exact arguments approved; writes hash-chained receipts so a broad "allow" rule cannot mask a narrow "deny". |
| coding-guardrails | Proxy for local coding agents that blocks path traversal, destructive commands, and network egress. |
| h-guard | Checks shell commands and file operations; uses a model to judge whether an action was explicitly requested by the user. |
| agent-aegis | Combines runtime guardrails (PII, injection detection) with a YAML policy engine for approval gates. |
### 9.2 Commercial and Paid Platforms
These add enterprise features—centralized discovery, governance dashboards, and compliance reporting—useful for managing many agents across an organization.
| Platform | Focus |
| --- | --- |
| Cato AI Security | Cloud-native platform for unified visibility, AI-native policy enforcement, and runtime security for agentic AI. Covers prompt injection, unsafe autonomous actions, data leakage; centralized governance and audit logging. |
| Backslash Security | Agentic AI Endpoint Security: discovery, governance, and real-time protection for AI agents, skills, and MCPs on developer and user endpoints. Targets prompt injection, drift, and privilege escalation. |
| Palo Alto Networks Prisma AIRS | Discovers agents across the environment, assesses risk via automated red teaming, prevents runtime threats including agent tool misuse and identity risks. |
| Zenity | Platform purpose-built to secure AI agent behavior, access, and tool use across SaaS, Cloud, and Endpoint; inline prevention and intent-breaking detection. |
### 9.3 Custom-Built Code Solutions
To replicate the core protections in your own code, build these components **outside the model**:
1. **Policy Enforcement Point (PEP) / Tool Gateway:** A function or middleware that every tool call passes through, extracting tool name and arguments and querying the policy engine (Section 4).
2. **Declarative Policy Engine:** Rules in YAML/JSON, evaluated deterministically (e.g., `IF tool == "send_email" AND recipient.domain NOT IN allowlist THEN decision = "REQUIRE_APPROVAL"`). Fail closed on ambiguity, timeout, or error (Section 8).
3. **Human-in-the-Loop Workflow:** Generate a unique approval request with the **exact** arguments, send via a secure channel, resume only on valid approval within a timeout; otherwise deny (Section 6).
4. **Sandboxed Execution:** Restricted subprocess/container/VM with sanitized paths (collapse `../`), restricted syscalls, and egress allowlist (Section 7).
5. **Immutable, Append-Only Audit Logging:** Log before execution; capture agent ID, tool, arguments, policy decision, approver, timestamp; consider hash-chaining to prevent tampering.
### 9.4 Integration Map
```mermaid
%%{init: {'flowchart': {'nodeSpacing': 15, 'rankSpacing': 25, 'padding': 8}}}%%
flowchart LR
    subgraph Agent ["Agent Application"]
        direction TB
        A["LLM Planner"]
    end
    subgraph OSS ["Open Source Libraries"]
        direction TB
        O1["DinoGuard / parlok<br/>Policy Gateway"]
        O2["Toran / viewport-hitl<br/>Approval Gate"]
        O3["coding-guardrails<br/>Sandbox Proxy"]
    end
    subgraph Custom ["Custom-Built Layer"]
        direction TB
        C1["Company Policy Rules<br/>YAML / Code"]
        C2["Audit Log Pipeline"]
        C3["Provenance Tagger"]
    end
    subgraph Commercial ["Commercial Platform"]
        direction TB
        M1["Cato / Backslash / Zenity<br/>Centralized Discovery<br/>Governance Dashboard<br/>Compliance Reporting"]
    end
    A --> O1 --> O2 --> O3 --> OS["Operating System"]
    C1 -.->|"custom policies"| O1
    C2 -.->|"logs"| O1
    C3 -.->|"taint labels"| O1
    M1 -.->|"enterprise visibility<br/>&amp; reporting"| O1
    M1 -.->|"fleet management"| O3
```
**Key Idea:** Open-source tools provide the enforcement primitives. Custom code adds company-specific policy and audit. Commercial platforms sit above for centralized governance and reporting across many agents.
### 9.5 Build-vs-Buy Trade-Offs
| Approach | Best For | Key Trade-off |
| --- | --- | --- |
| Open Source | Rapid prototyping, developer-centric tools, or needing a specific enforcement mechanism (firewall, approval gate) without vendor lock-in. | Integration effort; you own operational maintenance (updates, monitoring). |
| Commercial | Enterprises needing centralized visibility, compliance reporting, and discovery across many agents and employees. | Higher cost, potential vendor lock-in, may be overkill for a single well-scoped agent app. |
| Custom-Built | Full control over logic, or deep integration into a proprietary system where existing tools don't fit. | Highest development and maintenance burden; you must get security details (fail-closed, audit, sandboxing) right yourself. |

A robust strategy often combines all three: an open-source approval-gate library for core logic, a thin custom layer for company-specific rules and audit logging, and optionally a commercial platform for fleet-wide governance.
## 10. What to Avoid
- **Do not rely on system prompts as a security control.** Instructions like "never delete files" or "ask before sending" are easily bypassed by prompt injection or model hallucination. Security must be enforced by architecture—permissions, sandboxes, and gateways—not by the model's compliance.
- **Do not let the model summarize the action for the approver.** Show the exact tool, arguments, paths, and recipients.
- **Do not default to allow on error.** A missing policy, unreachable engine, or approval timeout must deny.
- **Do not log after execution only.** Log the decision before the action runs, or a successful attack leaves no record of what was attempted.
## 11. Diagram Usage Guide
| Section | Diagram | Best For |
| --- | --- | --- |
| 3 | Defense-in-Depth | Executive / architecture overview—the layered strategy at a glance. |
| 4 | PEP Interceptor (sequence) | Engineering design doc—the core enforcement mechanism. |
| 5 | Provenance / Taint | Security review—demonstrates prompt-injection defense. |
| 6 | HITL Approval (state) | Product / UX discussion—human approval workflow and fail-closed timeout. |
| 7 | Sandbox Execution | Infrastructure / platform team—containment boundaries. |
| 8 | Fail-Closed Logic | Code review—the exact decision tree to implement. |
| 9.4 | Integration Map | Build-vs-buy decision—how OSS, custom, and commercial fit together. |

**Presentation Recommendation:** Start with Section 3 (Defense-in-Depth), follow with Section 4 (PEP) for technical depth. Sections 5–8 serve as appendix material for security and engineering reviews. Section 9.4 anchors any build-vs-buy conversation.
## 12. Quick Reference Control Checklist
- [ ] Deny-by-default tool allowlist
- [ ] Agent runs under employee's own scoped credentials (no shared high-privilege account)
- [ ] Policy Enforcement Point intercepts every tool call
- [ ] Deterministic policy engine with YAML/JSON rules
- [ ] Impact classification (read-only auto-run vs. high-risk approval)
- [ ] Human-in-the-loop approval bound to exact arguments
- [ ] Approval timeout defaults to deny
- [ ] Provenance tagging of all external content
- [ ] Risk escalation when untrusted data influences an action
- [ ] Filesystem sandbox with path-traversal defense
- [ ] Isolated execution (container/microVM) for shell/code
- [ ] Network egress allowlist (no default network)
- [ ] Immutable, append-only audit log written before execution
- [ ] Fail-closed behavior on engine errors, missing policies, and approver unavailability
- [ ] Hash-chained receipts for approvals and decisions
