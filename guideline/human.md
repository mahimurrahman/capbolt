# capbolt — Human Operator & Architecture Handbook

This handbook explains how **capbolt** protects your MCP tools in plain language, with visual diagrams, threat walkthroughs, and copy-paste operator recipes.

## Mental Model: Security Boundary Mind Map

```mermaid
mindmap
  root((capbolt))
    Admission L1
      256 KiB frame cap
      l1_depth["JSON depth ≤ 32"]
      Duplicate key block
      Unicode escape dup check
      NUL byte rejection
    l2_grp["Access & Pinning (L2)"]
      l2_rbac["YAML RBAC/ABAC"]
      Out-of-band role
      l2_prune["tools/list pruning"]
      SHA-256 capbolt.lock
      Rug-pull quarantine
      KILL_SWITCH fail-closed
    Input Hardening L3
      Anchored path jail
      Read-only SQL AST
      SSRF private-IP block
      Command metachar block
    Crypto HITL L4
      Exact raw payload
      SHA-256 bound nonce
      Atomic single-use
      TTL expiry
    l5_grp["Redaction & Audit (L5-L6)"]
      SIMD Aho-Corasick
      ASCII DFA regexes
      Bidirectional scrub
      SHA-256 hash chain
      Exact-line verify
```

---

## Request Lifecycle Flowchart

Every `tools/call` from your AI client walks this exact deterministic path:

```mermaid
flowchart TD
    Start["Incoming JSON-RPC Frame"] --> L1{"Layer 1: Valid size, depth,<br/>no NULs, no dup keys?"}
    L1 -- No --> Deny["Return uniform error:<br/>Tool call denied by capbolt policy (ref: id)"]
    L1 -- Yes --> KS{"Layer 2: ~/.capbolt/KILL_SWITCH<br/>absent & readable?"}
    KS -- No --> Deny
    KS -- Yes --> RBAC{"Layer 2: Role allows tool &<br/>lockfile SHA-256 matches?"}
    RBAC -- No --> Deny
    RBAC -- Yes --> L3{"Layer 3: Path jail, SQL AST,<br/>SSRF & command guards pass?"}
    L3 -- No --> Deny
    L3 -- Yes --> HITL{"Layer 4: require_approval<br/>set in policy.yaml?"}
    HITL -- Yes --> Approve{"Valid unexpired single-use<br/>SHA-256 HITL approval?"}
    Approve -- No --> Challenge["Display raw tool + canonical JSON<br/>to human on stderr & deny call"]
    Approve -- Yes --> Exec["Layer 7: Forward to Upstream MCP Server"]
    HITL -- No --> Exec
    Exec --> L5["Layer 5: SIMD + ASCII DFA Redaction<br/>(scrub secrets from output)"]
    L5 --> L6["Layer 6: Append SHA-256 chained record<br/>to audit.jsonl (non-blocking)"]
    L6 --> Return["Return scrubbed JSON-RPC response to Client"]
```

---

## Operator Playbooks

### Playbook 1: Onboarding a New MCP Server Safely

1. **Pin its tool definitions first** while inspecting the server in a trusted environment:
   ```bash
   capbolt lock --out capbolt.lock -- npx -y @modelcontextprotocol/server-filesystem ./sandbox
   ```
2. **Start with a minimal `policy.yaml`** (see `examples/policy.yaml`). Grant `guest` read-only tools, `analyst` read + HITL-gated mutations, and reserve `admin` for explicit break-glass sessions.
3. **Wrap your client config** (creates an automatic atomic backup before editing):
   ```bash
   capbolt init --client claude-desktop --policy examples/policy.yaml --role analyst
   ```
4. **Verify end-to-end** using the built-in zero-API-key showcase:
   ```bash
   capbolt demo
   ```

### Playbook 2: Handling a Cryptographic HITL Approval

When a tool has `require_approval: true`, `capbolt` prints the **exact raw tool name and canonical JSON arguments** to `stderr` (never an AI-generated summary):

```text
=== CAPBOLT HITL APPROVAL REQUIRED ===
Challenge ID : chg-2c5bf2e7d0d0
Role         : analyst
Raw Tool     : delete_record
Raw JSON Args: {"id":"rec-402"}
Args SHA-256 : 7538fd99c6ffca582c3c3b7454cd8dfba323427a82522267789219192097d9d2
```

- Inspect `Raw Tool` and `Raw JSON Args` directly.
- Approve out-of-band in another terminal:
  ```bash
  capbolt approve chg-2c5bf2e7d0d0
  ```
- Because the approval is bound to `sha256(tool || ":" || sha256(jcs(args)) || ":" || role || ":" || expires_at || ":" || nonce)` and consumed atomically, the agent **cannot** replay the approval or swap `{"id":"rec-402"}` for `{"id":"rec-999"}`.

### Playbook 3: Incident Response & Audit Verification

If you suspect a prompt injection or compromised upstream MCP server:

1. **Engage the emergency kill switch immediately** (takes effect on the very next call with zero restart):
   ```bash
   capbolt kill --on
   ```
2. **Verify the cryptographic integrity of your audit log**:
   ```bash
   capbolt audit verify audit.jsonl
   ```
   If any line was altered, deleted, or reordered, `capbolt` reports the exact corrupted line number and exits non-zero.
3. **Inspect denied events by `audit_id`** (`cb-...`) in `audit.jsonl`. Every secret in both tool outputs and audit records is already scrubbed to `[REDACTED]`.
4. **Disengage the kill switch** only after rotating credentials and re-pinning `capbolt.lock`:
   ```bash
   capbolt kill --off
   ```
