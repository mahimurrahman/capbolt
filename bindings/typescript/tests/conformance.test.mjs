import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  SecurityGate,
  admitJsonFrame,
  createCapboltStdioParams,
  createWasmBackend,
  evaluatePure,
  exportAuditSarif,
  filterToolsListPure,
  getBackend,
  guardAiSdkTools,
  hashToolJson,
  keygen,
  redactPure,
  runDoctor,
  verifyAuditLog,
  version,
} from "../index.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..", "..", "..");
const vectorsPath = join(repoRoot, "tests", "conformance", "vectors.json");
const suite = JSON.parse(readFileSync(vectorsPath, "utf8"));
const policyYaml = suite.policy_yaml;
const totalVectors =
  suite.admission.length +
  suite.evaluate.length +
  suite.redact.length +
  suite.tools_list.length;

function makeAdmissionInput(c) {
  if (typeof c.repeat_json_payload_len === "number") {
    return `{"s":"${"A".repeat(c.repeat_json_payload_len)}"}`;
  }
  if (typeof c.nest_depth === "number") {
    return `${"[".repeat(c.nest_depth)}${"]".repeat(c.nest_depth)}`;
  }
  return c.raw;
}

describe("backend detection", () => {
  test("native addon is active by default and matches WASM version", () => {
    assert.equal(getBackend(), "native");
    assert.equal(version(), "1.0.0");
    assert.equal(version({ forceBackend: "native" }), "1.0.0");
    assert.equal(version({ forceBackend: "wasm" }), "1.0.0");
    assert.equal(createWasmBackend().backend, "wasm");
  });
});

for (const backend of ["native", "wasm"]) {
  describe(`conformance vectors (${backend} backend — ${totalVectors} vectors)`, () => {
    const opts = { forceBackend: backend };

    test(`admission (${suite.admission.length} vectors)`, () => {
      for (const c of suite.admission) {
        const input = makeAdmissionInput(c);
        if (c.expect_ok) {
          assert.doesNotThrow(
            () => admitJsonFrame(input, opts),
            `[${backend}] admission '${c.name}' unexpectedly failed`,
          );
        } else {
          assert.throws(
            () => admitJsonFrame(input, opts),
            `[${backend}] admission '${c.name}' unexpectedly succeeded`,
          );
        }
      }
    });

    test(`evaluate (${suite.evaluate.length} vectors)`, () => {
      for (const c of suite.evaluate) {
        const res = evaluatePure(
          policyYaml,
          c.lock_json || null,
          c.role,
          c.tool,
          c.args_json,
          opts,
        );
        assert.equal(
          res.verdict,
          c.expect_verdict,
          `[${backend}] evaluate '${c.name}' verdict mismatch: ${JSON.stringify(res)}`,
        );
        if (c.expect_rule_id) {
          assert.equal(
            res.ruleId,
            c.expect_rule_id,
            `[${backend}] evaluate '${c.name}' ruleId mismatch: ${JSON.stringify(res)}`,
          );
        }
        if (c.expect_layer) {
          assert.equal(
            res.layer,
            c.expect_layer,
            `[${backend}] evaluate '${c.name}' layer mismatch: ${JSON.stringify(res)}`,
          );
        }
      }
    });

    test(`redact (${suite.redact.length} vectors)`, () => {
      for (const c of suite.redact) {
        const res = redactPure(c.raw_json, opts);
        for (const rule of c.expect_rules) {
          assert.ok(
            res.redactedRules.includes(rule),
            `[${backend}] redact '${c.name}' missing rule '${rule}': ${JSON.stringify(res.redactedRules)}`,
          );
        }
        for (const forbidden of c.must_not_contain) {
          assert.ok(
            !res.output.includes(forbidden),
            `[${backend}] redact '${c.name}' leaked '${forbidden}' in ${res.output}`,
          );
        }
        for (const required of c.must_contain ?? []) {
          assert.ok(
            res.output.includes(required),
            `[${backend}] redact '${c.name}' missing '${required}' in ${res.output}`,
          );
        }
        const minSanitized = c.min_display_sanitized ?? 0;
        assert.ok(
          res.displaySanitized >= minSanitized,
          `[${backend}] redact '${c.name}' expected displaySanitized >= ${minSanitized}, got ${res.displaySanitized}`,
        );
      }
    });

    test(`tools_list (${suite.tools_list.length} vectors)`, () => {
      for (const c of suite.tools_list) {
        const res = filterToolsListPure(
          policyYaml,
          c.lock_json || null,
          c.role,
          JSON.stringify(c.response),
          opts,
        );
        assert.equal(
          res.pruned,
          c.expect_pruned,
          `[${backend}] tools_list '${c.name}' pruned mismatch`,
        );
        assert.deepEqual(
          res.quarantined,
          c.expect_quarantined,
          `[${backend}] tools_list '${c.name}' quarantined mismatch`,
        );
        const remaining = res.response.result.tools.map((t) => t.name);
        assert.deepEqual(
          remaining,
          c.expect_remaining,
          `[${backend}] tools_list '${c.name}' remaining tools mismatch`,
        );
      }
    });

    test("hashToolJson matches deterministically", () => {
      const sampleTool = {
        name: "read_file",
        description: "Read a file inside the sandbox",
        inputSchema: { type: "object", properties: { path: { type: "string" } } },
      };
      const [name, digest] = hashToolJson(JSON.stringify(sampleTool), opts);
      assert.equal(name, "read_file");
      assert.match(digest, /^[0-9a-f]{64}$/);
      assert.throws(() => hashToolJson("{not-json", opts));
    });
  });
}

describe("cross-backend hash parity", () => {
  test("native and WASM produce identical tool schema hashes", () => {
    const tool = JSON.stringify({
      name: "query_db",
      description: "Read-only SQL query",
      inputSchema: { type: "object", properties: { sql: { type: "string" } } },
      annotations: { readOnlyHint: true },
    });
    assert.deepEqual(
      hashToolJson(tool, { forceBackend: "native" }),
      hashToolJson(tool, { forceBackend: "wasm" }),
    );
  });
});

describe("SecurityGate end-to-end (native)", () => {
  test("fromFiles, signed audit verification, tampering detection, SARIF, keygen, doctor", () => {
    const workDir = mkdtempSync(join(tmpdir(), "capbolt-ts-test-"));
    const approvalDir = mkdtempSync(join(tmpdir(), "capbolt-ts-approval-"));
    try {
      const sandboxDir = join(workDir, "sandbox");
      const homeDir = join(workDir, "home");
      mkdirSync(sandboxDir, { recursive: true });
      chmodSync(approvalDir, 0o700);
      mkdirSync(homeDir, { recursive: true });

      const policyPath = join(workDir, "policy.yaml");
      const lockPath = join(workDir, "capbolt.lock");
      const auditPath = join(workDir, "audit.jsonl");
      const sarifPath = join(workDir, "audit.sarif.json");

      const readTool = {
        name: "read_file",
        description: "Read file from sandbox",
        inputSchema: { type: "object", properties: { path: { type: "string" } } },
      };
      const deleteTool = {
        name: "delete_record",
        description: "Delete record by id",
        inputSchema: { type: "object", properties: { id: { type: "string" } } },
      };
      const [, readHash] = hashToolJson(readTool);
      const [, deleteHash] = hashToolJson(deleteTool);

      const lockContent = {
        version: "1.0",
        algorithm: "sha256-jcs",
        pins: {
          read_file: readHash,
          delete_record: deleteHash,
        },
      };

      writeFileSync(policyPath, policyYaml, "utf8");
      writeFileSync(lockPath, JSON.stringify(lockContent, null, 2), "utf8");
      writeFileSync(join(sandboxDir, "ok.txt"), "hello", "utf8");

      const gate = SecurityGate.fromFiles(policyPath, "analyst", {
        lock: lockPath,
        audit: auditPath,
        baseDir: workDir,
        approvalDir,
      });
      assert.equal(gate.backend, "native");
      const kid = gate.signerKeyId();
      assert.ok(kid && /^[0-9a-f]{16}$/.test(kid), `expected 16-hex key_id, got ${kid}`);

      // Unverified tool fails closed before tools/list
      const unverified = gate.evaluate("read_file", { path: "ok.txt" });
      assert.equal(unverified.allowed, false);
      assert.equal(unverified.ruleId, "TOOL_NOT_VERIFIED");

      // tools/list verifies pinned tools, quarantines mutated tool, prunes unauthorized
      const filtered = gate.filterToolsList({
        jsonrpc: "2.0",
        id: 1,
        result: {
          tools: [
            readTool,
            deleteTool,
            { ...readTool, name: "run_command", description: "Shell" },
          ],
        },
      });
      assert.equal(filtered.quarantined.length, 1);
      assert.deepEqual(filtered.quarantined, ["run_command"]);
      assert.deepEqual(
        filtered.response.result.tools.map((t) => t.name),
        ["read_file", "delete_record"],
      );

      const okAbs = join(sandboxDir, "ok.txt");

      // Allowed verified call
      const allow = gate.evaluate("read_file", { path: okAbs });
      assert.equal(allow.allowed, true);
      assert.equal(allow.requiresApproval, false);
      assert.equal(allow.decision, "ALLOW");
      assert.equal(allow.schemaHash, readHash);
      assert.equal(typeof allow.latencyUs, "number");

      // Relative path denied fail-closed
      const relDeny = gate.evaluate("read_file", { path: "ok.txt" });
      assert.equal(relDeny.allowed, false);
      assert.equal(relDeny.decision, "DENY");
      assert.equal(relDeny.ruleId, "INPUT_HARDENING_DENY");

      // Path traversal denied with uniform message
      const deny = gate.evaluate("read_file", { path: "../../etc/passwd" });
      assert.equal(deny.allowed, false);
      assert.equal(deny.decision, "DENY");
      assert.equal(deny.ruleId, "INPUT_HARDENING_DENY");
      assert.ok(deny.externalMessage.includes(deny.auditId));

      // HITL required
      const hitl = gate.evaluate("delete_record", { id: "rec-1" });
      assert.equal(hitl.allowed, false);
      assert.equal(hitl.requiresApproval, true);
      assert.equal(hitl.decision, "REQUIRE_APPROVAL");
      assert.ok(hitl.challengeId);
      assert.ok(hitl.rawReview?.includes("CAPBOLT HITL APPROVAL REQUIRED"));

      // Invalidate verified cache -> fails closed again
      gate.invalidateVerifiedTools();
      const afterInvalidate = gate.evaluate("read_file", { path: "ok.txt" });
      assert.equal(afterInvalidate.allowed, false);
      assert.equal(afterInvalidate.ruleId, "TOOL_NOT_VERIFIED");

      // Redaction + display sanitization on gate
      const fakeAws = "AKIA" + "IOSFODNN7EXAMPLE";
      const red = gate.redact({ msg: `\u001b[31m${fakeAws}\u001b[0m` });
      assert.ok(!red.output.msg.includes(fakeAws));
      assert.ok(red.output.msg.includes("[REDACTED]"));
      assert.ok(red.redactedRules.includes("AWS_ACCESS_KEY"));
      assert.equal(red.displaySanitized, 1);
      assert.ok(!red.output.msg.includes("\u001b"));

      // Signed audit verification (both pubkey file path and raw hex)
      gate.flushAudit();
      const pubPath = join(approvalDir, "keys", "ed25519.pub");
      const pubHex = readFileSync(pubPath, "utf8").trim();
      const verifyByPath = verifyAuditLog(auditPath, pubPath);
      const verifyByHex = verifyAuditLog(auditPath, pubHex);
      assert.ok(verifyByPath.entriesChecked >= 5);
      assert.equal(verifyByPath.signedEntries, verifyByPath.entriesChecked);
      assert.equal(verifyByHex.headHash, verifyByPath.headHash);

      // SARIF 2.1.0 export
      const sarifStr = exportAuditSarif(auditPath, sarifPath);
      const sarif = JSON.parse(sarifStr);
      assert.equal(sarif.version, "2.1.0");
      assert.ok(sarif.runs[0].results.length >= 3);
      assert.equal(readFileSync(sarifPath, "utf8").trim(), sarifStr.trim());

      // runDoctor (isolated: scanClientConfigs = false)
      const doc = runDoctor(workDir, auditPath, {
        capboltHome: homeDir,
        approvalDir,
        scanClientConfigs: false,
      });
      assert.equal(doc.version, "1.0.0");
      assert.equal(doc.hasHighOrCritical, false);

      // Doctor detects hidden bidi/tag chars in AGENTS.md
      writeFileSync(join(workDir, "AGENTS.md"), "Normal\u202Ehidden\n", "utf8");
      const docPoisoned = runDoctor(workDir, auditPath, {
        capboltHome: homeDir,
        approvalDir,
        scanClientConfigs: false,
      });
      assert.equal(docPoisoned.hasHighOrCritical, true);
      assert.ok(
        docPoisoned.findings.some(
          (f) => f.id === "HIDDEN_INSTRUCTION_CHARS" && f.category === "prompt-injection",
        ),
        `expected HIDDEN_INSTRUCTION_CHARS finding, got: ${JSON.stringify(docPoisoned.findings)}`,
      );

      // Tamper detection
      const rawAudit = readFileSync(auditPath, "utf8");
      writeFileSync(auditPath, rawAudit.replace("ok.txt", "evil.txt"), "utf8");
      assert.throws(() => verifyAuditLog(auditPath, pubPath));

      // keygen
      const keysOut = join(workDir, "new-keys");
      const kp = keygen(keysOut);
      assert.match(kp.keyId, /^[0-9a-f]{16}$/);
      assert.match(kp.publicKeyHex, /^[0-9a-f]{64}$/);
      if (process.platform !== "win32") {
        const mode = statSync(kp.privateKeyPath).mode & 0o777;
        assert.equal(mode, 0o600);
      }
    } finally {
      rmSync(workDir, { recursive: true, force: true });
      rmSync(approvalDir, { recursive: true, force: true });
    }
  });
});

describe("SecurityGate.fromYaml (WASM fallback) & guardAiSdkTools", () => {
  test("guards AI SDK tool map on both native and WASM gates", async () => {
    const workDir = mkdtempSync(join(tmpdir(), "capbolt-ts-guard-"));
    try {
      const approvalDir = join(workDir, "approval");
      mkdirSync(approvalDir, { recursive: true, mode: 0o700 });
      chmodSync(approvalDir, 0o700);
      const auditPath = join(workDir, "audit.jsonl");

      for (const backend of ["native", "wasm"]) {
        const gate = SecurityGate.fromYaml(policyYaml, "analyst", {
          audit: auditPath,
          baseDir: workDir,
          approvalDir,
          forceBackend: backend,
        });
        assert.equal(gate.backend, backend);

        let executedDelete = false;
        const fakeToken = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
        const deniedEvents = [];
        const approvalEvents = [];

        const tools = guardAiSdkTools(
          gate,
          {
            read_file: {
              description: "Read a file",
              execute: async ({ path }) => ({ content: `read ${path} token=${fakeToken}` }),
            },
            delete_record: {
              description: "Delete a record",
              execute: async () => {
                executedDelete = true;
                return { deleted: true };
              },
            },
            no_exec: {
              description: "Schema-only tool",
            },
          },
          {
            onDeny: (name, v) => deniedEvents.push([name, v.ruleId]),
            onApprovalRequired: (name, v) => approvalEvents.push([name, v.ruleId]),
          },
        );

        assert.equal(tools.read_file.description, "Read a file");
        assert.equal(tools.no_exec.description, "Schema-only tool");

        // Allowed call runs and redacts secret from return value
        const res = await tools.read_file.execute({ path: "notes/hi.txt" });
        assert.ok(res.content.includes("[REDACTED]"), `[${backend}] expected redaction`);
        assert.ok(!res.content.includes(fakeToken), `[${backend}] leaked token`);

        // Path traversal throws with externalMessage and never calls execute
        await assert.rejects(
          () => tools.read_file.execute({ path: "../../.env" }),
          (err) => {
            assert.equal(err.code, "CAPBOLT_DENY");
            assert.ok(err.message.includes("denied by capbolt policy"));
            return true;
          },
        );
        assert.equal(deniedEvents.length, 1);

        // HITL tool throws with externalMessage and never executes
        await assert.rejects(
          () => tools.delete_record.execute({ id: "rec-99" }),
          (err) => {
            assert.equal(err.code, "CAPBOLT_APPROVAL_REQUIRED");
            assert.ok(err.message.includes("approval"));
            return true;
          },
        );
        assert.equal(executedDelete, false);
        assert.equal(approvalEvents.length, 1);
      }
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  });
});

describe("createCapboltStdioParams", () => {
  test("produces StdioClientTransport-compatible params", () => {
    const params = createCapboltStdioParams({
      policy: "/abs/policy.yaml",
      role: "guest",
      command: "node",
      args: ["server.js", "--stdio"],
      lock: "/abs/capbolt.lock",
      audit: "/abs/audit.jsonl",
      baseDir: "/abs",
      approvalDir: "/var/capbolt-approvals",
      capboltBin: "/usr/local/bin/capbolt",
      env: { NODE_ENV: "production" },
    });

    assert.deepEqual(params, {
      command: "/usr/local/bin/capbolt",
      args: [
        "proxy",
        "--policy",
        "/abs/policy.yaml",
        "--role",
        "guest",
        "--lock",
        "/abs/capbolt.lock",
        "--audit",
        "/abs/audit.jsonl",
        "--base-dir",
        "/abs",
        "--",
        "node",
        "server.js",
        "--stdio",
      ],
      env: {
        NODE_ENV: "production",
        CAPBOLT_APPROVAL_DIR: "/var/capbolt-approvals",
      },
    });
  });

  test("rejects missing required fields", () => {
    assert.throws(() => createCapboltStdioParams({ role: "guest", command: "node" }));
    assert.throws(() => createCapboltStdioParams({ policy: "p.yaml", command: "node" }));
    assert.throws(() => createCapboltStdioParams({ policy: "p.yaml", role: "guest" }));
  });
});

describe("bin/capbolt.js CLI wrapper", () => {
  const cliPath = resolve(__dirname, "..", "bin", "capbolt.js");

  test("forwards --version to capbolt binary on PATH", () => {
    const res = spawnSync(process.execPath, [cliPath, "--version"], {
      env: {
        ...process.env,
        PATH: `${join(repoRoot, "target", "release")}:${process.env.PATH ?? ""}`,
      },
      encoding: "utf8",
    });
    assert.equal(res.status, 0, `stderr: ${res.stderr}`);
    assert.equal(res.stdout.trim(), "capbolt 1.0.0");
  });

  test("prints helpful install hint when capbolt binary is missing", () => {
    const res = spawnSync(process.execPath, [cliPath, "--version"], {
      env: { PATH: "" },
      encoding: "utf8",
    });
    assert.equal(res.status, 127);
    assert.ok(res.stderr.includes("cargo install capbolt"));
    assert.ok(res.stderr.includes("github.com/mahimurrahman/capbolt/releases"));
  });
});
