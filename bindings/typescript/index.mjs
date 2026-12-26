import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = dirname(fileURLToPath(import.meta.url));

function tryLoadNative() {
  const nativePath = join(__dirname, "native", "capbolt.node");
  if (!existsSync(nativePath)) {
    return null;
  }
  try {
    return require(nativePath);
  } catch {
    return null;
  }
}

function wrapWasmModule(wasmMod) {
  return {
    backend: "wasm",
    version() {
      return wasmMod.version();
    },
    admitJsonFrame(rawJson) {
      const parsed = JSON.parse(wasmMod.admit_json_frame(rawJson));
      if (!parsed.ok) {
        throw new Error(parsed.error || "frame rejected by capbolt admission gate");
      }
    },
    evaluatePure(policyYaml, lockJson, role, toolName, argsJson) {
      const raw = wasmMod.evaluate_tool_call(
        policyYaml,
        lockJson ?? "",
        role,
        toolName,
        typeof argsJson === "string" ? argsJson : JSON.stringify(argsJson ?? {}),
      );
      const parsed = JSON.parse(raw);
      return {
        verdict: parsed.verdict,
        ruleId: parsed.rule_id,
        externalMessage: parsed.external_message,
        internalReason: parsed.internal_reason,
        schemaHash: parsed.schema_hash ?? null,
        argsSha256: parsed.args_sha256,
        layer: parsed.layer,
      };
    },
    redactPure(rawJson) {
      const input = typeof rawJson === "string" ? rawJson : JSON.stringify(rawJson);
      const parsed = JSON.parse(wasmMod.redact_json(input));
      if (!parsed.ok) {
        throw new Error(parsed.error || "redaction failed");
      }
      return {
        output: parsed.output,
        redactedRules: parsed.redacted_rules,
        displaySanitized: parsed.display_sanitized,
      };
    },
    filterToolsListPure(policyYaml, lockJson, role, responseJson) {
      const input =
        typeof responseJson === "string" ? responseJson : JSON.stringify(responseJson);
      const parsed = JSON.parse(
        wasmMod.filter_tools_list(policyYaml, lockJson ?? "", role, input),
      );
      if (!parsed.ok) {
        throw new Error(parsed.error || "tools/list filtering failed");
      }
      return {
        pruned: parsed.pruned,
        quarantined: parsed.quarantined,
        response: parsed.response,
      };
    },
    hashToolJson(toolJson) {
      const input = typeof toolJson === "string" ? toolJson : JSON.stringify(toolJson);
      const parsed = JSON.parse(wasmMod.hash_tool(input));
      if (!parsed.ok) {
        throw new Error(parsed.error || "invalid tool definition");
      }
      return [parsed.name, parsed.sha256];
    },
  };
}

function wrapNativeModule(nativeMod) {
  return {
    backend: "native",
    raw: nativeMod,
    version() {
      return nativeMod.version();
    },
    admitJsonFrame(rawJson) {
      nativeMod.admitJsonFrame(rawJson);
    },
    evaluatePure(policyYaml, lockJson, role, toolName, argsJson) {
      const res = nativeMod.evaluatePure(
        policyYaml,
        lockJson ?? undefined,
        role,
        toolName,
        typeof argsJson === "string" ? argsJson : JSON.stringify(argsJson ?? {}),
      );
      return {
        verdict: res.verdict,
        ruleId: res.ruleId,
        externalMessage: res.externalMessage,
        internalReason: res.internalReason,
        schemaHash: res.schemaHash ?? null,
        argsSha256: res.argsSha256,
        layer: res.layer,
      };
    },
    redactPure(rawJson) {
      const input = typeof rawJson === "string" ? rawJson : JSON.stringify(rawJson);
      const res = nativeMod.redactPure(input);
      return {
        output: res.output,
        redactedRules: res.redactedRules,
        displaySanitized: res.displaySanitized,
      };
    },
    filterToolsListPure(policyYaml, lockJson, role, responseJson) {
      const input =
        typeof responseJson === "string" ? responseJson : JSON.stringify(responseJson);
      const res = nativeMod.filterToolsListPure(
        policyYaml,
        lockJson ?? undefined,
        role,
        input,
      );
      return {
        pruned: res.pruned,
        quarantined: res.quarantined,
        response: JSON.parse(res.responseJson),
      };
    },
    hashToolJson(toolJson) {
      const input = typeof toolJson === "string" ? toolJson : JSON.stringify(toolJson);
      const [name, sha256] = nativeMod.hashToolJson(input);
      return [name, sha256];
    },
  };
}

let cachedNative = undefined;
let cachedWasm = null;

function getNativeRaw() {
  if (cachedNative === undefined) {
    cachedNative = tryLoadNative();
  }
  return cachedNative;
}

function requireNativeRaw(featureName) {
  const raw = getNativeRaw();
  if (!raw) {
    throw new Error(
      `${featureName} requires the native capbolt.node addon (not available in the WASM fallback runtime).`,
    );
  }
  return raw;
}

/**
 * Explicitly instantiate the pure WebAssembly backend (useful for Edge/Workers
 * parity checks and cross-backend conformance testing).
 */
export function createWasmBackend() {
  if (!cachedWasm) {
    const wasmMod = require("./wasm/capbolt_wasm.js");
    cachedWasm = wrapWasmModule(wasmMod);
  }
  return cachedWasm;
}

function selectBackend(opts) {
  const forced = typeof opts === "string" ? opts : opts?.forceBackend;
  if (forced === "wasm") {
    return createWasmBackend();
  }
  if (forced === "native") {
    return wrapNativeModule(requireNativeRaw("forceBackend: \"native\""));
  }
  const raw = getNativeRaw();
  if (raw) {
    return wrapNativeModule(raw);
  }
  return createWasmBackend();
}

/**
 * Return the active default CapBolt backend: `"native"` when `native/capbolt.node`
 * is loaded, or `"wasm"` when falling back to WebAssembly.
 */
export function getBackend() {
  return getNativeRaw() ? "native" : "wasm";
}

export function version(opts) {
  return selectBackend(opts).version();
}

export function admitJsonFrame(rawJson, opts) {
  selectBackend(opts).admitJsonFrame(rawJson);
}

export function evaluatePure(policyYaml, lockJson, role, toolName, argsJson, opts) {
  return selectBackend(opts).evaluatePure(
    policyYaml,
    lockJson,
    role,
    toolName,
    argsJson,
  );
}

export function redactPure(rawJson, opts) {
  return selectBackend(opts).redactPure(rawJson);
}

export function filterToolsListPure(policyYaml, lockJson, role, responseJson, opts) {
  return selectBackend(opts).filterToolsListPure(
    policyYaml,
    lockJson,
    role,
    responseJson,
  );
}

export function hashToolJson(toolJson, opts) {
  return selectBackend(opts).hashToolJson(toolJson);
}

export function verifyAuditLog(path, pubkey) {
  const native = requireNativeRaw("verifyAuditLog");
  return native.verifyAuditLog(path, pubkey ?? undefined);
}

export function exportAuditSarif(auditPath, outPath) {
  const native = requireNativeRaw("exportAuditSarif");
  return native.exportAuditSarif(auditPath, outPath ?? undefined);
}

export function runDoctor(targetDir, auditPath, opts) {
  const native = requireNativeRaw("runDoctor");
  const raw = native.runDoctor(
    targetDir ?? undefined,
    auditPath ?? undefined,
    opts?.capboltHome ?? undefined,
    opts?.approvalDir ?? undefined,
    opts?.scanClientConfigs ?? undefined,
  );
  const parsed = JSON.parse(raw);
  return {
    version: parsed.version,
    targetDir: parsed.target_dir,
    configsScanned: parsed.configs_scanned,
    serversTotal: parsed.servers_total,
    serversWrapped: parsed.servers_wrapped,
    serversUnwrapped: parsed.servers_unwrapped,
    instructionFilesScanned: parsed.instruction_files_scanned,
    hasHighOrCritical: parsed.has_high_or_critical,
    findings: parsed.findings,
  };
}

export function keygen(outDir) {
  const native = requireNativeRaw("keygen");
  return native.keygen(outDir ?? undefined);
}

function normalizeGateOptions(optionsOrPath, audit, baseDir, approvalDir, isYaml) {
  if (
    optionsOrPath &&
    typeof optionsOrPath === "object" &&
    !Array.isArray(optionsOrPath)
  ) {
    return {
      lock: isYaml ? optionsOrPath.lockJson : optionsOrPath.lock,
      audit: optionsOrPath.audit,
      baseDir: optionsOrPath.baseDir,
      approvalDir: optionsOrPath.approvalDir,
      forceBackend: optionsOrPath.forceBackend,
    };
  }
  return {
    lock: optionsOrPath ?? undefined,
    audit: audit ?? undefined,
    baseDir: baseDir ?? undefined,
    approvalDir: approvalDir ?? undefined,
    forceBackend: undefined,
  };
}

/**
 * High-level CapBolt security gate backed by the native 7-layer Rust engine
 * (`NativeGate`) or, when `fromYaml` runs on WASM, pure in-memory L1-L5 evaluators.
 */
export class SecurityGate {
  #nativeGate;
  #wasmConfig;
  #backend;

  constructor(nativeGate, wasmConfig = null) {
    this.#nativeGate = nativeGate;
    this.#wasmConfig = wasmConfig;
    this.#backend = nativeGate ? "native" : "wasm";
  }

  get backend() {
    return this.#backend;
  }

  static fromFiles(policy, role, optionsOrLock, audit, baseDir, approvalDir) {
    const opts = normalizeGateOptions(optionsOrLock, audit, baseDir, approvalDir, false);
    if (opts.forceBackend === "wasm") {
      throw new Error(
        "SecurityGate.fromFiles requires the native capbolt.node addon (use SecurityGate.fromYaml for WASM).",
      );
    }
    const native = requireNativeRaw("SecurityGate.fromFiles");
    const gate = native.NativeGate.fromFiles(
      policy,
      role,
      opts.lock ?? undefined,
      opts.audit ?? undefined,
      opts.baseDir ?? undefined,
      opts.approvalDir ?? undefined,
    );
    return new SecurityGate(gate);
  }

  static fromYaml(policyYaml, role, optionsOrLockJson, audit, baseDir, approvalDir) {
    const opts = normalizeGateOptions(
      optionsOrLockJson,
      audit,
      baseDir,
      approvalDir,
      true,
    );
    const useWasm = opts.forceBackend === "wasm" || (!opts.forceBackend && !getNativeRaw());
    if (useWasm) {
      const wasm = createWasmBackend();
      return new SecurityGate(null, {
        wasm,
        policyYaml,
        role,
        lockJson: opts.lock ?? "",
      });
    }
    const native = requireNativeRaw("SecurityGate.fromYaml");
    const gate = native.NativeGate.fromYaml(
      policyYaml,
      role,
      opts.lock ?? undefined,
      opts.audit ?? undefined,
      opts.baseDir ?? undefined,
      opts.approvalDir ?? undefined,
    );
    return new SecurityGate(gate);
  }

  evaluate(toolName, args = {}, approvalTokenOrOpts, liveToolDef) {
    const argsJson = typeof args === "string" ? args : JSON.stringify(args ?? {});
    let approvalToken;
    let resolvedLiveDef = liveToolDef;
    if (
      approvalTokenOrOpts &&
      typeof approvalTokenOrOpts === "object" &&
      !Array.isArray(approvalTokenOrOpts)
    ) {
      approvalToken = approvalTokenOrOpts.approvalToken;
      resolvedLiveDef = approvalTokenOrOpts.liveToolDef ?? liveToolDef;
    } else {
      approvalToken = approvalTokenOrOpts;
    }

    if (this.#nativeGate) {
      const liveDefJson =
        resolvedLiveDef === undefined
          ? undefined
          : typeof resolvedLiveDef === "string"
            ? resolvedLiveDef
            : JSON.stringify(resolvedLiveDef);
      const v = this.#nativeGate.evaluate(
        toolName,
        argsJson,
        approvalToken ?? undefined,
        liveDefJson,
      );
      return {
        allowed: v.allowed,
        requiresApproval: v.requiresApproval,
        decision: v.decision,
        auditId: v.auditId,
        ruleId: v.ruleId,
        externalMessage: v.externalMessage,
        internalReason: v.internalReason,
        schemaHash: v.schemaHash ?? null,
        latencyUs: v.latencyUs,
        challengeId: v.challengeId ?? null,
        rawReview: v.rawReview ?? null,
      };
    }

    const t0 = performance.now();
    const res = this.#wasmConfig.wasm.evaluatePure(
      this.#wasmConfig.policyYaml,
      this.#wasmConfig.lockJson,
      this.#wasmConfig.role,
      toolName,
      argsJson,
    );
    const latencyUs = Math.round((performance.now() - t0) * 1000);
    const allowed = res.verdict === "ALLOW";
    const requiresApproval = res.verdict === "REQUIRE_APPROVAL";
    return {
      allowed,
      requiresApproval,
      decision: res.verdict,
      auditId: "cb-eval",
      ruleId: res.ruleId,
      externalMessage: requiresApproval
        ? res.externalMessage || "Tool call requires human approval (ref: cb-eval)"
        : res.externalMessage,
      internalReason: res.internalReason,
      schemaHash: res.schemaHash ?? null,
      latencyUs,
      challengeId: null,
      rawReview: null,
    };
  }

  filterToolsList(response, isPaginated = false) {
    const input = typeof response === "string" ? response : JSON.stringify(response);
    if (this.#nativeGate) {
      const res = this.#nativeGate.filterToolsList(input, Boolean(isPaginated));
      return {
        pruned: res.pruned,
        quarantined: res.quarantined,
        response: JSON.parse(res.responseJson),
      };
    }
    return this.#wasmConfig.wasm.filterToolsListPure(
      this.#wasmConfig.policyYaml,
      this.#wasmConfig.lockJson,
      this.#wasmConfig.role,
      input,
    );
  }

  redact(value) {
    if (value === undefined) {
      return { output: undefined, redactedRules: [], displaySanitized: 0 };
    }
    const rawJson = JSON.stringify(value);
    const res = this.#nativeGate
      ? this.#nativeGate.redact(rawJson)
      : this.#wasmConfig.wasm.redactPure(rawJson);
    return {
      output: JSON.parse(res.output),
      redactedRules: res.redactedRules,
      displaySanitized: res.displaySanitized,
    };
  }

  invalidateVerifiedTools() {
    if (this.#nativeGate) {
      this.#nativeGate.invalidateVerifiedTools();
    }
  }

  flushAudit() {
    if (this.#nativeGate) {
      this.#nativeGate.flushAudit();
    }
  }

  signerKeyId() {
    if (this.#nativeGate) {
      return this.#nativeGate.signerKeyId() ?? null;
    }
    return null;
  }
}

/**
 * Wrap a Vercel AI SDK tool map so every `execute` call is gated by
 * `gate.evaluate(name, args)` before execution and its return value is scrubbed
 * through `gate.redact(...)` before returning to the model.
 */
export function guardAiSdkTools(gate, tools, opts = {}) {
  const shouldRedact = opts.redact !== false;
  const wrapped = {};

  for (const [name, toolDef] of Object.entries(tools)) {
    if (!toolDef || typeof toolDef !== "object" || typeof toolDef.execute !== "function") {
      wrapped[name] = toolDef && typeof toolDef === "object" ? { ...toolDef } : toolDef;
      continue;
    }

    const originalExecute = toolDef.execute;
    wrapped[name] = {
      ...toolDef,
      async execute(args, execOptions) {
        const token =
          typeof opts.approvalToken === "function"
            ? opts.approvalToken(name, args)
            : opts.approvalToken;
        const liveToolDef = opts.liveToolDefs?.[name];
        const verdict = gate.evaluate(name, args ?? {}, token, liveToolDef);

        if (!verdict.allowed) {
          if (verdict.requiresApproval) {
            opts.onApprovalRequired?.(name, verdict);
          } else {
            opts.onDeny?.(name, verdict);
          }
          const fallbackMsg = verdict.requiresApproval
            ? `Tool call requires human approval (ref: ${verdict.auditId})`
            : `Tool call denied by capbolt policy (ref: ${verdict.auditId})`;
          const err = new Error(verdict.externalMessage || fallbackMsg);
          err.code = verdict.requiresApproval
            ? "CAPBOLT_APPROVAL_REQUIRED"
            : "CAPBOLT_DENY";
          err.verdict = verdict;
          throw err;
        }

        const result = await originalExecute.call(this, args, execOptions);
        if (!shouldRedact) {
          return result;
        }
        return gate.redact(result).output;
      },
    };
  }

  return wrapped;
}

/**
 * Build `{ command, args, env? }` compatible with `@modelcontextprotocol/sdk`'s
 * `new StdioClientTransport(params)` wrapping an upstream MCP stdio server behind
 * `capbolt proxy`.
 */
export function createCapboltStdioParams({
  policy,
  role,
  command,
  args = [],
  lock,
  audit,
  baseDir,
  approvalDir,
  capboltBin,
  env,
}) {
  if (!policy) {
    throw new Error("createCapboltStdioParams requires `policy`");
  }
  if (!role) {
    throw new Error("createCapboltStdioParams requires `role`");
  }
  if (!command) {
    throw new Error("createCapboltStdioParams requires `command`");
  }

  const proxyArgs = ["proxy", "--policy", policy, "--role", role];
  if (lock) {
    proxyArgs.push("--lock", lock);
  }
  if (audit) {
    proxyArgs.push("--audit", audit);
  }
  if (baseDir) {
    proxyArgs.push("--base-dir", baseDir);
  }
  proxyArgs.push("--", command, ...args);

  const params = {
    command: capboltBin || "capbolt",
    args: proxyArgs,
  };

  if (env || approvalDir) {
    params.env = {
      ...(env ?? {}),
      ...(approvalDir ? { CAPBOLT_APPROVAL_DIR: approvalDir } : {}),
    };
  }

  return params;
}
