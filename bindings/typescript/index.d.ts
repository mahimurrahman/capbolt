export type CapboltBackend = "native" | "wasm";

export type GateDecision = "ALLOW" | "DENY" | "REQUIRE_APPROVAL";

export interface BackendOptions {
  /** Force a specific backend instead of auto-detecting native vs WASM. */
  forceBackend?: CapboltBackend;
}

export interface Verdict {
  allowed: boolean;
  requiresApproval: boolean;
  decision: GateDecision;
  auditId: string;
  ruleId: string;
  externalMessage: string;
  internalReason: string;
  schemaHash: string | null;
  latencyUs: number;
  challengeId: string | null;
  rawReview: string | null;
}

export interface PureGateResult {
  verdict: GateDecision;
  ruleId: string;
  externalMessage: string;
  internalReason: string;
  schemaHash: string | null;
  argsSha256: string;
  layer: string;
}

export interface RedactResult<T = unknown> {
  output: T;
  redactedRules: string[];
  displaySanitized: number;
}

export interface FilterToolsListResult {
  pruned: number;
  quarantined: string[];
  response: Record<string, unknown>;
}

export interface AuditVerifyReport {
  entriesChecked: number;
  signedEntries: number;
  headHash: string;
}

export type DoctorSeverity = "info" | "low" | "medium" | "high" | "critical";

export interface DoctorFinding {
  id: string;
  severity: DoctorSeverity;
  category: string;
  path?: string;
  message: string;
  remediation: string;
}

export interface DoctorReport {
  version: string;
  targetDir: string;
  configsScanned: number;
  serversTotal: number;
  serversWrapped: number;
  serversUnwrapped: number;
  instructionFilesScanned: number;
  hasHighOrCritical: boolean;
  findings: DoctorFinding[];
}

export interface DoctorRunOptions {
  capboltHome?: string;
  approvalDir?: string;
  scanClientConfigs?: boolean;
}

export interface KeypairInfo {
  keyId: string;
  privateKeyPath: string;
  publicKeyPath: string;
  publicKeyHex: string;
}

export interface WasmBackend {
  readonly backend: "wasm";
  version(): string;
  admitJsonFrame(rawJson: string): void;
  evaluatePure(
    policyYaml: string,
    lockJson: string | null | undefined,
    role: string,
    toolName: string,
    argsJson: string | Record<string, unknown>,
  ): PureGateResult;
  redactPure(rawJson: string | unknown): RedactResult<string>;
  filterToolsListPure(
    policyYaml: string,
    lockJson: string | null | undefined,
    role: string,
    responseJson: string | Record<string, unknown>,
  ): FilterToolsListResult;
  hashToolJson(toolJson: string | Record<string, unknown>): [string, string];
}

export interface SecurityGateFileOptions extends BackendOptions {
  lock?: string;
  audit?: string;
  baseDir?: string;
  approvalDir?: string;
}

export interface SecurityGateYamlOptions extends BackendOptions {
  lockJson?: string;
  audit?: string;
  baseDir?: string;
  approvalDir?: string;
}

export interface EvaluateOptions {
  approvalToken?: string;
  liveToolDef?: string | Record<string, unknown>;
}

export declare function getBackend(): CapboltBackend;
export declare function createWasmBackend(): WasmBackend;

export declare function version(opts?: BackendOptions): string;
export declare function admitJsonFrame(rawJson: string, opts?: BackendOptions): void;
export declare function evaluatePure(
  policyYaml: string,
  lockJson: string | null | undefined,
  role: string,
  toolName: string,
  argsJson: string | Record<string, unknown>,
  opts?: BackendOptions,
): PureGateResult;
export declare function redactPure(
  rawJson: string | unknown,
  opts?: BackendOptions,
): RedactResult<string>;
export declare function filterToolsListPure(
  policyYaml: string,
  lockJson: string | null | undefined,
  role: string,
  responseJson: string | Record<string, unknown>,
  opts?: BackendOptions,
): FilterToolsListResult;
export declare function hashToolJson(
  toolJson: string | Record<string, unknown>,
  opts?: BackendOptions,
): [string, string];

export declare function verifyAuditLog(path: string, pubkey?: string): AuditVerifyReport;
export declare function exportAuditSarif(auditPath: string, outPath?: string): string;
export declare function runDoctor(
  targetDir?: string,
  auditPath?: string,
  opts?: DoctorRunOptions,
): DoctorReport;
export declare function keygen(outDir?: string): KeypairInfo;

export declare class SecurityGate {
  readonly backend: CapboltBackend;

  static fromFiles(
    policy: string,
    role: string,
    options?: SecurityGateFileOptions,
  ): SecurityGate;
  static fromFiles(
    policy: string,
    role: string,
    lock?: string,
    audit?: string,
    baseDir?: string,
    approvalDir?: string,
  ): SecurityGate;

  static fromYaml(
    policyYaml: string,
    role: string,
    options?: SecurityGateYamlOptions,
  ): SecurityGate;
  static fromYaml(
    policyYaml: string,
    role: string,
    lockJson?: string,
    audit?: string,
    baseDir?: string,
    approvalDir?: string,
  ): SecurityGate;

  evaluate(
    toolName: string,
    args?: string | Record<string, unknown>,
    approvalToken?: string | EvaluateOptions,
    liveToolDef?: string | Record<string, unknown>,
  ): Verdict;

  filterToolsList(
    response: string | Record<string, unknown>,
    isPaginated?: boolean,
  ): FilterToolsListResult;

  redact<T = unknown>(value: T): RedactResult<T>;
  invalidateVerifiedTools(): void;
  flushAudit(): void;
  signerKeyId(): string | null;
}

export interface ExecutableTool {
  execute?: (...args: never[]) => unknown;
  [key: string]: unknown;
}

export interface CapboltGateError extends Error {
  code: "CAPBOLT_DENY" | "CAPBOLT_APPROVAL_REQUIRED";
  verdict: Verdict;
}

export interface GuardAiSdkToolsOptions {
  approvalToken?: string | ((toolName: string, args: unknown) => string | undefined);
  liveToolDefs?: Record<string, string | Record<string, unknown>>;
  onDeny?: (toolName: string, verdict: Verdict) => void;
  onApprovalRequired?: (toolName: string, verdict: Verdict) => void;
  redact?: boolean;
}

export declare function guardAiSdkTools<TTools extends Record<string, ExecutableTool>>(
  gate: SecurityGate,
  tools: TTools,
  opts?: GuardAiSdkToolsOptions,
): TTools;

export interface CapboltStdioParamsInput {
  policy: string;
  role: string;
  command: string;
  args?: string[];
  lock?: string;
  audit?: string;
  baseDir?: string;
  approvalDir?: string;
  capboltBin?: string;
  env?: Record<string, string>;
}

export interface CapboltStdioParams {
  command: string;
  args: string[];
  env?: Record<string, string>;
}

export declare function createCapboltStdioParams(
  input: CapboltStdioParamsInput,
): CapboltStdioParams;
