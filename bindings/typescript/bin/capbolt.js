#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { accessSync, constants, existsSync, realpathSync } from "node:fs";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const selfPath = fileURLToPath(import.meta.url);
const __dirname = dirname(selfPath);
const exeName = process.platform === "win32" ? "capbolt.exe" : "capbolt";
const bundledCandidates = [
  join(__dirname, exeName),
  join(__dirname, "..", "native", exeName),
];

function safeRealpath(filePath) {
  try {
    return realpathSync(filePath);
  } catch {
    return filePath;
  }
}

function isExecutable(filePath) {
  try {
    accessSync(filePath, process.platform === "win32" ? constants.F_OK : constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findOnPathSkippingSelf(binName) {
  const selfReal = safeRealpath(selfPath);
  const dirs = (process.env.PATH ?? "").split(delimiter).filter(Boolean);
  for (const dir of dirs) {
    const candidate = join(dir, binName);
    if (!existsSync(candidate) || !isExecutable(candidate)) {
      continue;
    }
    if (safeRealpath(candidate) === selfReal) {
      continue;
    }
    return candidate;
  }
  return null;
}

const target =
  bundledCandidates.find((candidate) => existsSync(candidate)) ??
  findOnPathSkippingSelf(exeName);

if (!target) {
  console.error(
    [
      "capbolt: native CLI binary not found on PATH.",
      "Install CapBolt via one of:",
      "  • cargo install capbolt",
      "  • Prebuilt binary: https://github.com/mahimurrahman/capbolt/releases",
      "Note: the JS/TS SDK (`import { evaluatePure, SecurityGate } from 'capbolt'`) works without the CLI binary.",
    ].join("\n"),
  );
  process.exit(127);
}

const result = spawnSync(target, process.argv.slice(2), { stdio: "inherit" });

if (result.error) {
  console.error(`capbolt: failed to launch '${target}': ${result.error.message}`);
  process.exit(1);
}

if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status ?? 1);
