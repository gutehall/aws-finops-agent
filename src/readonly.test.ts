import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = import.meta.dirname;

/** Every non-test source file: the whole of src is on the scan's wired path. */
function sources(dir = SRC): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sources(path);
    return entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts") ? [path] : [];
  });
}

// STS is allowed for GetCallerIdentity only: AssumeRole is rejected below, and only read commands pass.
const FORBIDDEN_MODULES = /@aws-sdk\/(client-(ssm|secrets-manager|dynamodb|sns|athena)|lib-dynamodb)\b/;
const FORBIDDEN_TEXT = /\b(PutItem|AssumeRole)\w*/;
/** Reads only: Describe, Get, List, and BatchGet (Cost Explorer, Price List, Savings Plans, and tagging reads all use these verbs). */
/** An optional alias prefix (e.g. `NeptuneDescribeDBClustersCommand`) is allowed before the verb. */
const READ_COMMAND = /^([A-Z][A-Za-z0-9]*?)?(Describe|Get|List|BatchGet)[A-Z]\w*Command$/;

function importedCommands(code: string): string[] {
  const names: string[] = [];
  for (const match of code.matchAll(/import\s*(?:type\s*)?\{([^}]*)\}\s*from\s*["'](@aws-sdk\/[^"']+)["']/g)) {
    for (const part of match[1]!.split(",")) {
      const name = part.trim().replace(/^type\s+/, "").split(/\s+as\s+/)[0]!;
      if (name.endsWith("Command")) names.push(name);
    }
  }
  return names;
}

describe("the scan is read-only", () => {
  const files = sources().map((path) => ({ path: relative(SRC, path), code: readFileSync(path, "utf8") }));

  it("finds the analyzers", () => {
    expect(files.some((f) => f.path.startsWith("lambdas/analyzers/"))).toBe(true);
  });

  it("imports only Describe, Get, List, and BatchGet commands", () => {
    const mutating = files.flatMap((f) => importedCommands(f.code).filter((c) => !READ_COMMAND.test(c)).map((c) => `${f.path}: ${c}`));
    expect(mutating).toEqual([]);
  });

  it("references no non-read command anywhere, however it is imported", () => {
    const tokens = files.flatMap((f) => [...f.code.matchAll(/\b[A-Z][A-Za-z0-9]*Command\b/g)]
      .map((m) => m[0]).filter((c) => !READ_COMMAND.test(c)).map((c) => `${f.path}: ${c}`));
    expect(tokens).toEqual([]);
  });

  it("uses only named, static AWS SDK imports", () => {
    const loose = files.filter((f) => /import\s*\*\s*as\s+\w+\s+from\s*["']@aws-sdk\/|import\(\s*["']@aws-sdk\//.test(f.code));
    expect(loose.map((f) => f.path)).toEqual([]);
  });

  it("uses STS for GetCallerIdentity only", () => {
    const sts = files.flatMap((f) => importedCommands(f.code.split("\n").filter((l) => l.includes("@aws-sdk/client-sts")).join("\n"))
      .map((c) => `${f.path}: ${c}`));
    expect(sts.every((entry) => entry.endsWith(": GetCallerIdentityCommand"))).toBe(true);
    expect(files.filter((f) => /\b(GetSessionToken|GetFederationToken|GetAccessKeyInfo|DecodeAuthorizationMessage)\w*/.test(f.code)).map((f) => f.path)).toEqual([]);
  });

  it("never imports SSM, Secrets Manager, DynamoDB, SNS, or Athena", () => {
    expect(files.filter((f) => FORBIDDEN_MODULES.test(f.code)).map((f) => f.path)).toEqual([]);
  });

  it("never references PutItem or AssumeRole", () => {
    expect(files.filter((f) => FORBIDDEN_TEXT.test(f.code)).map((f) => `${f.path}: ${FORBIDDEN_TEXT.exec(f.code)![0]}`)).toEqual([]);
  });

  it("flags a mutating command", () => {
    expect(importedCommands('import { DescribeVolumesCommand, DeleteVolumeCommand } from "@aws-sdk/client-ec2";')
      .filter((c) => !READ_COMMAND.test(c))).toEqual(["DeleteVolumeCommand"]);
  });
});
