import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type {
  ExtensionAPI,
  ExtensionContext,
} from "@mariozechner/pi-coding-agent";
import { createEventBus } from "@mariozechner/pi-coding-agent";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createEventContext } from "../../tests/utils/pi-context";
import type { PolicyRule, ResolvedConfig } from "../config";
import { setupPoliciesHook } from "./policies";

interface ToolCallEvent {
  type: "tool_call";
  toolCallId: string;
  toolName: string;
  input: Record<string, unknown>;
}

type ToolCallHandler = (
  event: ToolCallEvent,
  ctx: ExtensionContext,
) => Promise<{ block: true; reason: string } | undefined>;

function makeRule(overrides: Partial<PolicyRule> = {}): PolicyRule {
  return {
    id: "secret-files",
    patterns: [{ pattern: ".env" }],
    protection: "noAccess",
    onlyIfExists: true,
    enabled: true,
    ...overrides,
  };
}

function makeConfig(rule: PolicyRule): ResolvedConfig {
  return {
    version: "1",
    enabled: true,
    applyBuiltinDefaults: true,
    features: { policies: true, permissionGate: false, pathAccess: false },
    policies: { rules: [rule] },
    pathAccess: { mode: "ask", allowedPaths: [] },
    permissionGate: {
      patterns: [],
      useBuiltinMatchers: true,
      requireConfirmation: true,
      allowedPatterns: [],
      autoDenyPatterns: [],
      explainCommands: false,
      explainModel: null,
      explainTimeout: 5000,
    },
  };
}

function createMockPi() {
  const handlers: ToolCallHandler[] = [];
  const eventBus = createEventBus();

  const pi = {
    on(event: string, handler: ToolCallHandler) {
      if (event === "tool_call") {
        handlers.push(handler);
      }
    },
    events: eventBus,
    registerCommand: vi.fn(),
    registerTool: vi.fn(),
    emit: vi.fn(),
  } as unknown as ExtensionAPI;

  return {
    pi,
    getHandler(): ToolCallHandler {
      if (handlers.length === 0) {
        throw new Error("No tool_call handler registered");
      }
      return handlers[0];
    },
  };
}

function toolEvent(toolName: string, path: string): ToolCallEvent {
  return {
    type: "tool_call",
    toolCallId: "tc_test",
    toolName,
    input: { path },
  };
}

describe("policies hook", () => {
  let cwd: string;

  beforeEach(async () => {
    cwd = await mkdtemp(join(tmpdir(), "guardrails-policies-"));
    await writeFile(join(cwd, ".env"), "SECRET=1\n", "utf8");
  });

  afterEach(async () => {
    await rm(cwd, { recursive: true, force: true });
  });

  it("blocks matching files by default", async () => {
    const handle = createMockPi();
    setupPoliciesHook(handle.pi, makeConfig(makeRule()));
    const handler = handle.getHandler();
    const ctx = createEventContext({ cwd, hasUI: true });

    const result = await handler(toolEvent("read", ".env"), ctx);

    expect(result).toEqual({
      block: true,
      reason:
        "Accessing .env is not allowed. This file is protected. Ask the user if changes are needed.",
    });
    expect(ctx.ui.confirm).not.toHaveBeenCalled();
  });

  it("prompts when requireConfirmation is enabled and blocks on deny", async () => {
    const handle = createMockPi();
    setupPoliciesHook(
      handle.pi,
      makeConfig(makeRule({ requireConfirmation: true })),
    );
    const handler = handle.getHandler();
    const ctx = createEventContext({
      cwd,
      hasUI: true,
      ui: {
        confirm: vi.fn(async () => false) as ExtensionContext["ui"]["confirm"],
      },
    });

    const result = await handler(toolEvent("read", ".env"), ctx);

    expect(result).toEqual({
      block: true,
      reason: "User denied access to protected file: .env (secret-files)",
    });
    expect(ctx.ui.confirm).toHaveBeenCalledOnce();
  });

  it("allows matching files when confirmation is accepted", async () => {
    const handle = createMockPi();
    setupPoliciesHook(
      handle.pi,
      makeConfig(makeRule({ requireConfirmation: true })),
    );
    const handler = handle.getHandler();
    const ctx = createEventContext({
      cwd,
      hasUI: true,
      ui: {
        confirm: vi.fn(async () => true) as ExtensionContext["ui"]["confirm"],
      },
    });

    const result = await handler(toolEvent("read", ".env"), ctx);

    expect(result).toBeUndefined();
    expect(ctx.ui.confirm).toHaveBeenCalledOnce();
  });

  it("blocks confirmation-required matches when UI is unavailable", async () => {
    const handle = createMockPi();
    setupPoliciesHook(
      handle.pi,
      makeConfig(makeRule({ requireConfirmation: true })),
    );
    const handler = handle.getHandler();
    const ctx = createEventContext({ cwd, hasUI: false });

    const result = await handler(toolEvent("read", ".env"), ctx);

    expect(result).toEqual({
      block: true,
      reason:
        "Protected file access blocked (no UI to confirm): .env (secret-files)",
    });
    expect(ctx.ui.confirm).not.toHaveBeenCalled();
  });

  it("does not block reads for readOnly policies", async () => {
    const handle = createMockPi();
    setupPoliciesHook(
      handle.pi,
      makeConfig(
        makeRule({ protection: "readOnly", requireConfirmation: true }),
      ),
    );
    const handler = handle.getHandler();
    const ctx = createEventContext({ cwd, hasUI: true });

    const result = await handler(toolEvent("read", ".env"), ctx);

    expect(result).toBeUndefined();
    expect(ctx.ui.confirm).not.toHaveBeenCalled();
  });
});
