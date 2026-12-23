/**
 * AEL for pi: checks the agent's edits against the repository's committed `.ael/` spec.
 *
 * Install with `ael hook install pi` for this project or add `--global` for all sessions.
 * It runs `ael` (`$AEL_BIN` overrides it) in the session folder, so install the CLI globally.
 * In a repository whose base revision has no `.ael/`, every hook prints nothing.
 *
 * | pi event              | `ael hook pi` | Effect                                              |
 * | --------------------- | ------------- | --------------------------------------------------- |
 * | `before_agent_start`  | session-start | seeds open errors; injects the system map only when `noMap` is false |
 * | `session_compact`     | session-start | marks the cached system map for refresh on next run |
 * | `tool_result`         | post-tool-use | new or resolved errors, added to the tool result    |
 * | `agent_before_settle` | stop          | open errors continue the run once, then only notify |
 */
import type {
  ExtensionAPI,
  ExtensionContext,
  ToolResultEvent,
} from "@earendil-works/pi-coding-agent";

type HookEvent = "session-start" | "post-tool-use" | "stop";
/** What `ael hook pi` answers: one `{decision, message}` line, or nothing. */
type Response = { readonly decision: "block" | "context" | "notice"; readonly message: string };
type HookOutcome =
  | { readonly ok: true; readonly response: Response | undefined }
  | { readonly ok: false };

export type AelExtensionOptions = {
  /** Path or name of the `ael` binary (defaults to `$AEL_BIN` or `"ael"`). */
  readonly bin?: string;
  /** Additional tool names that trigger `post-tool-use` checks. */
  readonly mutatingTools?: Iterable<string>;
  /** Disable all AEL hooks (defaults to `$AEL_PI_DISABLE`). */
  readonly disable?: boolean;
  /** Skip `<ael_system_map>` prompt injection while keeping edit and stop checks (defaults to `true`; set `noMap: false` or `AEL_PI_NO_MAP=0` to inject the map). */
  readonly noMap?: boolean;
};

/** Tools that can change files. A result of one runs a check, even a failed one. */
const DEFAULT_MUTATING_TOOLS: readonly string[] = [
  "edit",
  "write",
  "bash",
  "powershell",
  "apply_patch",
  "exec_command",
  "exec",
  "multiedit",
  "str_replace_editor",
];
const TRUTHY_ENV_FLAGS: ReadonlySet<string> = new Set(["1", "true", "yes"]);
/** The same limit as a Claude Code hook; Esc stops a post-tool-use check early (`ctx.signal`). */
const HOOK_TIMEOUT_MS = 60_000;
/**
 * pi passes `ctx.signal` only while a run is active, so Esc cannot stop session start or stop,
 * which run before and after it. A shorter limit keeps a stuck check from holding pi for a
 * minute; 15 s is well above a cold compile here.
 */
const UNINTERRUPTIBLE_TIMEOUT_MS = 15_000;
const MAP_SECTION = "ael_system_map";
const CHECK_MESSAGE = "ael-check";

/**
 * The package and a project copy can both load in one pi process. The first instance that
 * starts a session owns it, so a session gets each check once.
 */
const OWNERS = Symbol.for("ael.pi.session-owners");

function sessionOwners(): Map<string, object> {
  const registry: typeof globalThis & { [OWNERS]?: Map<string, object> } = globalThis;
  registry[OWNERS] ??= new Map();
  return registry[OWNERS];
}

function envFlag(name: string): boolean {
  const value = process.env[name]?.trim().toLowerCase();
  return value !== undefined && TRUTHY_ENV_FLAGS.has(value);
}

function envList(name: string): string[] {
  return (process.env[name] ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function isMutatingToolResult(
  event: Pick<ToolResultEvent, "toolName" | "input">,
  mutatingTools: ReadonlySet<string>,
): boolean {
  return (
    mutatingTools.has(event.toolName) &&
    !(event.toolName === "str_replace_editor" && event.input?.command === "view")
  );
}

function parseResponse(stdout: string): Response | undefined {
  const line = stdout.trim();
  if (line === "") return undefined;
  const unexpected = (cause?: unknown) =>
    new Error(`unexpected \`ael hook pi\` output: ${line}`, { cause });
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch (error) {
    throw unexpected(error);
  }
  if (typeof value === "object" && value !== null && "decision" in value && "message" in value) {
    const { decision, message } = value;
    if (
      (decision === "block" || decision === "context" || decision === "notice") &&
      typeof message === "string"
    ) {
      return { decision, message };
    }
  }
  throw unexpected();
}

const errorText = (error: unknown): string =>
  error instanceof Error ? error.message : String(error);

function warn(ctx: ExtensionContext, message: string): void {
  if (ctx.hasUI) ctx.ui.notify(message, "warning");
}

export function createAelExtension(options: AelExtensionOptions = {}) {
  return function ael(pi: ExtensionAPI): void {
    if (options.disable ?? envFlag("AEL_PI_DISABLE")) return;

    const bin = options.bin ?? process.env.AEL_BIN ?? "ael";
    const noMap =
      options.noMap ??
      (process.env.AEL_PI_NO_MAP === undefined ? true : envFlag("AEL_PI_NO_MAP"));
    const mutatingTools = new Set<string>([
      ...DEFAULT_MUTATING_TOOLS,
      ...envList("AEL_PI_MUTATING_TOOLS"),
      ...(options.mutatingTools ?? []),
    ]);

    const owner = {};
    let owns = false;
    let ownedSessionId: string | undefined = undefined;
    /** True after a blocked stop continued the run, until the next run starts. */
    let stopHookActive = false;
    /** Calls whose nested calls changed files: codemode scripts and other tool callers. */
    const changedCalls = new Set<string>();
    /** Per-session map cache: `undefined` = unfetched, `null` = none, `string` = map markdown. */
    let cachedMap: string | null | undefined = undefined;
    /** True after context compaction so the next run refreshes the system map and context. */
    let refreshPending = false;
    let failureShown = false;

    // A broken hook fails open, like a Claude Code hook error: the agent keeps working, and
    // the person sees the first failure until a hook succeeds again.
    function hookFailed(ctx: ExtensionContext, detail: string): HookOutcome {
      if (!failureShown) warn(ctx, `AEL: ${detail}`);
      failureShown = true;
      return { ok: false };
    }

    async function hook(
      event: HookEvent,
      ctx: ExtensionContext,
      flags: readonly string[] = [],
    ): Promise<HookOutcome> {
      const args = ["hook", "pi", event, "--session-id", ctx.sessionManager.getSessionId(), ...flags];
      const command = `${bin} hook pi ${event}`;
      let result;
      try {
        result = await pi.exec(bin, args, {
          cwd: ctx.cwd,
          timeout: event === "post-tool-use" ? HOOK_TIMEOUT_MS : UNINTERRUPTIBLE_TIMEOUT_MS,
          ...(ctx.signal === undefined ? {} : { signal: ctx.signal }),
        });
      } catch (error) {
        return hookFailed(ctx, `cannot run \`${bin}\`: ${errorText(error)}`);
      }
      if (result.killed) {
        return ctx.signal?.aborted
          ? { ok: false }
          : hookFailed(ctx, `\`${command}\` did not finish`);
      }
      if (result.code !== 0) {
        return hookFailed(ctx, `\`${command}\` exited ${result.code}: ${result.stderr.trim()}`);
      }
      let response;
      try {
        response = parseResponse(result.stdout);
      } catch (error) {
        return hookFailed(ctx, errorText(error));
      }
      failureShown = false;
      return { ok: true, response };
    }

    pi.on("session_start", (_event, ctx) => {
      const owners = sessionOwners();
      const id = ctx.sessionManager.getSessionId();
      if (ownedSessionId !== undefined && ownedSessionId !== id && owners.get(ownedSessionId) === owner) {
        owners.delete(ownedSessionId);
      }
      owns = !owners.has(id) || owners.get(id) === owner;
      if (owns) {
        owners.set(id, owner);
        ownedSessionId = id;
      } else {
        ownedSessionId = undefined;
      }
      stopHookActive = false;
      changedCalls.clear();
      cachedMap = undefined;
      refreshPending = false;
    });

    pi.on("session_compact", () => {
      if (!owns) return;
      refreshPending = true;
    });

    pi.on("session_shutdown", (_event, ctx) => {
      const owners = sessionOwners();
      const id = ctx.sessionManager.getSessionId();
      if (owners.get(id) === owner) owners.delete(id);
      if (ownedSessionId !== undefined && owners.get(ownedSessionId) === owner) {
        owners.delete(ownedSessionId);
      }
      owns = false;
      ownedSessionId = undefined;
      cachedMap = undefined;
      refreshPending = false;
    });

    pi.on("before_agent_start", async (event, ctx) => {
      if (!owns) return;
      stopHookActive = false;
      if (cachedMap === undefined || refreshPending) {
        const outcome = await hook("session-start", ctx, noMap ? [] : ["--include-map"]);
        if (outcome.ok) {
          refreshPending = false;
          const { response } = outcome;
          if (noMap) {
            cachedMap = null;
            if (response !== undefined) {
              if (ctx.hasUI) {
                warn(ctx, response.message);
              } else {
                // Headless runs have no UI, so surface the baseline notice to the agent.
                event.systemPromptOptions.sections[MAP_SECTION] = response.message;
              }
            }
          } else if (response?.decision === "context") {
            cachedMap = response.message;
          } else {
            cachedMap = null;
            if (response !== undefined) warn(ctx, response.message);
          }
        } else if (cachedMap === undefined) {
          return;
        }
      }
      if (cachedMap !== null && cachedMap !== undefined) {
        event.systemPromptOptions.sections[MAP_SECTION] = cachedMap;
      }
    });

    pi.on("tool_result", async (event, ctx) => {
      if (!owns) return;
      const changed =
        changedCalls.delete(event.toolCallId) || isMutatingToolResult(event, mutatingTools);
      if (!changed) return;
      // A nested result reaches only its caller's script, so the caller's result gets one
      // check after all of its changes.
      if (event.parentToolCallId !== undefined) {
        changedCalls.add(event.parentToolCallId);
        return;
      }
      const outcome = await hook("post-tool-use", ctx);
      if (!outcome.ok || outcome.response === undefined) return;
      const { response } = outcome;
      if (response.decision === "notice") {
        warn(ctx, response.message);
        return;
      }
      return {
        content: [...event.content, { type: "text", text: response.message }],
        // Replacing `content` alone would drop the structured result.
        ...(event.structuredContent === undefined
          ? {}
          : { structuredContent: event.structuredContent }),
      };
    });

    pi.on("agent_before_settle", async (event, ctx) => {
      if (!owns || event.outcome !== "completed") return;
      const outcome = await hook("stop", ctx, stopHookActive ? ["--stop-hook-active"] : []);
      if (!outcome.ok || outcome.response === undefined) return;
      const { response } = outcome;
      if (response.decision !== "block") {
        warn(ctx, response.message);
        return;
      }
      // The run ends on an assistant message, so `event.context` cannot continue yet; the
      // message added here makes it continuable, and pi checks that after it commits it.
      stopHookActive = true;
      return {
        entries: [
          ...event.entries,
          {
            type: "custom_message",
            customType: CHECK_MESSAGE,
            content: response.message,
            display: true,
          },
        ],
        continue: true,
      };
    });

    pi.on("agent_settled", () => {
      changedCalls.clear();
    });
  };
}

export default createAelExtension();
