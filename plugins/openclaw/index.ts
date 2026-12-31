import { execFileSync } from "node:child_process";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";

interface CompactConfig {
  binaryPath?: string;
  dbPath?: string;
}

interface EngineFactoryCtx {
  workspaceDir?: string;
  cwd?: string;
  sessionId?: string;
}

function runCore(
  cfg: CompactConfig,
  args: string[],
  stdinJson?: Record<string, unknown>,
): string {
  const bin = cfg.binaryPath || "cinderstar-compact";
  const fullArgs = [...args];
  if (cfg.dbPath) {
    fullArgs.push("--db", cfg.dbPath);
  }
  return execFileSync(bin, fullArgs, {
    input: stdinJson ? JSON.stringify(stdinJson) : undefined,
    encoding: "utf8",
    timeout: 5000,
    stdio: ["pipe", "pipe", "pipe"],
  }).trim();
}

function extractMessageText(message: unknown): { role?: string; text: string } {
  if (!message || typeof message !== "object") {
    return { text: "" };
  }
  const msg = message as { role?: string; content?: unknown; text?: unknown };
  if (typeof msg.content === "string") {
    return { role: msg.role, text: msg.content };
  }
  if (Array.isArray(msg.content)) {
    const joined = msg.content
      .map((part) => {
        if (typeof part === "string") return part;
        if (part && typeof part === "object" && "text" in part) {
          return String((part as { text?: unknown }).text ?? "");
        }
        return "";
      })
      .filter(Boolean)
      .join("\n");
    return { role: msg.role, text: joined };
  }
  if (typeof msg.text === "string") {
    return { role: msg.role, text: msg.text };
  }
  return { role: msg.role, text: "" };
}

export default definePluginEntry({
  id: "cinderstar-compact",
  register(api) {
    const cfg: CompactConfig = (api.pluginConfig ?? api.config ?? {}) as CompactConfig;

    api.registerContextEngine("cinderstar-compact", (ctx?: EngineFactoryCtx) => {
      const defaultCwd = ctx?.workspaceDir ?? ctx?.cwd;
      const defaultSid = ctx?.sessionId ?? "default";

      return {
        info: {
          id: "cinderstar-compact",
          name: "Cinderstar Compact",
          ownsCompaction: true,
        },
        async ingest(event: {
          sessionId?: string;
          cwd?: string;
          message?: unknown;
          role?: string;
          text?: string;
        }) {
          try {
            const parsed = event.message
              ? extractMessageText(event.message)
              : { role: event.role, text: event.text ?? "" };
            if (parsed.role === "user" && parsed.text.trim()) {
              runCore(cfg, ["hook", "user-prompt"], {
                session_id: event.sessionId ?? defaultSid,
                cwd: event.cwd ?? defaultCwd,
                prompt: parsed.text,
              });
            }
            return { ingested: true };
          } catch {
            return { ingested: false };
          }
        },
        async assemble(params: {
          sessionId?: string;
          cwd?: string;
          messages?: unknown[];
        }) {
          const messages = params.messages ?? [];
          const sid = params.sessionId ?? defaultSid;
          const ws = params.cwd ?? defaultCwd;
          const args = ["brief", "--session", sid];
          if (ws) {
            args.push("--workspace", String(ws));
          }
          try {
            const brief = runCore(cfg, args);
            return {
              messages,
              estimatedTokens: Math.ceil(brief.length / 4),
              systemPromptAddition: brief,
            };
          } catch {
            return {
              messages,
              estimatedTokens: 0,
              systemPromptAddition: "",
            };
          }
        },
        async compact(params: { sessionId?: string; cwd?: string }) {
          const sid = params.sessionId ?? defaultSid;
          try {
            // Only compact() bumps compaction_count; before_compaction is read-only.
            const brief = runCore(cfg, ["hook", "pre-compact", "--format", "text"], {
              session_id: sid,
              cwd: params.cwd ?? defaultCwd,
            });
            return { ok: true, compacted: true, summary: brief };
          } catch {
            return { ok: false, compacted: false, summary: "" };
          }
        },
      };
    });

    api.on(
      "after_tool_call",
      async (
        event: {
          toolName?: string;
          params?: Record<string, unknown>;
          input?: Record<string, unknown>;
          sessionId?: string;
          cwd?: string;
        },
        hookCtx?: { sessionId?: string; cwd?: string; workspaceDir?: string },
      ) => {
        try {
          runCore(cfg, ["hook", "post-tool"], {
            session_id: event.sessionId ?? hookCtx?.sessionId ?? "default",
            cwd: event.cwd ?? hookCtx?.workspaceDir ?? hookCtx?.cwd,
            tool_name: event.toolName ?? "",
            tool_input: event.params ?? event.input ?? {},
          });
        } catch {
          // Never fail an agent turn because of metadata tracking.
        }
      },
    );

    api.on(
      "before_compaction",
      async (
        event: { sessionId?: string; cwd?: string },
        hookCtx?: { sessionId?: string; cwd?: string; workspaceDir?: string },
      ) => {
        try {
          // Read-only refresh (post-compact format does not double-bump compaction_count).
          runCore(cfg, ["hook", "post-compact", "--format", "text"], {
            session_id: event.sessionId ?? hookCtx?.sessionId ?? "default",
            cwd: event.cwd ?? hookCtx?.workspaceDir ?? hookCtx?.cwd,
          });
        } catch {
          // Non-fatal fallback.
        }
      },
    );
  },
});
