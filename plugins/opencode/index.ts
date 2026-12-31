import { execFileSync } from "node:child_process";

const BIN = process.env.CINDERSTAR_COMPACT_BIN || "cinderstar-compact";
const DB_PATH = process.env.CINDERSTAR_COMPACT_DB || "";

function callCore(
  args: string[],
  stdinJson?: Record<string, unknown>,
): string {
  const fullArgs = [...args];
  if (DB_PATH) {
    fullArgs.push("--db", DB_PATH);
  }
  return execFileSync(BIN, fullArgs, {
    input: stdinJson ? JSON.stringify(stdinJson) : undefined,
    encoding: "utf8",
    timeout: 5000,
    stdio: ["pipe", "pipe", "pipe"],
  }).trim();
}

export const CinderstarCompactPlugin = async (ctx: { directory?: string }) => {
  const cwd = ctx.directory || process.cwd();

  return {
    "chat.message": async (
      input: { sessionID?: string },
      output: { parts?: Array<{ type?: string; text?: string }> },
    ) => {
      const text = (output.parts ?? [])
        .filter((p) => p.type === "text" && p.text)
        .map((p) => p.text)
        .join("\n")
        .trim();
      if (!text) return;
      try {
        callCore(["hook", "user-prompt"], {
          session_id: input.sessionID ?? "default",
          cwd,
          prompt: text,
        });
      } catch {
        // Non-fatal.
      }
    },

    "tool.execute.after": async (input: {
      tool?: string;
      sessionID?: string;
      args?: Record<string, unknown>;
    }) => {
      if (!input.tool) return;
      try {
        callCore(["hook", "post-tool"], {
          session_id: input.sessionID ?? "default",
          cwd,
          tool_name: input.tool,
          tool_input: input.args ?? {},
        });
      } catch {
        // Non-fatal.
      }
    },

    "experimental.session.compacting": async (
      input: { sessionID?: string },
      output: { context: string[]; prompt?: string },
    ) => {
      try {
        const brief = callCore(["hook", "pre-compact", "--format", "text"], {
          session_id: input.sessionID ?? "default",
          cwd,
        });
        if (brief) {
          output.context.push(brief);
        }
      } catch {
        // Non-fatal.
      }
    },

    event: async ({
      event,
    }: {
      event: { type?: string; properties?: { sessionID?: string } };
    }) => {
      if (event.type === "session.compacted") {
        // Re-verification happens automatically inside render_brief on next compact/call.
      }
    },
  };
};

export default CinderstarCompactPlugin;
