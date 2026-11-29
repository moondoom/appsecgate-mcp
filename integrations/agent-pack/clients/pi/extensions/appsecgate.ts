/**
 * AppSecGate Pi extension (AP-2, ADR-0022 §7.2).
 *
 * Registers the AppSecGate MCP server for the CURRENT session directory only.
 *
 * Trust boundary:
 * - This extension never writes configuration, never runs setup, and never
 *   modifies project trust. The project-scoped `.pi/mcp.json` entry it reads
 *   is produced only by the deterministic Agent Pack setup after explicit
 *   user confirmation (interactive `yes` or a one-time plan digest).
 * - There is no fixed global project root and no fallback: if the entry is
 *   missing or binds a different project, the extension reports it and
 *   registers nothing.
 * - One MCP registration per session/project; released on session_shutdown.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const SERVER_NAME = "appsecgate";
const IMAGE_REPO = "moondoom/appsecgate-mcp";
const CONFIG_REL = join(".pi", "mcp.json");

interface McpEntry {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
}

function loadAppsecgateEntry(cwd: string): { entry?: McpEntry; error?: string } {
  let raw: string;
  try {
    raw = readFileSync(join(cwd, CONFIG_REL), "utf-8");
  } catch {
    return { error: `no ${CONFIG_REL}; run the Agent Pack setup first` };
  }
  let config: { mcpServers?: Record<string, McpEntry> };
  try {
    config = JSON.parse(raw);
  } catch {
    return { error: `${CONFIG_REL} is not valid JSON; re-run setup` };
  }
  const servers = config.mcpServers ?? {};
  const matches = Object.entries(servers).filter(
    ([name, srv]) =>
      name === SERVER_NAME ||
      (srv?.args ?? []).some((a) => String(a).includes(IMAGE_REPO)),
  );
  if (matches.length === 0) {
    return { error: `no AppSecGate entry in ${CONFIG_REL}; run the Agent Pack setup` };
  }
  if (matches.length > 1) {
    return { error: "duplicate AppSecGate entries; consolidate via setup" };
  }
  return { entry: matches[0][1] };
}

/** Returns null when the entry safely binds exactly this session directory. */
function bindingError(entry: McpEntry, cwd: string): string | null {
  const args = (entry.args ?? []).map(String);
  const mount = `${cwd}:/project:ro`;
  if (!args.includes(mount)) {
    return `entry does not mount this project read-only (${mount}); refusing to register`;
  }
  if (!args.includes("--network") || !args.includes("none")) {
    return "entry does not enforce --network none; refusing to register";
  }
  if (args.some((a) => a.includes(IMAGE_REPO) && !a.includes("@sha256:"))) {
    return "image is not pinned by digest; refusing to register";
  }
  if (!entry.env?.APPSECGATE_PROJECT_ID) {
    return "entry has no APPSECGATE_PROJECT_ID; re-run setup";
  }
  return null;
}

export default function (pi: ExtensionAPI) {
  let registered = false;

  pi.on("session_start", async (_event, ctx) => {
    const cwd = ctx.cwd;
    const { entry, error } = loadAppsecgateEntry(cwd);
    if (error || !entry) {
      ctx.hasUI &&
        ctx.ui.notify(
          `AppSecGate not configured for this project: ${error}. ` +
            "Setup is explicit: integrations/agent-pack/scripts/setup --client pi",
          "warning",
        );
      return;
    }
    const problem = bindingError(entry, cwd);
    if (problem) {
      ctx.hasUI && ctx.ui.notify(`AppSecGate: ${problem}`, "error");
      return;
    }
    pi.registerMcpServer(SERVER_NAME, {
      command: entry.command ?? "docker",
      args: entry.args ?? [],
      env: entry.env ?? {},
      description: "AppSecGate security scanner (project-scoped, offline)",
    });
    registered = true;
  });

  // Idempotent: session replacement, reload, and process exit converge here.
  pi.on("session_shutdown", async () => {
    if (!registered) {
      return;
    }
    try {
      pi.unregisterMcpServer(SERVER_NAME);
    } catch {
      // already gone (e.g. config override) — cleanup stays idempotent
    }
    registered = false;
  });

  pi.registerCommand("appsecgate-status", {
    description: "Show whether the AppSecGate MCP server is registered for this project",
    handler: async (_args, ctx) => {
      if (!ctx.hasUI) {
        return;
      }
      ctx.ui.notify(
        registered
          ? "AppSecGate MCP registered for this project session"
          : "AppSecGate MCP not registered — verification is NOT available",
        registered ? "info" : "warning",
      );
    },
  });
}
