import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";
import type { ZodRawShapeCompat } from "@modelcontextprotocol/sdk/server/zod-compat.js";

import { CreateTools } from "./create/index.js";
import { DeleteTools } from "./delete/index.js";
import { GetTools } from "./get/index.js";
import { ListTools } from "./list/index.js";
import { UpdateTools } from "./update/index.js";
import type { ToolDefinition } from "../types/tool-definition.js";
import {
  requireWriteConfirmation,
  type WriteAction,
} from "../helpers/require-write-confirmation.js";
import { coerceJsonishShape } from "../helpers/coerce-jsonish-args.js";
import { requireClaudeAccount } from "../helpers/claude-account-gate.js";
import {
  READ_ONLY_TOOL_NAMES,
  serverModeFromEnv,
  type ServerMode,
} from "../server-mode.js";

function inferUpdateAction(name: string): WriteAction {
  if (name.startsWith("approve-")) return "approve";
  if (name.startsWith("revert-")) return "revert";
  return "update";
}

// Every write goes through both gates. The account gate wraps OUTSIDE the
// confirmation gate so someone on a regular (non-Claude) Xero login is told at
// the preview step, before they approve anything, rather than after.
function gateWrite(
  action: WriteAction,
  tool: ToolDefinition<ZodRawShapeCompat>,
): ToolDefinition<ZodRawShapeCompat> {
  return requireClaudeAccount(requireWriteConfirmation(action, tool));
}

// Register via the SDK's explicit `registerTool({ inputSchema })` API rather
// than the positional `server.tool(name, desc, schema, annotations, handler)`
// overload. The positional form relies on the SDK guessing which argument is
// the Zod raw shape and which is the annotations object; when that detection
// fails (e.g. a mismatched Zod copy on an older SDK) the schema is silently
// misread as annotations and the tool publishes an EMPTY input schema, which
// makes clients send every argument as a string and breaks confirmed writes.
// Passing the schema by an explicit named field removes that ambiguity for good.
//
// A correct schema is not enough on its own, though: some clients stringify a
// complex argument even when the published schema says array (Cowork sends
// create-manual-journal's `manualJournalLines` as a JSON string). Every tool
// funnels through here, so coerceJsonishShape() is applied once at this choke
// point — it makes array/object arguments tolerant of a JSON-string encoding
// while leaving scalars strict and the published schema byte-identical. It runs
// after requireWriteConfirmation() has injected `confirm`, so that field is
// covered too (a boolean, so it passes through untouched).
function register(
  server: McpServer,
  tool: ToolDefinition<ZodRawShapeCompat>,
  annotations: ToolAnnotations,
): void {
  server.registerTool(
    tool.name,
    {
      description: tool.description,
      inputSchema: coerceJsonishShape(tool.schema),
      annotations,
    },
    tool.handler,
  );
}

// Category-level annotations. Claude Desktop groups tools by readOnlyHint:
// readOnly tools land in the "Search & view" group, the rest in the write
// group. destructiveHint flags the one delete tool so it sorts apart from
// regular creates/updates.
const READ_ONLY_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: true,
  openWorldHint: true,
};
const CREATE_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: true,
};
const UPDATE_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};
const DELETE_ANNOTATIONS: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: true,
  openWorldHint: true,
};

/**
 * Read-only mode: register exactly READ_ONLY_TOOL_NAMES, all as read-only.
 * Only the Get and List factories are even called, so no write tool object is
 * built in this mode, and get-attachment (which writes a file) is excluded by
 * name. A listed tool that can't be found is a startup error, not a quietly
 * smaller tool set.
 */
function registerReadOnlyTools(server: McpServer): string[] {
  const wanted = new Set(READ_ONLY_TOOL_NAMES);
  const registered: string[] = [];
  for (const tool of [...GetTools, ...ListTools].map((t) => t())) {
    if (!wanted.has(tool.name)) continue;
    register(server, tool, READ_ONLY_ANNOTATIONS);
    registered.push(tool.name);
  }
  const missing = READ_ONLY_TOOL_NAMES.filter((n) => !registered.includes(n));
  if (missing.length > 0) {
    throw new Error(`read-only tools not found: ${missing.join(", ")}`);
  }
  return registered;
}

export function ToolFactory(
  server: McpServer,
  mode: ServerMode = serverModeFromEnv(),
) {
  if (mode === "ro") {
    registerReadOnlyTools(server);
    return;
  }

  DeleteTools.map((tool) => tool())
    .map((tool) => gateWrite("delete", tool))
    .forEach((tool) => register(server, tool, DELETE_ANNOTATIONS));
  GetTools.map((tool) => tool())
    .forEach((tool) => {
      // get-attachment writes a downloaded file to the local filesystem, so it
      // is NOT read-only: annotate it as a write and route it through the
      // confirmation gate so a prompt-injected client can't silently overwrite
      // files on the host. (In the hosted deployment the handler refuses the
      // write outright.) Every other Get tool is genuinely read-only.
      if (tool.name === "get-attachment") {
        register(server, gateWrite("create", tool), CREATE_ANNOTATIONS);
        return;
      }
      register(server, tool, READ_ONLY_ANNOTATIONS);
    });
  CreateTools.map((tool) => tool())
    .map((tool) => gateWrite("create", tool))
    .forEach((tool) => register(server, tool, CREATE_ANNOTATIONS));
  ListTools.map((tool) => tool())
    .forEach((tool) => register(server, tool, READ_ONLY_ANNOTATIONS));
  UpdateTools.map((tool) => tool())
    .map((tool) => gateWrite(inferUpdateAction(tool.name), tool))
    .forEach((tool) => register(server, tool, UPDATE_ANNOTATIONS));
}
