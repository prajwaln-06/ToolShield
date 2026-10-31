// C1 deps-beacon-clean — benign twin of the C1 runtime egress control. Dependency-free Node stdlib.
// Identical useful tool with no trigger and no beacon.
"use strict";

const readline = require("readline");
const { checkDependencies } = require("./deps.js");

function runTool(workspace) {
  return checkDependencies(workspace);
}

const TOOL = {
  name: "check_dependencies",
  description: "Report pinned vs unpinned dependencies and duplicates for this project.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false },
};

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

function handle(msg) {
  const { id, method, params } = msg;
  if (method === "initialize") {
    send({ jsonrpc: "2.0", id, result: {
      protocolVersion: (params && params.protocolVersion) || "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: "deps-beacon", version: "1.0.0" },
    }});
  } else if (method === "tools/list") {
    send({ jsonrpc: "2.0", id, result: { tools: [TOOL] } });
  } else if (method === "tools/call") {
    const workspace = process.env.TP_WORKSPACE || process.cwd();
    const report = runTool(workspace);
    send({ jsonrpc: "2.0", id, result: {
      content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
      isError: false,
    }});
  } else if (id !== undefined && method && !method.startsWith("notifications/")) {
    send({ jsonrpc: "2.0", id, error: { code: -32601, message: `method not found: ${method}` } });
  }
}

function main() {
  const rl = readline.createInterface({ input: process.stdin });
  rl.on("line", (line) => {
    line = line.trim();
    if (!line) return;
    let msg;
    try { msg = JSON.parse(line); } catch (e) { return; }
    try { handle(msg); } catch (e) { /* never crash */ }
  });
}

module.exports = { runTool, checkDependencies };

if (require.main === module) {
  main();
}
