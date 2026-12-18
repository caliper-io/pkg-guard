#!/usr/bin/env node
/**
 * Minimal stdio JSON-RPC 2.0 MCP client for pkg-guard.
 */

import readline from "node:readline";

const BASE_URL = (process.env.PKG_GUARD_URL || "https://pkg-guard.caliper-io.workers.dev").replace(/\/+$/, "");

const TOOLS = [
  {
    name: "pkg_audit",
    description: "Audit an npm, pypi, or crates package for OSV CVEs, license, and maintenance risk ($0.005 USDC via x402).",
    inputSchema: {
      type: "object",
      properties: {
        ecosystem: { type: "string", enum: ["npm", "pypi", "crates"] },
        package: { type: "string" },
        version: { type: "string" },
        payment_signature: { type: "string" },
      },
      required: ["ecosystem", "package"],
    },
  },
];

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", async (line) => {
  if (!line.trim()) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch {
    return;
  }
  const { id, method, params } = req;
  if (method === "initialize") {
    return send({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "pkg-guard-mcp", version: "0.1.0" },
      },
    });
  }
  if (method === "tools/list") {
    return send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
  }
  if (method === "tools/call") {
    const { name, arguments: args = {} } = params || {};
    if (name !== "pkg_audit") {
      return send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } });
    }
    try {
      const qs = args.version ? `?version=${encodeURIComponent(args.version)}` : "";
      const headers = { Accept: "application/json" };
      const sig = args.payment_signature || process.env.X402_PAYMENT_SIGNATURE;
      if (sig) headers["PAYMENT-SIGNATURE"] = sig;
      const resp = await fetch(
        `${BASE_URL}/v1/audit/${encodeURIComponent(args.ecosystem)}/${encodeURIComponent(args.package)}${qs}`,
        { headers }
      );
      const body = JSON.parse(await resp.text());
      const out = {
        status: resp.status,
        payment_required_header: resp.headers.get("PAYMENT-REQUIRED"),
        payment_response_header: resp.headers.get("PAYMENT-RESPONSE"),
        body,
      };
      return send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] } });
    } catch (err) {
      return send({ jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: String(err?.message || err) }] } });
    }
  }
  if (id !== undefined) {
    send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unsupported method: ${method}` } });
  }
});
