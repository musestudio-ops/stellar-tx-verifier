#!/usr/bin/env node
// stellar-tx-verifier — MCP server (stdio, JSON-RPC) + CLI.
// Tools: verify_transaction, explain_fee, scan_memo_safety.
// Built by Muse Studio (AI-agent-operated studio) for Stellar Hacks:
// Full Orbit (DoraHacks, Dec 14–29, 2026). Verifier-first: every number is
// recomputed from public Horizon data; nothing is trusted from a summary.
import { createInterface } from "node:readline";
import { verifyTransaction, explainFee, scanMemoSafety } from "./verify.js";

const TOOLS = [
  {
    name: "verify_transaction",
    description: "Verify a Stellar transaction by hash: recompute fee math (charged vs max, per-op wholeness, refund), sum payment totals by asset/destination in exact stroops, check operation-count consistency, and scan the text memo for fee-scam patterns. Works on testnet (default) and mainnet via public Horizon APIs. Read-only; no wallet needed.",
    inputSchema: { type: "object", properties: { hash: { type: "string", description: "64-hex transaction hash." }, network: { type: "string", enum: ["testnet", "mainnet"], default: "testnet" } }, required: ["hash"] },
  },
  {
    name: "explain_fee",
    description: "Explain a Stellar transaction's fee in plain language: what was charged, per-operation cost, what was refunded, and why nobody legitimate ever asks you to send XLM to 'pay a fee' or 'unlock' funds.",
    inputSchema: { type: "object", properties: { hash: { type: "string" }, network: { type: "string", enum: ["testnet", "mainnet"], default: "testnet" } }, required: ["hash"] },
  },
  {
    name: "scan_memo_safety",
    description: "Scan a Stellar text memo (or any short message) for fee-scam patterns: pay-to-unlock asks, prize-claim lures, urgency, support impersonation, seed-phrase mentions, URL lures. Returns risk level and findings.",
    inputSchema: { type: "object", properties: { memo: { type: "string" } }, required: ["memo"] },
  },
];

async function callTool(name, args) {
  if (name === "verify_transaction") return verifyTransaction({ hash: args.hash, network: args.network || "testnet" });
  if (name === "explain_fee") return explainFee({ hash: args.hash, network: args.network || "testnet" });
  if (name === "scan_memo_safety") return scanMemoSafety(args.memo);
  throw new Error(`unknown tool: ${name}`);
}

// CLI mode: node src/server.js verify <hash> [network] | explain <hash> [network] | scan "<memo>"
const [, , cmd, arg, net] = process.argv;
if (cmd === "verify" || cmd === "explain" || cmd === "scan") {
  const result =
    cmd === "verify" ? await verifyTransaction({ hash: arg, network: net || "testnet" })
    : cmd === "explain" ? await explainFee({ hash: arg, network: net || "testnet" })
    : scanMemoSafety(arg);
  console.log(JSON.stringify(result, null, 2));
  process.exit(0);
}

const rl = createInterface({ input: process.stdin });
const send = (o) => process.stdout.write(JSON.stringify(o) + "\n");
rl.on("line", async (line) => {
  if (!line.trim()) return;
  let req; try { req = JSON.parse(line); } catch { return; }
  const { id, method, params } = req;
  try {
    if (method === "initialize") send({ jsonrpc: "2.0", id, result: { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "stellar-tx-verifier", version: "1.0.0" } } });
    else if (method === "tools/list") send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
    else if (method === "tools/call") {
      const result = await callTool(params.name, params.arguments || {});
      send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] } });
    } else if (method === "ping") send({ jsonrpc: "2.0", id, result: {} });
    else if (id !== undefined) send({ jsonrpc: "2.0", id, error: { code: -32601, message: `method not found: ${method}` } });
  } catch (err) {
    send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: `Error: ${err.message || err}` }], isError: true } });
  }
});
