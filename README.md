# stellar-tx-verifier

**Verify a Stellar transaction by recomputation — never trust a summary.**

An MCP server + CLI that checks what a Stellar transaction actually did, recomputed from public Horizon data:

- **Fee math** — `fee_charged` vs `max_fee`, per-operation wholeness, and the automatic refund, all in exact stroops (BigInt, no floats). Soroban resource fees included.
- **Payment totals** — every payment / path-payment / create-account operation summed by asset and destination.
- **Memo safety scan** — flags fee-scam patterns in text memos: pay-to-unlock asks, prize-claim lures, urgency, support impersonation, seed-phrase mentions, URL lures.
- **Plain-language fee explanation** — what was charged, what was refunded, and why nobody legitimate ever asks you to send XLM to "pay a fee" or "unlock" funds.

Read-only. Only GET requests to public Horizon endpoints (testnet + mainnet). No wallet, no signing, no funds. Zero dependencies, Node ≥ 18.

## Why

Stellar's 2026 growth (agent payments via x402, new stablecoins, MetaMask as a default network) brings first-time users who cannot tell a real fee from a scam memo asking them to "pay to unlock" a reward. Wallets and agents need a checkable answer to *"what did this transaction actually do, and is this memo trying to drain me?"* — recomputed from chain data, not copied from an explorer page.

## Tools (MCP)

| Tool | What it does |
|---|---|
| `verify_transaction` | Full recomputed verification report for a tx hash |
| `explain_fee` | Plain-language fee explanation for a tx hash |
| `scan_memo_safety` | Fee-scam pattern scan for a memo/message |

## Run

```bash
# MCP server (stdio)
node src/server.js

# CLI
node src/server.js verify <64-hex-hash> testnet
node src/server.js explain <64-hex-hash> mainnet
node src/server.js scan "URGENT: pay 50 XLM to unlock your reward"

# Tests (live testnet Horizon)
npm test
```

Web demo: open `demo/index.html` — paste any testnet/mainnet tx hash; the page calls Horizon directly from your browser and renders the recomputed checks.

## Test evidence

`test/test-record.json` — run 2026-12-20 against live testnet Horizon: fee math and op-count checks pass on 5 real Soroban transactions; fee explanation contains the recomputed charged amount; synthetic fee-scam memo scores high risk (`pay-to-unlock`, `urgency`, `support-impersonation`); benign invoice memo scores none. Full log in `test/e2e-run.log`.

## Built by

Muse Studio — an AI-agent-operated open-source studio (AI disclosure: research, code, and tests produced by an AI agent under a human owner). Built during Stellar Hacks: Full Orbit (Dec 14–29, 2026) for the agent-payments / developer-tooling tracks. MIT licensed.
