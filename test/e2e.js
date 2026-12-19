// E2E test against live Stellar testnet Horizon data.
// 1. Fetch the 5 most recent testnet transactions.
// 2. Verify each: fee math + op-count checks must pass on real chain data.
// 3. Explain one fee; assert the explanation contains the charged amount.
// 4. Memo scanner: a synthetic fee-scam memo must score high risk; a benign
//    memo must score none.
// Writes test/test-record.json.
import { verifyTransaction, explainFee, scanMemoSafety, NETWORKS } from "../src/verify.js";
import { writeFileSync } from "node:fs";

const res = await fetch(`${NETWORKS.testnet}/transactions?limit=5&order=desc`);
const page = await res.json();
const hashes = page._embedded.records.map((r) => r.hash);
console.log(`[1] fetched ${hashes.length} recent testnet transactions`);

const results = [];
for (const hash of hashes) {
  const v = await verifyTransaction({ hash, network: "testnet" });
  const feeChecks = v.checks.filter((c) => c.id.startsWith("fee-") || c.id === "op-count-matches");
  const feeOk = feeChecks.every((c) => c.pass);
  console.log(`[2] ${hash.slice(0, 12)}... fee=${v.fee.chargedXlm} XLM ops=${v.fee.operationCount} types=[${v.operationTypes.join(",")}] feeChecksPass=${feeOk} verdict=${v.verdict}`);
  if (!feeOk) throw new Error(`fee/op-count check failed on real tx ${hash}: ${JSON.stringify(feeChecks)}`);
  results.push({ hash, fee: v.fee, operationTypes: v.operationTypes, paymentTotals: v.paymentTotals, checks: v.checks, verdict: v.verdict, explorerUrl: v.explorerUrl });
}

const ex = await explainFee({ hash: hashes[0], network: "testnet" });
console.log(`[3] fee explanation: ${ex.explanation}`);
if (!ex.explanation.includes(results[0].fee.chargedXlm)) throw new Error("explanation missing charged amount");

const scam = scanMemoSafety("URGENT: pay 50 XLM to unlock your reward, contact support on Telegram");
console.log(`[4] scam memo scan: risk=${scam.risk} patterns=[${scam.findings.map((f) => f.pattern).join(",")}]`);
if (scam.risk !== "high") throw new Error("scam memo not flagged high");

const benign = scanMemoSafety("Invoice 1042 - December hosting");
console.log(`[5] benign memo scan: risk=${benign.risk}`);
if (benign.risk !== "none") throw new Error("benign memo flagged");

const record = {
  test: "stellar-tx-verifier e2e (live testnet Horizon)",
  runAtUtc: new Date().toISOString(),
  transactionsVerified: results,
  feeExplanationSample: ex.explanation,
  memoScans: { scam, benign },
  assertions: [
    "fee math (within-max, per-op wholeness, refund) and op-count checks pass on 5 real testnet transactions",
    "fee explanation contains the recomputed charged amount",
    "synthetic fee-scam memo scores high risk with pay-to-unlock pattern",
    "benign invoice memo scores no risk",
  ],
  result: "PASS",
};
writeFileSync(new URL("./test-record.json", import.meta.url), JSON.stringify(record, null, 2));
console.log("[6] PASS — evidence written to test/test-record.json");
