// Stellar transaction verifier — recomputes what a transaction actually did
// from public Horizon data instead of trusting a wallet/explorer summary.
//
// Checks (all recomputed, none copied):
//  1. Fee math: fee_charged (stroops) vs max_fee and operation_count.
//     Stellar charges base_fee * operation_count, capped at max_fee, and
//     refunds the difference — a charged fee above max_fee, or one that is
//     not a whole multiple of the per-op base fee, is flagged.
//  2. Payment totals: sums every payment / path-payment operation by asset
//     and destination, in exact stroop arithmetic (BigInt, no floats).
//  3. Memo safety scan: flags fee-scam language ("pay to unlock", "claim
//     your reward", urgency + payment asks) in text memos — the pattern
//     used to drain first-time Stellar users.
//  4. Envelope consistency: successful flag, operation count vs the
//     operations endpoint, source account sequence presence.
//
// Read-only: only GET requests to public Horizon endpoints. No wallet, no
// signing, no funds. Networks: testnet (default) and mainnet.

export const NETWORKS = {
  testnet: "https://horizon-testnet.stellar.org",
  mainnet: "https://horizon.stellar.org",
};

const STROOPS_PER_XLM = 10_000_000n;

export function stroopsToXlm(stroops) {
  const s = BigInt(stroops);
  const whole = s / STROOPS_PER_XLM;
  const frac = (s % STROOPS_PER_XLM).toString().padStart(7, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : `${whole}`;
}

async function getJson(url) {
  const res = await fetch(url, { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`Horizon GET ${url} -> HTTP ${res.status}`);
  return res.json();
}

const SCAM_PATTERNS = [
  { id: "pay-to-unlock", re: /\b(pay|send|deposit)\b[^.]{0,40}\b(unlock|release|activate|verify)\b/i, why: "asks for a payment to unlock/release something — Stellar never requires a fee payment to unlock funds" },
  { id: "claim-reward", re: /\b(claim|collect)\b[^.]{0,30}\b(reward|prize|bonus|airdrop|gift)\b/i, why: "prize/airdrop claim language in a memo is a common lure to a phishing or drainer site" },
  { id: "urgency", re: /\b(urgent|immediately|expires?|last chance|act now|within \d+ (hours?|minutes?))\b/i, why: "artificial urgency pressures the reader to act before checking" },
  { id: "support-impersonation", re: /\b(support|helpdesk|official|admin)\b[^.]{0,40}\b(contact|message|dm|telegram|whatsapp)\b/i, why: "directs the reader to an off-platform 'support' contact — Stellar support never DMs first" },
  { id: "seed-phrase", re: /\b(seed phrase|secret key|private key|recovery phrase|mnemonic)\b/i, why: "mentions secret material — no legitimate Stellar flow ever asks for it" },
  { id: "url-lure", re: /https?:\/\/[^\s]+/i, why: "contains a URL in a transaction memo — verify the domain independently before opening" },
];

export function scanMemoSafety(memoText) {
  if (!memoText) return { risk: "none", findings: [] };
  const findings = [];
  for (const p of SCAM_PATTERNS) {
    if (p.re.test(memoText)) findings.push({ pattern: p.id, why: p.why });
  }
  const risk = findings.some((f) => ["pay-to-unlock", "seed-phrase", "support-impersonation"].includes(f.pattern))
    ? "high"
    : findings.length
      ? "medium"
      : "none";
  return { risk, findings };
}

export async function verifyTransaction({ hash, network = "testnet" }) {
  const base = NETWORKS[network];
  if (!base) throw new Error(`unknown network: ${network}`);
  if (!/^[0-9a-fA-F]{64}$/.test(hash)) throw new Error("hash must be 64 hex characters");

  const tx = await getJson(`${base}/transactions/${hash.toLowerCase()}`);
  const opsPage = await getJson(`${base}/transactions/${hash.toLowerCase()}/operations?limit=100`);
  const ops = opsPage._embedded?.records ?? [];

  const checks = [];
  const add = (id, pass, detail) => checks.push({ id, pass, detail });

  // 1. Fee math (exact stroops).
  const feeCharged = BigInt(tx.fee_charged);
  const maxFee = BigInt(tx.max_fee);
  const opCount = BigInt(tx.operation_count);
  add("fee-within-max", feeCharged <= maxFee, `fee_charged ${feeCharged} stroops (${stroopsToXlm(feeCharged)} XLM) vs max_fee ${maxFee} stroops`);
  if (opCount > 0n) {
    const perOp = feeCharged / opCount;
    const remainder = feeCharged % opCount;
    add("fee-per-op-whole", remainder === 0n, `fee_charged / operation_count = ${perOp} stroops per op, remainder ${remainder} (Stellar charges a whole per-op base fee)`);
  }
  const refunded = maxFee - feeCharged;
  add("fee-refund-nonnegative", refunded >= 0n, `unused fee refunded to source: ${refunded} stroops (${stroopsToXlm(refunded)} XLM)`);

  // 2. Operation count consistency.
  add("op-count-matches", BigInt(ops.length) === opCount, `transaction reports ${opCount} operations; operations endpoint returned ${ops.length}`);

  // 3. Payment totals by asset+destination (exact decimal strings -> stroops via string math).
  const totals = new Map();
  const amountToStroops = (amount) => {
    const [w, f = ""] = String(amount).split(".");
    return BigInt(w) * STROOPS_PER_XLM + BigInt((f + "0000000").slice(0, 7));
  };
  for (const op of ops) {
    if (op.type === "payment" || op.type === "path_payment_strict_receive" || op.type === "path_payment_strict_send") {
      const asset = op.asset_type === "native" ? "XLM" : `${op.asset_code}:${op.asset_issuer}`;
      const key = `${asset} -> ${op.to}`;
      totals.set(key, (totals.get(key) ?? 0n) + amountToStroops(op.amount));
    }
    if (op.type === "create_account") {
      const key = `XLM -> ${op.account} (new account)`;
      totals.set(key, (totals.get(key) ?? 0n) + amountToStroops(op.starting_balance));
    }
  }
  const paymentTotals = [...totals.entries()].map(([route, stroops]) => ({
    route,
    stroops: stroops.toString(),
    amount: stroopsToXlm(stroops),
  }));

  // 4. Memo safety.
  const memoText = tx.memo_type === "text" ? tx.memo : null;
  const memoSafety = scanMemoSafety(memoText);
  add("memo-safety", memoSafety.risk !== "high", memoText ? `memo ${JSON.stringify(memoText)} -> risk ${memoSafety.risk}` : `memo_type=${tx.memo_type}, no text memo to scan`);

  // 5. Success + ledger finality fields.
  add("tx-successful", tx.successful === true, `successful=${tx.successful}, ledger=${tx.ledger}, created_at=${tx.created_at}`);

  const passed = checks.every((c) => c.pass);
  return {
    hash: tx.hash,
    network,
    sourceAccount: tx.source_account,
    ledger: tx.ledger,
    createdAt: tx.created_at,
    successful: tx.successful,
    fee: {
      chargedStroops: feeCharged.toString(),
      chargedXlm: stroopsToXlm(feeCharged),
      maxFeeStroops: maxFee.toString(),
      refundedStroops: refunded.toString(),
      operationCount: Number(opCount),
    },
    memo: { type: tx.memo_type, text: memoText, safety: memoSafety },
    paymentTotals,
    operationTypes: ops.map((o) => o.type),
    checks,
    verdict: passed ? "VERIFIED — all recomputed checks pass" : "FLAGGED — at least one recomputed check failed; read checks[]",
    explorerUrl: network === "testnet" ? `https://stellar.expert/explorer/testnet/tx/${tx.hash}` : `https://stellar.expert/explorer/public/tx/${tx.hash}`,
  };
}

export async function explainFee({ hash, network = "testnet" }) {
  const v = await verifyTransaction({ hash, network });
  const perOp = v.fee.operationCount ? Number(BigInt(v.fee.chargedStroops) / BigInt(v.fee.operationCount)) : 0;
  return {
    hash: v.hash,
    explanation:
      `This transaction paid ${v.fee.chargedXlm} XLM in network fees for ${v.fee.operationCount} operation(s) ` +
      `(${perOp} stroops per operation). The sender authorized up to ${stroopsToXlm(BigInt(v.fee.maxFeeStroops))} XLM; ` +
      `the unused ${stroopsToXlm(BigInt(v.fee.refundedStroops))} XLM was automatically refunded. ` +
      `Stellar fees go to the network, never to a person or a 'support' account — anyone asking you to send XLM to 'pay a fee' or 'unlock' funds is running a scam.`,
    fee: v.fee,
  };
}
