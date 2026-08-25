import fs from "node:fs";
import { createHash } from "node:crypto";
import { createAccount, createClient } from "genlayer-js";
import { studionet } from "genlayer-js/chains";
import { TransactionStatus } from "genlayer-js/types";
const { address } = JSON.parse(fs.readFileSync("deployment.json", "utf8")), account = createAccount(), client = createClient({ chain: studionet, account });
async function write(functionName: string, args: any[]) { const hash = await client.writeContract({ address, functionName, args, account, value: 0n }); console.log(`${functionName}=${hash}`); const receipt: any = await client.waitForTransactionReceipt({ hash: hash as never, status: TransactionStatus.FINALIZED, interval: 5000, retries: 180 }); const fatal = (receipt.consensus_data?.leader_receipt ?? []).filter((x: any) => x.execution_result !== "SUCCESS" && x.genvm_result?.error_code !== "CONSENSUS_VALIDATOR_QUORUM_REACHED"); if (receipt.result_name !== "MAJORITY_AGREE" || fatal.length) throw Error(JSON.stringify({ functionName, hash, result: receipt.result_name, fatal })); return { functionName, hash, explorer: `https://explorer-studio.genlayer.com/tx/${hash}` }; }
const url = "https://raw.githubusercontent.com/ehsandto/agent-resource-passport/main/examples/research-agent.json", response = await fetch(url); if (!response.ok) throw Error(`evidence ${response.status}`); const body = await response.text(), evidenceHash = createHash("sha256").update(body).digest("hex"), data = JSON.parse(body), proofs = [];
proofs.push(await write("create_passport", ["medical-research-agent", data.mission]));
proofs.push(await write("request_resource", ["medical-research-agent-v1-pubmed", "medical-research-agent", 1, data.resource, data.resource_type, data.purpose, data.maximum_usage, JSON.stringify(data.declared_dependencies), url, evidenceHash]));
proofs.push(await write("analyze_resource_need", ["medical-research-agent-v1-pubmed"]));
const request: any = await client.readContract({ address, functionName: "get_request", args: ["medical-research-agent-v1-pubmed"] }), passport: any = await client.readContract({ address, functionName: "get_passport", args: ["medical-research-agent"] }), gate = await client.readContract({ address, functionName: "verify_resource_passport", args: ["medical-research-agent", "medical-research-agent-v1-pubmed", request.fingerprint, 0] });
fs.writeFileSync("proofs.json", JSON.stringify({ proofs, request, passport, gate }, null, 2)); console.log(JSON.stringify({ proofs, request, passport, gate }, null, 2));
