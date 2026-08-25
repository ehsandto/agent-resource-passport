import fs from "node:fs";
import { createAccount, createClient } from "genlayer-js";
import { studionet } from "genlayer-js/chains";
import { TransactionStatus } from "genlayer-js/types";
const account = createAccount(), client = createClient({ chain: studionet, account }), code = fs.readFileSync("contracts/AgentResourcePassport.py", "utf8");
const hash = await client.deployContract({ account, code, args: [] }); console.log(`deploymentTransaction=${hash}`);
const receipt: any = await client.waitForTransactionReceipt({ hash: hash as never, status: TransactionStatus.FINALIZED, interval: 5000, retries: 180 });
const address = receipt.data?.contract_address ?? receipt.txDataDecoded?.contractAddress, fatal = (receipt.consensus_data?.leader_receipt ?? []).filter((x: any) => x.execution_result !== "SUCCESS" && x.genvm_result?.error_code !== "CONSENSUS_VALIDATOR_QUORUM_REACHED");
if (!address || receipt.result_name !== "MAJORITY_AGREE" || fatal.length) throw Error(JSON.stringify({ address, result: receipt.result_name, fatal }));
fs.writeFileSync("deployment.json", JSON.stringify({ address, hash }, null, 2)); console.log(JSON.stringify({ address, hash, status: receipt.status_name, consensus: receipt.result_name }, null, 2));

