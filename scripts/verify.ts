import fs from "node:fs";
import { createHash } from "node:crypto";
import { createClient } from "genlayer-js";
import { studionet } from "genlayer-js/chains";
const { address } = JSON.parse(fs.readFileSync("deployment.json", "utf8")), client = createClient({ chain: studionet }), [code, schema] = await Promise.all([client.getContractCode(address), client.getContractSchema(address)]), local = fs.readFileSync("contracts/AgentResourcePassport.py", "utf8"), normalize = (value: string) => value.replace(/\r\n/g, "\n"), sha = (value: string) => createHash("sha256").update(normalize(value)).digest("hex");
if (!code || sha(code) !== sha(local)) throw Error("source mismatch"); console.log(JSON.stringify({ address, exactSourceMatch: true, sourceSha256: sha(local), methods: Object.keys((schema as any).methods ?? {}) }, null, 2));
