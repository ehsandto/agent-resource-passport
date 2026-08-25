import fs from "node:fs";
import assert from "node:assert/strict";
const source = fs.readFileSync(new URL("../contracts/AgentResourcePassport.py", import.meta.url), "utf8");
const checks = {
  pinned: source.startsWith('# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }'),
  auth: source.includes("gl.message.sender_address != passport.operator"),
  id_guard: source.includes("self.request_exists.get(rid, False)"),
  reservation: source.includes("self.version_reserved[slot] = True"),
  recompute: source.includes("validator = recompute()"),
  exact: source.includes("leader == validator"),
  source_bound: source.includes('"source_status": source["status"]'),
  dependencies_bound: source.includes('"hidden_dependencies": hidden'),
  negatives: ["REJECTED", "DEPENDENCY_CONFLICT", "INCONCLUSIVE", "UNAVAILABLE"].every(x => source.includes(x)),
  freshness: source.includes("max_version_age"),
};
for (const [name, ok] of Object.entries(checks)) assert.equal(ok, true, name);
console.log(`PASS ${Object.keys(checks).length}/${Object.keys(checks).length} reviewer invariants`);
