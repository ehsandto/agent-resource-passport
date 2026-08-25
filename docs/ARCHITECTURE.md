# Architecture

The operator creates an immutable mission passport. Each request reserves a unique ID and the next version slot, then binds a resource, purpose, maximum usage, canonical dependency list, public evidence URL, and evidence SHA-256.

Leader and validators independently retrieve the committed bytes and classify only bounded fields. The deterministic decision function rejects misalignment, unnecessary or high-risk resources, and any incomplete or hidden dependency chain. Exact equality covers every field stored in the certificate.

This contract does not grant API credentials. It provides a composable semantic gate for a separate resource provider to consult before issuing access.

