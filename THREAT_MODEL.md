# Threat Model — `a2a-mcp-bridge-kit` v1.0.0

## Security Posture & Trust Boundaries

`a2a-mcp-bridge-kit` treats every incoming Agent Card, MCP tool schema, bridge configuration, and federated delegation graph as untrusted input.

1. **Pure Offline & Read-Only**: The 5-tool stdio MCP server performs zero network I/O, zero DNS lookups, zero subprocess execution, and zero filesystem opens from tool arguments.
2. **Pre-Parse Resource Ceilings**: `safe_json.py` enforces byte limits (`256 KiB` payloads, `512 KiB` RPC frames), iterative pre-parse JSON nesting depth (`<= 20`), integer digit caps (`<= 64`), duplicate-key rejection, and RFC 8259 rejection of `NaN`/`Infinity`.
3. **SSRF Defense-in-Depth (`net_guard.py`)**: Rejects `userinfo@`, backslashes `\`, percent-encoded authority / IPv6 zone IDs, trailing-dot internal bypasses (`localhost.`), obfuscated IPv4 literals (octal, hex, decimal integer, shortened forms), IPv6-mapped IPv4 (`::ffff:169.254.169.254`), NAT64 (`64:ff9b::/96`), 6to4, Teredo, cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`), and single-label internal hostnames.
4. **Zero-Leak Secret Hygiene (`text_guard.py`)**: Scans keys, string values, URL query parameters, and bounded base64 segments using strictly linear-time (ReDoS-free) regexes. Every CLI, SARIF 2.1.0, and MCP JSON-RPC response passes through `redact_obj` replacing matches with `[REDACTED:A2M006]`.
5. **Cross-Protocol Boundary Integrity (`translator.py`, `router.py`)**: Rejects external JSON Schema `$ref`, requires `additionalProperties: false`, ignores untrusted self-asserted `readOnlyHint` annotations on remote cards, detects normalized identifier collisions and Unicode BiDi/invisible-tag prompt injection, and verifies DAG acyclicity (3-color DFS), diamond path amplification, critical-path latency, and hop MIME compatibility.
6. **CLI File Guard (`safe_json.py`)**: Uses `os.lstat`, `os.O_NOFOLLOW`, and `stat.S_ISREG` with bounded reads to reject symlinks, FIFOs, device nodes, and path traversal outside optional base directories.
