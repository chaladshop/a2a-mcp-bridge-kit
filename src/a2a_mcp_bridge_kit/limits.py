"""Centralized deterministic DoS, recursion, and federation budget ceilings."""

from __future__ import annotations

MAX_PAYLOAD_BYTES = 262_144          # 256 KiB max JSON payload size
MAX_RPC_LINE_BYTES = 524_288         # 512 KiB max JSON-RPC stdio frame
MAX_JSON_DEPTH = 20                  # Max JSON nesting depth (enforced pre-parse)
MAX_JSON_NODES = 10_000              # Max total JSON AST nodes
MAX_INT_DIGITS = 64                  # Max decimal digits in a JSON integer token

MAX_SKILLS = 64                      # Max A2A skills per Agent Card
MAX_MCP_TOOLS = 64                   # Max MCP tools per bridge translation
MAX_EXAMPLES_PER_SKILL = 10          # Max examples per A2A skill
MAX_TAGS_PER_SKILL = 20              # Max tags per A2A skill
MAX_AGENTS_PER_ROUTE = 32            # Max Agent Cards in a federated route
MAX_EDGES_PER_ROUTE = 128            # Max delegation edges in a federated route

MAX_STRING_LEN = 4_096               # Max length for general text/description fields
MAX_ID_LEN = 64                      # Max length for normalized skill/tool identifiers
MAX_NAME_LEN = 128                   # Max length for human-readable names
MAX_URL_LEN = 2_048                  # Max URL length

MAX_TIMEOUT_MS = 300_000             # 5 minutes ceiling for federated task timeout
MAX_HOPS = 5                         # Max federated delegation hops
MAX_FANOUT = 8                       # Max out-degree fan-out per node
MAX_TOTAL_TASKS = 32                 # Max total distinct DAG task paths (amplification cap)
MAX_WEBHOOK_SKEW_SECONDS = 300       # Max webhook timestamp replay window (5 minutes)
MAX_BASE64_INSPECT_BYTES = 1_024     # Bounded base64 decode window for secret scanning
