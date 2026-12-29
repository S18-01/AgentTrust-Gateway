#!/usr/bin/env bash
# Install pinned official MCP reference servers and scan their tool definitions.
set -euo pipefail
cd "$(dirname "$0")/.."
NPM_PKGS="@modelcontextprotocol/server-filesystem@2.6.0 @modelcontextprotocol/server-memory@2.2.4 @modelcontextprotocol/server-everything@2.5.1 @modelcontextprotocol/server-sequential-thinking@2.2.2"
PY_PKGS="mcp-server-fetch==2026.12.25 mcp-server-git==2026.12.25 mcp-server-time==2026.12.25"
mkdir -p /tmp/mcpreal
(cd /tmp/mcpreal && npm init -y >/dev/null && npm i --no-audit --no-fund $NPM_PKGS >/dev/null)
pip install -q $PY_PKGS
VERS=$(python3 -c "import json,sys;print(json.dumps({p.split('/')[-1].rsplit('@',1)[0]:p.rsplit('@',1)[1] for p in sys.argv[1].split()}))" "$NPM_PKGS")
PYV=$(python3 -c "import importlib.metadata as m,json;print(json.dumps({p:m.version(p) for p in ['mcp-server-fetch','mcp-server-git','mcp-server-time']}))")
MCP_VERSIONS=$(python3 -c "import json,sys;a=json.loads(sys.argv[1]);a.update(json.loads(sys.argv[2]));print(json.dumps(a))" "$VERS" "$PYV") python3 tools/mcp_real_scan.py
python3 tools/mcp_real_proxy_check.py
