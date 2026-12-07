#!/usr/bin/env sh
set -eu
curl --fail --silent --show-error --max-time 4 http://127.0.0.1:8080/api/health | python -c 'import json,sys; sys.exit(json.load(sys.stdin)["status"] != "ok")'
