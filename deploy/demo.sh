#!/usr/bin/env bash
set -euo pipefail

echo "=== 1. Benign request through Envoy (:10000) ==="
curl -i -s "http://127.0.0.1:10000/api/v1/catalog?page=2" | head -n 10

echo -e "\n=== 2. Malicious SQL injection through Envoy (:10000) -> 403 Blocked ==="
curl -i -s "http://127.0.0.1:10000/search?q=1'+UNION+SELECT+username,password+FROM+users--" | head -n 10

echo -e "\n=== 3. Direct OCSF v1.x Detection Finding (class_uid=2004) ==="
curl -s "http://127.0.0.1:8080/v1/score" \
  -H "Content-Type: application/json" \
  -d '{"raw":"GET /search?q=1'\'' UNION SELECT * FROM users-- HTTP/1.1","entity_id":"203.0.113.99","tenant_id":"demo","format":"ocsf"}' | python3 -m json.tool

echo -e "\n=== 4. Prometheus /metrics ==="
curl -s "http://127.0.0.1:8080/metrics"
