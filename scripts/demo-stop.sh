#!/usr/bin/env bash
# Stops what a demo test started: the demo API and database containers, the throwaway test AD,
# and whatever still listens on the demo web (5190) and fake sign-in (18080) ports - the node
# process a stopped "npx vite" leaves behind. Only these; never other containers.
docker stop sbom-demo-api sbom-envdev-db >/dev/null 2>&1
docker rm -f sbom-test-ad >/dev/null 2>&1
for port in 5190 18080; do
  for pid in $(netstat -ano | grep ":$port " | grep LISTENING | awk '{print $NF}' | sort -u); do
    taskkill //PID "$pid" //T //F >/dev/null 2>&1 && echo "stopped process $pid on port $port"
  done
done
docker ps --format "{{.Names}}" | grep -E "sbom-demo-api|sbom-envdev-db|sbom-test-ad" || echo "demo stopped"
