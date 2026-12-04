#!/usr/bin/env bash
set -euo pipefail

# Purpose: create the four containers needed for the bridge experiment.
# Run this script with sudo on the WSL Ubuntu Docker host.
# Stop on errors so that a partial setup is not reported as successful.
docker info >/dev/null

# Preserve existing resources: do not overwrite containers or networks.
for name in exp6-a exp6-b exp6-c web; do
    if docker container inspect "$name" >/dev/null 2>&1; then
        echo "Container $name already exists. Inspect it before continuing."
        exit 1
    fi
done

if docker network inspect exp6net >/dev/null 2>&1; then
    echo "Network exp6net already exists. Inspect it before continuing."
    exit 1
fi

# Use the official images specified in the assignment.
# Pull first so a download failure does not leave a half-created topology.
docker pull alpine:3.20
docker pull nginx:1.27-alpine

# Assumption: the checked subnet is available on this host.
docker network create --driver bridge \
    --subnet 10.66.6.0/24 --gateway 10.66.6.1 exp6net

# Longer names avoid the observed single-character name rejection.
# Aliases a and b preserve the intended user-defined-network tests.
# Keep the test containers running while measurements are collected.
docker run -d --name exp6-a --network exp6net --network-alias a alpine:3.20 sleep infinity
docker run -d --name exp6-b --network exp6net --network-alias b alpine:3.20 sleep infinity
docker run -d --name exp6-c --network bridge alpine:3.20 sleep infinity

# Publish the web service on local host port 8080.
docker run -d --name web --network exp6net \
    -p 127.0.0.1:8080:80 nginx:1.27-alpine

# Check the created topology. Connectivity and packet tests follow separately.
docker ps --format 'table {{.Names}}\t{{.Networks}}\t{{.Ports}}\t{{.Status}}'
docker network inspect exp6net \
    --format '{{range .IPAM.Config}}Subnet={{.Subnet}} Gateway={{.Gateway}}{{end}}'
docker network inspect exp6net \
    --format '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{"\n"}}{{end}}'

# Limit: this script creates the setup; it does not prove connectivity.
# If it fails, inspect the error and existing resources before retrying.
# After saving evidence, clean up only the experiment resources:
# docker rm -f exp6-a exp6-b exp6-c web
# docker network rm exp6net
