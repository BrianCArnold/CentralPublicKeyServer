#!/bin/bash
# Bootstrap-aware entrypoint for the first Galera node (mariadb-1 only).
#
# Galera needs --wsrep-new-cluster exactly once, to create the cluster. Passing it
# afterwards makes the node try to form a new cluster and abort with "It may not be
# safe to bootstrap the cluster from this node". The fact that distinguishes the two
# cases is grastate.dat in the data directory: Galera writes it the first time the
# node joins a cluster, and it survives restarts.
#
#   - no grastate.dat      -> fresh volume, no cluster has ever been bootstrapped: bootstrap.
#   - grastate.dat present -> a cluster exists (or existed): start normally and rejoin
#                             it through the gcomm:// address list in galera.cnf.
#
# Only mariadb-1 mounts this script. The other two nodes run the image's default
# entrypoint and always join the cluster; they must never bootstrap, or each would
# form its own one-node cluster instead of joining this one.
#
# Wiping the cluster means wiping every node's volume (docker compose down -v):
# node 1's marker is its own volume, so a fresh deployment bootstraps again.

set -euo pipefail

ARGS=(mariadbd)
if [ ! -f /var/lib/mysql/grastate.dat ]; then
        ARGS+=(--wsrep-new-cluster)
fi

exec /usr/local/bin/docker-entrypoint.sh "${ARGS[@]}"
