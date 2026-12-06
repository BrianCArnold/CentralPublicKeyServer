#!/usr/bin/env bash
docker compose down
docker run --rm -v cpks_mariadb-data-1:/db debian rm /db/grastate.dat

docker compose up -d mariadb-1

sleep 30

docker compose up -d mariadb-2 mariadb-3 app
