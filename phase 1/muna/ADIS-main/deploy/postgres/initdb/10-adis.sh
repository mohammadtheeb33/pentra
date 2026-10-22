#!/bin/sh
# Runs once, when the adis_pgdata volume is first initialised: database, roles, grants.
# Passwords are read by roles.sql from the container environment (see compose.yaml).
set -eu
psql -v ON_ERROR_STOP=1 -X -q --username "$POSTGRES_USER" --dbname postgres -f /adis-sql/roles.sql
