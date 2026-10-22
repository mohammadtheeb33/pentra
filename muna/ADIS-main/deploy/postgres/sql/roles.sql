-- ADIS database, roles and least-privilege grants. Safe to run again (idempotent).
--
-- Run by the PostgreSQL superuser with psql (Docker: initdb/10-adis.sh, Windows:
-- deploy/postgres/windows/postgres-native.ps1). Passwords are read from environment variables,
-- never written in this file or passed on a command line:
--   ADIS_DB_MIGRATOR_PASSWORD   owner of the schema; runs Alembic migrations and maintenance
--   ADIS_DB_INGEST_PASSWORD     Kafka-to-PostgreSQL consumer: insert/update, no delete
--   ADIS_DB_READONLY_PASSWORD   read-only API and reports
\set ON_ERROR_STOP on
\getenv migrator_password ADIS_DB_MIGRATOR_PASSWORD
\getenv ingest_password ADIS_DB_INGEST_PASSWORD
\getenv readonly_password ADIS_DB_READONLY_PASSWORD

SELECT 'CREATE ROLE adis_migrator' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'adis_migrator')\gexec
SELECT 'CREATE ROLE adis_ingest' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'adis_ingest')\gexec
SELECT 'CREATE ROLE adis_readonly' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'adis_readonly')\gexec

ALTER ROLE adis_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
    CONNECTION LIMIT 5 PASSWORD :'migrator_password';
ALTER ROLE adis_ingest LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
    CONNECTION LIMIT 20 PASSWORD :'ingest_password';
ALTER ROLE adis_readonly LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
    CONNECTION LIMIT 20 PASSWORD :'readonly_password';

SELECT 'CREATE DATABASE adis_db OWNER adis_migrator ENCODING ''UTF8'' TEMPLATE template0'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'adis_db')\gexec

REVOKE ALL ON DATABASE adis_db FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE adis_db TO adis_migrator;
GRANT CONNECT ON DATABASE adis_db TO adis_ingest, adis_readonly;
ALTER DATABASE adis_db SET timezone TO 'UTC';

-- Per-role safety settings: UTC everywhere, bounded statements, read-only by default for readers.
ALTER ROLE adis_migrator IN DATABASE adis_db SET search_path = adis, public;
ALTER ROLE adis_ingest IN DATABASE adis_db SET search_path = adis;
ALTER ROLE adis_ingest IN DATABASE adis_db SET statement_timeout = '60s';
ALTER ROLE adis_ingest IN DATABASE adis_db SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE adis_readonly IN DATABASE adis_db SET search_path = adis;
ALTER ROLE adis_readonly IN DATABASE adis_db SET default_transaction_read_only = on;
ALTER ROLE adis_readonly IN DATABASE adis_db SET statement_timeout = '15s';
ALTER ROLE adis_readonly IN DATABASE adis_db SET idle_in_transaction_session_timeout = '30s';

\connect adis_db
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS adis AUTHORIZATION adis_migrator;
REVOKE ALL ON SCHEMA adis FROM PUBLIC;
GRANT USAGE ON SCHEMA adis TO adis_ingest, adis_readonly;

-- Tables created later by adis_migrator (migrations, new partitions) get these grants.
ALTER DEFAULT PRIVILEGES FOR ROLE adis_migrator IN SCHEMA adis
    GRANT SELECT ON TABLES TO adis_readonly;
ALTER DEFAULT PRIVILEGES FOR ROLE adis_migrator IN SCHEMA adis
    GRANT SELECT, INSERT, UPDATE ON TABLES TO adis_ingest;
ALTER DEFAULT PRIVILEGES FOR ROLE adis_migrator IN SCHEMA adis
    GRANT USAGE, SELECT ON SEQUENCES TO adis_ingest;
ALTER DEFAULT PRIVILEGES FOR ROLE adis_migrator IN SCHEMA adis
    GRANT SELECT ON SEQUENCES TO adis_readonly;
