"""Normalization pipeline: accepted telemetry to canonical, deduplicated, stored events.

Consumes ``adis.system.events``, ``adis.auth.events`` and ``adis.network.events``,
normalizes every record to the canonical event schema, stores it in Supabase PostgreSQL
and publishes it to ``adis.security.events``. See docs/NORMALIZER.md.
"""
