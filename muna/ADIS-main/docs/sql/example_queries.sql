-- ADIS example queries (run as adis_readonly; read-only, bounded by time).
-- Every event table has data_origin: 'telemetry' = real data, 'synthetic' = test data.
--   psql -h 127.0.0.1 -U adis_readonly -d adis_db -f docs/sql/example_queries.sql

-- 1. Latest network flows (last 24 hours)
SELECT event_timestamp, e.exporter_name, f.source_ip, f.destination_ip, f.protocol,
       f.destination_port, f.packets, f.bytes, f.sampling_rate, f.direction_model, f.data_origin
FROM adis.network_flows f
JOIN adis.network_exporters e ON e.id = f.exporter_id
WHERE f.event_timestamp >= now() - interval '24 hours'
ORDER BY f.event_timestamp DESC, f.id DESC
LIMIT 20;

-- 2. Total observed network devices: registered assets, and distinct internal addresses seen in
--    flows (an address is not a device: DHCP, NAT and shared hosts make the two differ)
SELECT
    (SELECT count(*) FROM adis.network_assets WHERE asset_status = 'active') AS active_assets,
    (SELECT count(DISTINCT ip) FROM (
        SELECT source_ip AS ip FROM adis.network_flows
        WHERE event_timestamp >= now() - interval '24 hours' AND source_ip << '10.0.0.0/8'
        UNION
        SELECT destination_ip FROM adis.network_flows
        WHERE event_timestamp >= now() - interval '24 hours' AND destination_ip << '10.0.0.0/8'
    ) seen) AS internal_addresses_seen_24h;

-- 3. Traffic by subnet: configured segments when known, else the source's /24 (IPv4) or /48 (IPv6)
SELECT coalesce(
           s.name,
           set_masklen(f.source_ip::cidr, CASE family(f.source_ip) WHEN 4 THEN 24 ELSE 48 END)::text
       ) AS source_subnet,
       count(*) AS flows,
       sum(f.bytes) AS bytes_observed,
       sum(f.bytes * coalesce(f.sampling_rate, 1)) AS bytes_estimated
FROM adis.network_flows f
LEFT JOIN adis.network_segments s ON s.id = f.source_segment_id
WHERE f.event_timestamp >= now() - interval '24 hours'
GROUP BY 1
ORDER BY bytes_estimated DESC
LIMIT 20;

-- 4. Most active source IPs (sampled counts scaled; flow counts are never scaled)
SELECT source_ip, count(*) AS flows,
       sum(bytes * coalesce(sampling_rate, 1)) AS bytes_estimated
FROM adis.network_flows
WHERE event_timestamp >= now() - interval '24 hours'
GROUP BY source_ip
ORDER BY bytes_estimated DESC
LIMIT 10;

-- 5. Recent Windows system events (real telemetry only)
SELECT event_timestamp, hostname, channel, provider, event_id, severity, event_type
FROM adis.system_events
WHERE event_timestamp >= now() - interval '7 days' AND data_origin = 'telemetry'
ORDER BY event_timestamp DESC
LIMIT 20;

-- 6. Authentication events: failures per host and account (last 7 days)
SELECT hostname, account_identifier, count(*) AS failures,
       min(event_timestamp) AS first_seen, max(event_timestamp) AS last_seen
FROM adis.authentication_events
WHERE event_timestamp >= now() - interval '7 days' AND authentication_status = 'failure'
GROUP BY hostname, account_identifier
ORDER BY failures DESC
LIMIT 20;

-- 7. Collector health: newest row per collector
SELECT DISTINCT ON (collector_name)
       collector_name, collector_type, observed_at, health_status, records_received,
       records_published, records_rejected, records_dropped, last_successful_event_at
FROM adis.collector_health
WHERE observed_at >= now() - interval '7 days'
ORDER BY collector_name, observed_at DESC;
