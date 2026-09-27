-- Platform migration: Alembic owns adis.*, this file owns only Storage configuration.
-- No artifact deletion or public access. Existing incompatible buckets fail closed.
BEGIN;
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES ('adis-models', 'adis-models', false, 134217728, ARRAY['application/octet-stream'])
ON CONFLICT (id) DO NOTHING;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM storage.buckets WHERE id = 'adis-models' AND public = false) THEN
    RAISE EXCEPTION 'adis-models must be a private bucket';
  END IF;
END $$;

-- Restrictive policies also defeat unrelated permissive wildcard policies. Backend
-- service_role bypasses RLS; no anon/authenticated access is needed for model artifacts.
CREATE POLICY adis_models_backend_objects ON storage.objects AS RESTRICTIVE
FOR ALL TO anon, authenticated
USING (bucket_id <> 'adis-models') WITH CHECK (bucket_id <> 'adis-models');

CREATE POLICY adis_models_backend_bucket ON storage.buckets AS RESTRICTIVE
FOR ALL TO anon, authenticated
USING (id <> 'adis-models') WITH CHECK (id <> 'adis-models');
COMMIT;
