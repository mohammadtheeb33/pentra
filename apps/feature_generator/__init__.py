"""Streaming feature generation, from ``adis.security.events`` to ``adis.features``.

Every event of a host gets one feature vector per feature schema version, stored in
``adis.feature_vectors`` and published to ``adis.features``. Vectors are computed
incrementally from the host's rolling state (``packages.features.HostFeatureState``) and
are identical to what ``extract_feature_vector`` computes from the stored events. See
docs/FEATURE_GENERATOR.md.
"""
