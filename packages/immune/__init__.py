"""Phase 3 immune logic without I/O: final-anomaly intake and policy-input sources.

``intake`` accepts only final fused anomalies (``detector.anomaly_fused`` v1 from
``adis.anomalies``) and refuses component scores or malformed results. ``context``
derives every policy input from an explicit, recorded source. The runtime that applies
them lives in ``apps.immune_engine``; nothing here executes a response.
"""
