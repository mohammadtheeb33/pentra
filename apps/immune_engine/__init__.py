"""Immune engine: recognition of previously observed threats and immune memory management.

Implemented so far (Phase 3, docs/IMPLEMENTATION_STATUS.md): the threat clustering job,
``python -m apps.immune_engine cluster`` (``apps.immune_engine.clustering``,
docs/CLUSTERING.md). It describes possible campaigns and never triggers a response.
The threat abstraction it references lives in ``packages.threats`` and
``ThreatRepository`` (docs/THREATS.md). Recognition and immune memory are not built.
"""
