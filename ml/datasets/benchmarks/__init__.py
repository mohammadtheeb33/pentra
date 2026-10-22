"""Labelled evaluation datasets for Phase 7: ingestion, normalization and integrity.

Three datasets are supported (docs/PHASE_7_EVALUATION_PLAN.md §2):

- ``adis_lab_v1``: synthetic lab traffic from ``ml.datasets.lab_scenarios`` replayed on
  time through the real feature extractor (``lab``);
- ``nsl_kdd``: the NSL-KDD KDDTrain+/KDDTest+ files (``nsl_kdd``);
- ``cicids2017``: the CICIDS-2017 MachineLearningCVE CSV files (``cicids2017``).

Stages are kept apart: parsing (``nsl_kdd``, ``cicids2017``, ``lab``) only reads rows;
cleaning (``cicids2017.clean``) only drops what the documented policy says; label
normalization is one explicit table (``labels``); split assignment (``splits``) only
assigns rows. Nothing in this package fits a statistic: scalers, vocabularies and
thresholds belong to training (``ml.evaluation.detection``). This package imports neither
scikit-learn nor PyTorch, which a test enforces.

Raw files are never committed; public copies are read from ``ADIS_PUBLIC_DATASETS_DIR``.
"""
