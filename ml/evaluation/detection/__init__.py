"""Phase 7.2 detection-quality evaluation (docs/PHASE_7_EVALUATION_PLAN.md §3-§5).

- ``metrics``: confusion counts, rates, ROC-AUC, PR-AUC, intervals and the operating-point
  rules, all on frozen scores;
- ``native``: dataset-native Isolation Forest and Autoencoder benchmarks for datasets that
  cannot be expressed as ADIS feature vectors (NSL-KDD, CICIDS-2017);
- ``lab``: the real ADIS detectors and fusion on ADIS-LAB-v1;
- ``freeze``: the freeze manifest and the locked-test ledger;
- ``__main__``: ``python -m ml.evaluation.detection {validate,test} --dataset ...``.

Nothing here selects a threshold from test data: operating points are computed by
``metrics.operating_points`` on validation scores and written to the freeze manifest
before any test score exists.
"""
