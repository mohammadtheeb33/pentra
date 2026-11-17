"""The known-threat layer of a network: graded labels, model input, eligibility (Step 2.13).

docs/PHASE2_DEVELOPMENT_PLAN.md 2.13 and pre-registration annex F. A gradient-boosted
classifier (:mod:`packages.supervised`) learns what this network's analysts and lab
injections showed to be malicious. Labels carry a **grade** (``confirmed``, ``synthetic``,
``weak``, ``presumed_benign``) with its own training weight; only ``confirmed`` labels
decide whether the model may raise a level (:func:`eligibility`), and only when it finds
attacks the fixed danger rules do not. Otherwise it is shadow evidence.
"""
