"""A network's detection lifecycle: learning, shadow, enforcing (Step 2.12).

docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.12. Pure rules first (``split``, ``clean``,
``gates``, ``monitor``), then the database reads (``store``) and the operations the
control worker runs (``service``). Nothing here activates a model or promotes a network
by itself: every transition is an administrator's job with a written reason, and the only
automatic action is an optional demotion (``DETECTION_AUTO_DEMOTE``).
"""
