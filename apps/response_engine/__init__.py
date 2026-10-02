"""Response engine (Phase 4): authoritative decisions to controlled, verified responses.

``python -m apps.response_engine run`` reads the immune engine's authoritative rule
decisions and their eligibility verdicts from PostgreSQL, runs each action's fixed plan
(safe effects: defensive event, alert, operator notification, monitoring request), and
lets a high-impact action (rate limit, block, isolation, honeypot) reach the simulated lab
controller only through the central safety gate: ``DRY_RUN=false``, lab mode, an
allowlisted target, the action enabled, eligibility, authorization and a human approval.
Every step is verified and audited; rollbacks restore a captured pre-state. It never
makes a decision of its own. See docs/RESPONSE_ENGINE.md.
"""
