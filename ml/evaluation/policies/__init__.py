"""Rule-versus-DQN policy comparison, acceptance gates and evaluation reports.

Both policies play identical simulated or historical scenarios in the offline
environment. Every decision is classified against the scenario's ground truth, the
results feed configurable acceptance gates, and a machine-readable (JSON) and a
human-readable (Markdown) report are written. Passing the gates makes a DQN eligible to
become a registry candidate; nothing here activates (promotes) a model.
"""
