"""Offline DQN training on the RL environment; sealed artifacts go to the model registry.

Training runs only inside :class:`ml.rl.ResponseEnvironment` over simulated or
historical episodes. The trained policy is recommendation-only (``packages.dqn``). It
becomes a registry candidate only through the acceptance gates of
``ml.evaluation.policies``, is never activated by training, and nothing here can
execute a response.
"""
