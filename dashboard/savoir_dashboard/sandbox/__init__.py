"""Isolated execution of fix-job steps (install, build, AI) in short-lived containers.

- ``spec``: what may run and the hardened container spec (pure, unit-tested).
- ``server``: sandboxd, the only process with Docker access.
- ``client``: what the worker uses to ask sandboxd to run a step.
- ``check``: the isolation check that must pass before team users get AI Fix.
"""
