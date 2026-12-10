"""Operator tooling that runs from a workstation against a deployed environment.

Nothing here is imported by a service at runtime. `webbpulse.ops.config` backs the
`webbpulse-config` console script, `webbpulse.ops.admin` backs `webbpulse-admin`,
`webbpulse.ops.gh_token` backs `webbpulse-gh-token`, and `webbpulse.ops.gh` backs the fail-closed
`webbpulse-gh` wrapper around `gh`.
"""
