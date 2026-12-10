"""BECETTI SECURITY — real local SOC engine host.

This package runs eight *actual* detection engines against *actual* telemetry and
exposes the results over a small JSON/SSE API plus the live dashboard in ``soc/web``.

No engine result is fabricated: every finding carries the tool, its real exit
status, the command line that produced it and the raw evidence row/offset that
triggered it. When an engine is not installed the host reports ``not_installed``
together with the exact command needed to install it — it never pretends.
"""

__all__ = ["__version__"]
__version__ = "1.0.0"
