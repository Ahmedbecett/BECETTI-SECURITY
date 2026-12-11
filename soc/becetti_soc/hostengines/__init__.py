"""Host-engine package: importing it registers every catalogue host engine."""

from .base import HOST_REGISTRY, PLATFORM, HostEngine, HostReport, engine

# Import order is documentation order; each module self-registers.
from . import malware           # noqa: F401,E402  category 1
from . import network           # noqa: F401,E402  category 2
from . import hardening         # noqa: F401,E402  category 3-5
from . import kernel            # noqa: F401,E402  driver / kernel integrity (item 37)
from . import devsecops         # noqa: F401,E402  category 7-8
from . import ops           # noqa: F401,E402  category 5-6, 9
from . import inbound       # noqa: F401,E402  email security, web guard, macro scanner
from . import behavioral    # noqa: F401,E402  explainable behavioural analytics
from . import platform as _platform  # noqa: F401,E402  category 10 (product surface)

__all__ = ["HOST_REGISTRY", "HostEngine", "HostReport", "PLATFORM", "all_engines"]


def all_engines() -> list[HostEngine]:
    return HOST_REGISTRY.all()
