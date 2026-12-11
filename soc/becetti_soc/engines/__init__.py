"""Engine package — importing it registers all eight real engines."""

from .base import REGISTRY, Engine, ScanContext

# Import order defines console order; each module self-registers.
from . import defender          # noqa: F401,E402
from . import yara_engine       # noqa: F401,E402
from . import clamav            # noqa: F401,E402
from . import event_log         # noqa: F401,E402
from . import sysmon            # noqa: F401,E402
from . import sigma_engine      # noqa: F401,E402
from . import osquery_engine    # noqa: F401,E402
from . import zeek_engine       # noqa: F401,E402

# The 150-engine catalogue host engines live in their own package but register
# into the same REGISTRY, so a sweep runs core telemetry engines first and then
# the host checks in priority order.
from .. import hostengines  # noqa: F401,E402

__all__ = ["REGISTRY", "Engine", "ScanContext"]
