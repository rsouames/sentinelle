"""Passive external security posture checks for small Swiss organisations."""

import warnings

__version__ = "0.1.0"

# dnspython imports every DNSSEC algorithm it knows, including DSA. We cannot act on this warning,
# and it would otherwise be printed by every unattended run.
warnings.filterwarnings("ignore", message="DSA is deprecated")
