"""mitmdump ``-s`` entry point.

mitmproxy loads ``-s`` scripts as free-standing modules that are not in
``sys.modules``, which breaks ``@dataclass`` under ``from __future__ import
annotations``. Importing the real module through the package keeps it a normal
module; the addon list (built from ``PRY_MITM_CONFIG``) is re-exported here.
"""

from pry.mitm.addon import addons  # noqa: F401
