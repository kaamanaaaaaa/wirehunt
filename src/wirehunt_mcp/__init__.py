"""WireHunt MCP - an MCP server for AI-driven hardware and protocol analysis.

WireHunt gives an LLM agent three capabilities over a physical link:

* **Capture & filter** traffic from USB, serial or network interfaces, with
  aggressive de-duplication so a multi-thousand-packet trace fits in a context
  window (:mod:`wirehunt_mcp.filtering`).
* **Decode** frames against a device specification the user supplied as PDF or
  Markdown (:mod:`wirehunt_mcp.decode`, :mod:`wirehunt_mcp.specs`).
* **Send commands back to the device**, but only after a human has approved the
  exact bytes (:mod:`wirehunt_mcp.safety`).

Licensed under the PolyForm Noncommercial License 1.0.0. Commercial use
requires a separate paid license - see COMMERCIAL-LICENSE.md.
"""

from wirehunt_mcp.config import Settings, get_settings

__version__ = "0.1.0"

__all__ = ["Settings", "get_settings", "__version__"]
