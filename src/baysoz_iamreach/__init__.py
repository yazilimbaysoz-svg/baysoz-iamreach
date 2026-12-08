"""baysoz-iamreach — offline AWS IAM privilege-escalation oracle.

Baysöz Labs <baysozlabs@proton.me>
https://github.com/yazilimbaysoz-svg/baysoz-iamreach

Public API: parse a scan document, evaluate effective permissions, detect
privilege-escalation and trust weaknesses, and render text, JSON or SARIF.
"""

from __future__ import annotations

__version__ = "1.0.0"
TOOL_NAME = "baysoz-iamreach"
VENDOR = "Baysöz Labs <baysozlabs@proton.me>"
HOMEPAGE = "https://github.com/yazilimbaysoz-svg/baysoz-iamreach"
VERSION_TEXT = f"iamreach {__version__} — {VENDOR}"

__all__ = ["VENDOR", "VERSION_TEXT", "TOOL_NAME", "__version__"]
