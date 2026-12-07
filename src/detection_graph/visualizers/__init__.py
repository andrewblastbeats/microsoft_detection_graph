"""Visualizers package.

Avoid importing heavy optional dependencies (like `pyvis`) at package
import time so the rest of the library can be used without installing
optional renderers. Import specific renderers lazily where needed.
"""

__all__ = []
