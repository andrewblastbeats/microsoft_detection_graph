"""Top-level package for detection_graph.

Expose `DetectionGraph` and provider constructors as a convenient API.
"""
from .graph import DetectionGraph
from .providers import sentinel, defender

__all__ = ["DetectionGraph", "sentinel", "defender"]

__version__ = "0.1.8"
