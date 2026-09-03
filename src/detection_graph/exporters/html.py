from __future__ import annotations

from detection_graph.visualizers.sigma_renderer import SigmaRenderer
import networkx as nx


def export_html(graph: nx.DiGraph, path: str, hierarchical: bool = False, renderer: str | None = None, seed: int = 42, bundle: str = "cdn") -> None:
    """Export the graph to HTML.

    renderer: optional selector: 'sigma' (default) or 'pyvis'.
    """
    if renderer is None or renderer == "sigma":
        try:
            sr = SigmaRenderer()
            sr.render(graph, path, hierarchical=hierarchical, seed=seed, bundle=bundle)
            return
        except Exception:
            # fall through to pyvis fallback
            pass

    # fallback to PyVis renderer for environments where Sigma/Graphology
    # is not desired or testing requires the older renderer. Import lazily
    # so pyvis is not required when using the Sigma renderer.
    try:
        from detection_graph.visualizers.pyvis_renderer import PyVisRenderer
    except Exception as e:
        raise RuntimeError("PyVis fallback requested but pyvis is not installed") from e

    pr = PyVisRenderer()
    pr.render(graph, path, hierarchical=hierarchical)
