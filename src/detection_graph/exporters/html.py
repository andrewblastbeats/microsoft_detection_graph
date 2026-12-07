from __future__ import annotations

from detection_graph.visualizers.sigma_renderer import SigmaRenderer
import networkx as nx


def export_html(graph: nx.DiGraph, path: str, hierarchical: bool = False, renderer: str | None = None, seed: int = 42, bundle: str = "cdn") -> None:
    """Export the graph to HTML.

    renderer: optional selector: 'sigma' (default) or 'pyvis'.
    """
    selected_renderer = renderer or "sigma"
    if selected_renderer == "sigma":
        SigmaRenderer().render(graph, path, hierarchical=hierarchical, seed=seed, bundle=bundle)
        return
    if selected_renderer != "pyvis":
        raise ValueError(f"Unsupported renderer: {selected_renderer}")

    from detection_graph.visualizers.pyvis_renderer import PyVisRenderer
    pr = PyVisRenderer()
    pr.render(graph, path, hierarchical=hierarchical)
