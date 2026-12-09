from __future__ import annotations

from html import escape

from pyvis.network import Network
import networkx as nx

DEFAULT_COLORS = {
    "tactic": "#e74c3c",
    "technique": "#e67e22",
    "rule": "#3498db",
    "product": "#2ecc71",
}


class PyVisRenderer:
    def __init__(self, notebook=False, height="800px", width="100%"):
        self.net = Network(
            notebook=notebook,
            height=height,
            width=width,
            cdn_resources="in_line",
        )

    def render(self, graph: nx.DiGraph, output_path: str, hierarchical: bool = False) -> None:
        self.net.from_nx(graph)

        # color nodes by node_type and set hover title
        for n, d in graph.nodes(data=True):
            ntype = d.get("node_type")
            color = DEFAULT_COLORS.get(ntype, "#95a5a6")
            node = self.net.get_node(n)
            node["color"] = color
            node["label"] = d.get("name") or str(n)
            title_lines = [f"id: {escape(str(n))}"] + [
                f"{escape(str(key))}: {escape(str(value))}"
                for key, value in d.items()
                if key != "node_type"
            ]
            node["title"] = "<br>".join(title_lines)

        if hierarchical:
            self.net.hrepulsion()

        self.net.write_html(output_path, notebook=False, open_browser=False)
