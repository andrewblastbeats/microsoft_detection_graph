from __future__ import annotations

from pathlib import Path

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
            title_lines = [f"id: {n}"] + [
                f"{key}: {value}"
                for key, value in d.items()
                if key != "node_type"
            ]
            node["title"] = "\n".join(title_lines)

        if hierarchical:
            self.net.hrepulsion()

        self.net.show_buttons(filter_=["physics", "interaction"])
        self.net.write_html(output_path, notebook=False, open_browser=False)
        output = Path(output_path)
        html = output.read_text(encoding="utf-8")
        body_tag = "<body>"
        if body_tag not in html:
            raise RuntimeError("PyVis output is missing its body element")
        output.write_text(
            html.replace(body_tag, body_tag + _LEGEND_HTML, 1),
            encoding="utf-8",
        )


_LEGEND_HTML = """
<style>.vis-tooltip { white-space: pre-line !important; }</style>
<div style="font-family:sans-serif; margin:8px; display:flex; flex-wrap:wrap; gap:16px">
  <span><i style="display:inline-block;width:12px;height:12px;border-radius:50%;background:#e74c3c;margin-right:6px"></i>Tactic</span>
  <span><i style="display:inline-block;width:12px;height:12px;border-radius:50%;background:#e67e22;margin-right:6px"></i>Technique</span>
  <span><i style="display:inline-block;width:12px;height:12px;border-radius:50%;background:#3498db;margin-right:6px"></i>Rule</span>
  <span><i style="display:inline-block;width:12px;height:12px;border-radius:50%;background:#2ecc71;margin-right:6px"></i>Product</span>
</div>
"""
