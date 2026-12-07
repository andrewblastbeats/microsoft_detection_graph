from __future__ import annotations

import json
from networkx.readwrite import json_graph
import networkx as nx


def export_json(graph: nx.DiGraph, path: str) -> None:
    data = json_graph.node_link_data(graph)
    if "links" not in data and "edges" in data:
        data["links"] = data.pop("edges")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
