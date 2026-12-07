from __future__ import annotations

import json
import networkx as nx
from networkx.readwrite import json_graph
from pathlib import Path
import shutil

DEFAULT_COLORS = {
    "tactic": "#e74c3c",
    "technique": "#e67e22",
    "rule": "#3498db",
    "product": "#2ecc71",
}


class SigmaRenderer:
    """Render a NetworkX graph to an interactive HTML page using Sigma.js.

    This implementation embeds node-link JSON and uses Graphology + Sigma
    to render the graph in the browser. Node positions are generated
    deterministically from the supplied seed.
    """

    def __init__(self, height: str = "800px", width: str = "100%"):
        self.height = height
        self.width = width

    def render(self, graph: nx.DiGraph, output_path: str, hierarchical: bool = False, seed: int = 42, bundle: str = "cdn") -> None:
        if bundle not in {"cdn", "local", "embed"}:
            raise ValueError(f"Unsupported bundle mode: {bundle}")

        render_graph = graph.copy()
        positions = nx.spring_layout(render_graph, seed=seed)
        for node, (x, y) in positions.items():
            render_graph.nodes[node]["x"] = float(x)
            render_graph.nodes[node]["y"] = float(y)

        data = json_graph.node_link_data(render_graph)
        if "links" not in data and "edges" in data:
            data["links"] = data.pop("edges")
        for node in data.get("nodes", []):
            node["color"] = DEFAULT_COLORS.get(node.get("node_type"), "#95a5a6")
            node["label"] = node.get("name") or node.get("id")

        if bundle == "cdn":
            scripts = (_CDN_GRAPHOLOGY_SCRIPT, _CDN_SIGMA_SCRIPT)
        elif bundle == "local":
            from importlib.resources import files

            static_dir = files("detection_graph").joinpath("static")
            output_dir = Path(output_path).resolve().parent
            shutil.copyfile(
                static_dir.joinpath("graphology.umd.min.js"),
                output_dir / "graphology.umd.min.js",
            )
            shutil.copyfile(
                static_dir.joinpath("sigma.min.js"),
                output_dir / "sigma.min.js",
            )
            scripts = ("graphology.umd.min.js", "sigma.min.js")
        else:
            from importlib.resources import files

            static_dir = files("detection_graph").joinpath("static")
            graphology = static_dir.joinpath("graphology.umd.min.js").read_text(encoding="utf-8")
            sigma = static_dir.joinpath("sigma.min.js").read_text(encoding="utf-8")
            scripts = (f"<script>{graphology}</script>", f"<script>{sigma}</script>")

        serialized_data = json.dumps(data).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
        html = (
            _SIGMA_TEMPLATE.replace("__GRAPH_SCRIPT_TAG__", scripts[0])
            .replace("__SIGMA_SCRIPT_TAG__", scripts[1])
            .replace("__DATA__", serialized_data)
        )
        with open(output_path, "w", encoding="utf-8") as output_file:
            output_file.write(html)


_SIGMA_TEMPLATE = """
<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Detection Graph (Sigma.js)</title>
    <style>
      html,body,#sigma-container {{ height: 100%; margin: 0; padding: 0; }}
      #sigma-container {{ height: 80vh; width: 100%; border: 1px solid #ddd; }}
      .legend {{ font-family: sans-serif; margin: 8px; }}
      .legend-item {{ display:inline-block; margin-right: 12px; }}
      .swatch {{ display:inline-block; width:12px; height:12px; vertical-align:middle; margin-right:6px; }}
    </style>
    <!-- graphology + sigma (UMD builds) -->
    __GRAPH_SCRIPT_TAG__
    __SIGMA_SCRIPT_TAG__
  </head>
  <body>
    <div class="legend">
      <span class="legend-item"><span class="swatch" style="background:#e74c3c"></span> Tactic</span>
      <span class="legend-item"><span class="swatch" style="background:#e67e22"></span> Technique</span>
      <span class="legend-item"><span class="swatch" style="background:#3498db"></span> Rule</span>
      <span class="legend-item"><span class="swatch" style="background:#2ecc71"></span> Product</span>
    </div>
    <div style="margin:8px; font-family:sans-serif">
      <input id="node-search" placeholder="Search nodes..." style="padding:6px; margin-right:8px; width:260px" />
      <button id="export-png">Export PNG</button>
      <label style="margin-left:12px">Show:</label>
      <label><input type="checkbox" class="node-type-checkbox" value="tactic" checked/> Tactic</label>
      <label><input type="checkbox" class="node-type-checkbox" value="technique" checked/> Technique</label>
      <label><input type="checkbox" class="node-type-checkbox" value="rule" checked/> Rule</label>
      <label><input type="checkbox" class="node-type-checkbox" value="product" checked/> Product</label>
    </div>
    <div id="sigma-container"></div>
    <script>
      // Embedded node-link JSON
      const data = __DATA__;

      // Build a graphology graph
      const g = new graphology.Graph();

      // add nodes
      data.nodes.forEach(n => {{
        const attrs = {{...n, ...(n.data || {{}})}};
        delete attrs.id;
        delete attrs.data;
        g.addNode(n.id, {{
          label: n.label || n.id,
          color: n.color || '#95a5a6',
          ...attrs
        }});
      }});

      // add edges
      data.links.forEach((e, i) => {{
        // ensure unique edge key
        const key = 'e' + i;
        g.addEdgeWithKey(key, e.source, e.target, {{ label: e.relation || '' }});
      }});

      // Preserve the deterministic positions generated by the Python layout.
      g.forEachNode((node, attrs) => {{
        g.setNodeAttribute(node, 'size', attrs.size || 6);
      }});

      // create sigma renderer
      const container = document.getElementById('sigma-container');
      const renderer = new Sigma.Sigma(g, container);

      // Tooltip overlay
      const tooltip = document.createElement('div');
      tooltip.style.position = 'absolute';
      tooltip.style.pointerEvents = 'none';
      tooltip.style.background = 'rgba(0,0,0,0.75)';
      tooltip.style.color = 'white';
      tooltip.style.padding = '6px 8px';
      tooltip.style.borderRadius = '4px';
      tooltip.style.fontFamily = 'sans-serif';
      tooltip.style.fontSize = '12px';
      tooltip.style.whiteSpace = 'pre-line';
      tooltip.style.display = 'none';
      document.body.appendChild(tooltip);

      // Show tooltip on node enter, hide on leave
      renderer.on('enterNode', ({{node}}) => {{
        const attrs = g.getNodeAttributes(node);
        tooltip.textContent = Object.entries(attrs)
          .filter(([key]) => key !== 'x' && key !== 'y')
          .map(([key, value]) => `${{key}}: ${{String(value)}}`)
          .join('\\n');
        tooltip.style.display = 'block';
      }});
      renderer.on('leaveNode', () => {{ tooltip.style.display = 'none'; }});
      container.addEventListener('mousemove', function(e) {{
        tooltip.style.left = (e.clientX + 12) + 'px';
        tooltip.style.top = (e.clientY + 12) + 'px';
      }});

      // Filtering controls: show/hide by node_type
      function setVisibilityByType(typesVisible) {{
        g.forEachNode((node, attrs) => {{
          const ntype = attrs.node_type || (attrs.data && attrs.data.node_type) || null;
          const visible = !ntype || typesVisible.includes(ntype);
          // set size to 0 to hide; restore to default otherwise
          g.setNodeAttribute(node, 'hidden', !visible);
          g.setNodeAttribute(node, 'size', visible ? (attrs.size || 6) : 0);
        }});
        renderer.refresh();
      }}

      // wire up checkboxes
      document.querySelectorAll('.node-type-checkbox').forEach(cb => {{
        cb.addEventListener('change', () => {{
          const visible = Array.from(document.querySelectorAll('.node-type-checkbox'))
            .filter(i => i.checked)
            .map(i => i.value);
          setVisibilityByType(visible);
        }});
      }});

      // Search box: highlight matching nodes
      const searchInput = document.getElementById('node-search');
      searchInput.addEventListener('input', () => {{
        const q = searchInput.value.trim().toLowerCase();
        g.forEachNode((node, attrs) => {{
          const label = (attrs.label || '').toLowerCase();
          const match = q.length === 0 || label.includes(q) || (attrs.name || '').toLowerCase().includes(q);
          g.setNodeAttribute(node, 'size', match ? (attrs.size || 8) : (attrs.size || 6));
        }});
        renderer.refresh();
      }});
      // PNG export button
      document.getElementById('export-png').addEventListener('click', () => {{
        const canvas = container.querySelector('canvas');
        if (!canvas) {{
          alert('No canvas found to export');
          return;
        }}
        const url = canvas.toDataURL('image/png');
        const a = document.createElement('a');
        a.href = url;
        a.download = 'detection-graph.png';
        document.body.appendChild(a);
        a.click();
        a.remove();
      }});
    </script>
  </body>
</html>
""".replace("{{", "{").replace("}}", "}")

# CDN script tags used when bundle='cdn'
_CDN_GRAPHOLOGY_SCRIPT = '<script src="https://cdnjs.cloudflare.com/ajax/libs/graphology/0.25.4/graphology.umd.min.js" integrity="sha256-ZB6gR+L0FN6tmZdp1iVnzjxvHdwzTx5yi9XtsZ0zeXc=" crossorigin="anonymous"></script>'
_CDN_SIGMA_SCRIPT = '<script src="https://cdnjs.cloudflare.com/ajax/libs/sigma.js/2.4.0/sigma.min.js" integrity="sha256-qGt+s1eOkCjuhNeSvyDxUD8DNc52nVrUVCUtwKV4dhg=" crossorigin="anonymous"></script>'
