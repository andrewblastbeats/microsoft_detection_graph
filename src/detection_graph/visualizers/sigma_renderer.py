from __future__ import annotations

import json
import networkx as nx
from networkx.readwrite import json_graph

DEFAULT_COLORS = {
    "tactic": "#e74c3c",
    "technique": "#e67e22",
    "rule": "#3498db",
    "product": "#2ecc71",
}


class SigmaRenderer:
    """Render a NetworkX graph to an interactive HTML page using Sigma.js.

    This implementation embeds node-link JSON and uses Graphology + Sigma
    from a CDN to render the graph in the browser. Positions are assigned
    randomly for initial layout; consumers can extend with server-side
    layout if deterministic coordinates are required.
    """

    def __init__(self, height: str = "800px", width: str = "100%"):
        self.height = height
        self.width = width

    def render(self, graph: nx.DiGraph, output_path: str, hierarchical: bool = False, seed: int = 42, bundle: str = "cdn") -> None:
      # Compute deterministic positions using NetworkX's spring layout
      try:
        pos = nx.spring_layout(graph, seed=seed)
        for n, (x, y) in pos.items():
          # ensure position metadata is present in node data
          if "data" not in graph.nodes[n]:
            graph.nodes[n]["data"] = {}
          graph.nodes[n]["data"]["x"] = float(x)
          graph.nodes[n]["data"]["y"] = float(y)
      except Exception:
        # fallback: let the client assign positions
        pass

      data = json_graph.node_link_data(graph)

      # enrich nodes with color and label
      for n in data.get("nodes", []):
        nmeta = n.get("data", {}) or {}
        ntype = nmeta.get("node_type")
        n["color"] = DEFAULT_COLORS.get(ntype, "#95a5a6")
        # label fallback
        n["label"] = nmeta.get("name") or n.get("id")

      # choose script tags based on bundle option
      if bundle == "cdn":
        scripts = (_CDN_GRAPHOLGY_SCRIPT, _CDN_SIGMA_SCRIPT)
      elif bundle == "local":
        # reference local package static assets relative to the HTML file
        # note: filenames match vendored assets in `src/detection_graph/static/`
        scripts = ("graphology.umd.min.js", "sigma.min.js")
      else:
        # embed mode: attempt to read bundled files from package resources or
        # fall back to reading from the filesystem (useful during development).
        try:
          import pkgutil
          import pathlib
          pkg_name = __package__
          gbytes = pkgutil.get_data(pkg_name, "../static/graphology.umd.min.js")
          sbytes = pkgutil.get_data(pkg_name, "../static/sigma.min.js")
          # fallback to disk relative to this file when pkgutil didn't find data
          if not gbytes:
            p = pathlib.Path(__file__).resolve().parent.parent / "static" / "graphology.umd.min.js"
            gbytes = p.read_bytes() if p.exists() else b""
          if not sbytes:
            p2 = pathlib.Path(__file__).resolve().parent.parent / "static" / "sigma.min.js"
            sbytes = p2.read_bytes() if p2.exists() else b""
          # When embedding, wrap raw JS into <script> tags so the template
          # receives valid script tags. Fall back to CDN tags if files missing.
          gs = ("<script>" + gbytes.decode("utf-8") + "</script>") if gbytes else _CDN_GRAPHOLGY_SCRIPT
          ss = ("<script>" + sbytes.decode("utf-8") + "</script>") if sbytes else _CDN_SIGMA_SCRIPT
          scripts = (gs, ss)
        except Exception:
          scripts = (_CDN_GRAPHOLGY_SCRIPT, _CDN_SIGMA_SCRIPT)

        # Use simple replacement to avoid Python format conflicts with JS template
        html = (
          _SIGMA_TEMPLATE.replace("__DATA__", json.dumps(data))
          .replace("__GRAPH_SCRIPT_TAG__", scripts[0])
          .replace("__SIGMA_SCRIPT_TAG__", scripts[1])
        )

      try:
        with open(output_path, "w", encoding="utf-8") as fh:
          fh.write(html)
      except Exception:
        # fallback to writing raw JSON if file write fails
        with open(output_path, "w", encoding="utf-8") as fh:
          fh.write(json.dumps(data, indent=2))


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
        const attrs = n.data || {{}};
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
        try {{
          g.addEdgeWithKey(key, e.source, e.target, {{ label: e.get && e.get('relation') || e.relation || '' }});
        }} catch (err) {{
          // skip duplicate or invalid edges
        }}
      }});

      // assign simple random positions for layout
      g.forEachNode((node, attrs) => {{
        g.setNodeAttribute(node, 'x', Math.random());
        g.setNodeAttribute(node, 'y', Math.random());
        g.setNodeAttribute(node, 'size', attrs.size || 6);
      }});

      // create sigma renderer
      const container = document.getElementById('sigma-container');
      const renderer = new sigma.Sigma(g, container);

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
      tooltip.style.display = 'none';
      document.body.appendChild(tooltip);

      // Show tooltip on node enter, hide on leave
      try {{
        renderer.on('enterNode', ({node}) => {{
          const attrs = g.getNodeAttributes(node) || {{}};
          const lines = [];
          for (const k in attrs) {{
            if (k === 'x' || k === 'y') continue;
            lines.push(`<strong>${{k}}</strong>: ${{String(attrs[k])}}`);
          }}
          tooltip.innerHTML = lines.join('<br>');
          tooltip.style.display = 'block';
        }});
        renderer.on('leaveNode', () => {{ tooltip.style.display = 'none'; }});
        // update tooltip position with mouse
        container.addEventListener('mousemove', function(e) {{
          tooltip.style.left = (e.clientX + 12) + 'px';
          tooltip.style.top = (e.clientY + 12) + 'px';
        }});
      }} catch (err) {{
        // renderer event API may vary across builds; ignore failures
      }}

      // Filtering controls: show/hide by node_type
      function setVisibilityByType(typesVisible) {{
        g.forEachNode((node, attrs) => {{
          const ntype = attrs.node_type || (attrs.data && attrs.data.node_type) || null;
          const visible = !ntype || typesVisible.includes(ntype);
          // set size to 0 to hide; restore to default otherwise
          g.setNodeAttribute(node, 'hidden', !visible);
          g.setNodeAttribute(node, 'size', visible ? (attrs.size || 6) : 0);
        }});
        try {{ renderer.refresh(); }} catch (e) {{}}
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
        try {{ renderer.refresh(); }} catch (e) {{}}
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
"""

# CDN script tags used when bundle='cdn'
_CDN_GRAPHOLGY_SCRIPT = '<script src="https://cdnjs.cloudflare.com/ajax/libs/graphology/0.25.4/graphology.umd.min.js"></script>'
_CDN_SIGMA_SCRIPT = '<script src="https://cdnjs.cloudflare.com/ajax/libs/sigma.js/2.4.0/sigma.min.js"></script>'
