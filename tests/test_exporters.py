import json
import re
import shutil
import subprocess

import pytest

from detection_graph.graph import DetectionGraph
from detection_graph.providers.sentinel import SentinelProvider


def test_exporters_write_files(tmp_path):
    sentinel = SentinelProvider.from_json("tests/fixtures/sentinel_rules.json")
    dg = DetectionGraph.from_attack_json("tests/fixtures/attack.json")
    dg.add_rules(sentinel.get_rules())

    json_path = tmp_path / "out.json"
    graphml_path = tmp_path / "out.graphml"
    html_path = tmp_path / "out.html"

    dg.export_json(str(json_path))
    dg.export_graphml(str(graphml_path))
    dg.export_html(str(html_path))

    assert json_path.exists()
    assert graphml_path.exists()
    assert html_path.exists()
    json_data = json.loads(json_path.read_text(encoding="utf-8"))
    assert "links" in json_data
    assert "edges" not in json_data
    assert html_path.read_text(encoding="utf-8").lstrip().startswith("<!doctype html>")


def test_sigma_renderer_writes_page_for_all_bundle_modes(tmp_path):
    dg = DetectionGraph.from_attack_json("tests/fixtures/attack.json")
    dg.add_rules(SentinelProvider.from_json("tests/fixtures/sentinel_rules.json").get_rules())

    for bundle in ("cdn", "local", "embed"):
        html_path = tmp_path / f"{bundle}.html"
        dg.export_html(str(html_path), bundle=bundle)
        html = html_path.read_text(encoding="utf-8")
        assert html.lstrip().startswith("<!doctype html>")
        assert "__DATA__" not in html
        assert "{{" not in html
        assert "new Sigma.Sigma(g, container)" in html
        assert "new sigma.Sigma(g, container)" not in html
        embedded_data = re.search(r"const data = (.+?);\n", html)
        assert embedded_data is not None
        assert isinstance(json.loads(embedded_data.group(1))["links"], list)
        if bundle == "cdn":
            assert 'integrity="sha256-ZB6gR+L0FN6tmZdp1iVnzjxvHdwzTx5yi9XtsZ0zeXc="' in html
        if bundle == "local":
            assert (tmp_path / "graphology.umd.min.js").is_file()
            assert (tmp_path / "sigma.min.js").is_file()


def test_sigma_html_preserves_graph_and_uses_attack_names(tmp_path):
    dg = DetectionGraph.from_attack_json("tests/fixtures/attack.json")
    dg.add_rules(SentinelProvider.from_json("tests/fixtures/sentinel_rules.json").get_rules())
    graph_nodes = list(dg._graph.nodes(data=True))

    output = tmp_path / "coverage.html"
    dg.export_html(str(output), bundle="embed")

    assert list(dg._graph.nodes(data=True)) == graph_nodes
    html = output.read_text(encoding="utf-8")
    assert '"label": "Valid Accounts"' in html
    assert '"node_type": "technique"' in html


def test_sigma_application_script_is_valid_javascript(tmp_path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed")

    dg = DetectionGraph.from_attack_json("tests/fixtures/attack.json")
    dg.add_rules(SentinelProvider.from_json("tests/fixtures/sentinel_rules.json").get_rules())
    output = tmp_path / "coverage.html"
    dg.export_html(str(output), bundle="embed")

    scripts = re.findall(
        r"<script>(.*?)</script>",
        output.read_text(encoding="utf-8"),
        flags=re.DOTALL,
    )
    application_script = tmp_path / "application.js"
    application_script.write_text(scripts[-1], encoding="utf-8")
    result = subprocess.run(
        [node, "--check", str(application_script)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_sigma_renderer_escapes_script_terminators(tmp_path):
    from detection_graph.visualizers.sigma_renderer import SigmaRenderer
    import networkx as nx

    graph = nx.DiGraph()
    graph.add_node("unsafe", data={"name": "</script><script>alert(1)</script>"})
    output = tmp_path / "safe.html"

    SigmaRenderer().render(graph, str(output))

    html = output.read_text(encoding="utf-8")
    assert "</script><script>alert(1)</script>" not in html
    assert "\\u003c/script\\u003e" in html


def test_sigma_renderer_does_not_interpret_template_markers_in_input(tmp_path):
    from detection_graph.visualizers.sigma_renderer import SigmaRenderer
    import networkx as nx

    graph = nx.DiGraph()
    graph.add_node("user-input", node_type="rule", name="__GRAPH_SCRIPT_TAG__")
    output = tmp_path / "marker.html"

    SigmaRenderer().render(graph, str(output), bundle="cdn")

    html = output.read_text(encoding="utf-8")
    assert '"label": "__GRAPH_SCRIPT_TAG__"' in html
    assert html.count("<script src=") == 2


def test_pyvis_renderer_writes_a_complete_page_without_opening_browser(tmp_path):
    dg = DetectionGraph.from_attack_json("tests/fixtures/attack.json")
    dg.add_rules(SentinelProvider.from_json("tests/fixtures/sentinel_rules.json").get_rules())
    output = tmp_path / "pyvis.html"

    dg.export_html(str(output), renderer="pyvis")

    html = output.read_text(encoding="utf-8")
    assert "<html" in html.lower()
    assert "Suspicious Sign-In" in html
    assert '"label": "Suspicious Sign-In"' in html
    assert "id: rule:sentinel:s-1" in html
    assert r"\u003cbr\u003e" not in html
    assert r"\nname: Suspicious Sign-In" in html
    assert ".vis-tooltip { white-space: pre-line" in html
    assert '"configure": {' in html
    assert '"filter": [\n            "physics",\n            "interaction"' in html
    for node_type in ("Tactic", "Technique", "Rule", "Product"):
        assert f">{node_type}</span>" in html
