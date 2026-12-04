from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.graph import DetectionGraph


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
