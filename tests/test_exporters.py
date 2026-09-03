import tempfile
from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.models.attack import AttackReference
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
