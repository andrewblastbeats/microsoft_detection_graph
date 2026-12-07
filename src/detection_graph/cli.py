from __future__ import annotations

import argparse
import sys
from pathlib import Path

from detection_graph import __version__
from detection_graph.graph import DetectionGraph
from detection_graph.providers.defender import DefenderProvider
from detection_graph.providers.sentinel import SentinelProvider


def _add_input_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--provider",
        required=True,
        choices=("sentinel", "defender"),
        help="Provider format represented by the local JSON export",
    )
    parser.add_argument(
        "--input",
        "--input-path",
        dest="input_path",
        required=True,
        help="Path to a local JSON export",
    )
    parser.add_argument(
        "--attack-data",
        "--attack-path",
        dest="attack_path",
        required=True,
        help="Path to ATT&CK reference JSON",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="detection-graph",
        description="Build and analyze ATT&CK coverage from local detection exports.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subcommands = parser.add_subparsers(dest="command", required=True)

    build_parser = subcommands.add_parser("build", help="Generate an interactive HTML graph")
    _add_input_arguments(build_parser)
    build_parser.add_argument("--output", required=True, help="Output HTML path")
    build_parser.add_argument("--renderer", choices=("sigma", "pyvis"), default="sigma")
    build_parser.add_argument("--seed", type=int, default=42)
    build_parser.add_argument("--bundle", choices=("cdn", "local", "embed"), default="cdn")

    analyze_parser = subcommands.add_parser("analyze", help="Print coverage by technique")
    _add_input_arguments(analyze_parser)

    args = parser.parse_args(argv)
    try:
        provider_type = SentinelProvider if args.provider == "sentinel" else DefenderProvider
        provider = provider_type.from_json(args.input_path)
        graph = DetectionGraph.from_attack_json(args.attack_path)
        graph.add_rules(provider.get_rules())

        if args.command == "build":
            output_path = Path(args.output)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            graph.export_html(
                str(output_path),
                renderer=args.renderer,
                seed=args.seed,
                bundle=args.bundle,
            )
            print(f"Wrote {output_path}")
        else:
            print(graph.analytics.coverage_by_technique().to_string(index=False))
        return 0
    except (OSError, ValueError) as error:
        print(f"{parser.prog}: error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
