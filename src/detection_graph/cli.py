from __future__ import annotations

import argparse
from pathlib import Path

from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.providers.defender import DefenderProvider
from detection_graph.graph import DetectionGraph


def main():
    parser = argparse.ArgumentParser(prog="detection-graph")
    sub = parser.add_subparsers(dest="cmd", required=True)

    build_p = sub.add_parser("build")
    build_p.add_argument("--provider", required=True)
    build_p.add_argument("--input-path", required=True)
    build_p.add_argument("--attack-path", required=True)
    build_p.add_argument("--output", required=True)
    build_p.add_argument("--renderer", required=False, choices=["sigma", "pyvis"], default="sigma")
    build_p.add_argument("--seed", required=False, type=int, default=42)
    build_p.add_argument("--bundle", required=False, choices=["cdn", "local", "embed"], default="cdn")

    analyze_p = sub.add_parser("analyze")
    analyze_p.add_argument("--provider", required=True)
    analyze_p.add_argument("--input-path", required=True)
    analyze_p.add_argument("--attack-path", required=True)

    args = parser.parse_args()

    if args.cmd == "build":
        provider = args.provider.lower()
        if provider == "sentinel":
            p = SentinelProvider.from_json(args.input_path)
        elif provider == "defender":
            p = DefenderProvider.from_json(args.input_path)
        else:
            print(f"Unsupported provider: {provider}")
            return 2

        rules = p.get_rules()
        dg = DetectionGraph.from_attack_json(args.attack_path)
        dg.add_rules(rules)
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        dg.export_html(args.output, hierarchical=False, renderer=args.renderer, seed=args.seed, bundle=args.bundle)
        print(f"Wrote {args.output}")
        return 0

    if args.cmd == "analyze":
        provider = args.provider.lower()
        if provider == "sentinel":
            p = SentinelProvider.from_json(args.input_path)
        elif provider == "defender":
            p = DefenderProvider.from_json(args.input_path)
        else:
            print(f"Unsupported provider: {provider}")
            return 2

        rules = p.get_rules()
        dg = DetectionGraph.from_attack_json(args.attack_path)
        dg.add_rules(rules)
        df = dg.analytics.coverage_by_technique()
        print(df.to_string(index=False))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
