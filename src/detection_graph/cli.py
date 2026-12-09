from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from detection_graph import __version__
from detection_graph.auth.azure import acquire_interactive_token
from detection_graph.graph import DetectionGraph
from detection_graph.models.attack import AttackReference
from detection_graph.providers.base import DetectionProvider
from detection_graph.providers.defender import DefenderProvider
from detection_graph.providers.defender_graph import DefenderGraphProvider
from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.providers.sentinel_azure import SentinelAzureProvider


def _add_input_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--source",
        choices=("file", "tenant"),
        default="file",
        help="Read normalized JSON files or connect to a Microsoft tenant",
    )
    parser.add_argument(
        "--provider",
        required=True,
        choices=("sentinel", "defender", "both"),
        help="Microsoft security product to read (both combines Sentinel and Defender)",
    )
    parser.add_argument(
        "--input",
        "--input-path",
        dest="input_paths",
        action="append",
        help=(
            "Path to a local normalized JSON export; repeat once per provider "
            "when --provider both (Sentinel first, then Defender)"
        ),
    )
    parser.add_argument(
        "--attack-data",
        "--attack-path",
        dest="attack_path",
        help="Path to ATT&CK reference JSON; if omitted, download and cache current MITRE data",
    )
    parser.add_argument(
        "--tenant-id",
        default=os.environ.get("AZURE_TENANT_ID"),
        help="Microsoft Entra tenant ID (or AZURE_TENANT_ID)",
    )
    parser.add_argument(
        "--client-id",
        default=os.environ.get("DETECTION_GRAPH_CLIENT_ID"),
        help="Public-client app registration ID (or DETECTION_GRAPH_CLIENT_ID)",
    )
    parser.add_argument(
        "--workspace-resource-id",
        help="Sentinel Log Analytics workspace ARM resource ID (tenant source only)",
    )


def _get_providers(args: argparse.Namespace) -> list[DetectionProvider]:
    provider_names = (
        ("sentinel", "defender") if args.provider == "both" else (args.provider,)
    )

    if args.source == "file":
        input_paths = args.input_paths
        if not input_paths or len(input_paths) != len(provider_names):
            raise ValueError(
                f"--source file with --provider {args.provider} requires "
                f"{len(provider_names)} --input/--input-path value(s)"
            )
        provider_types = {
            "sentinel": SentinelProvider,
            "defender": DefenderProvider,
        }
        return [
            provider_types[name].from_json(path)
            for name, path in zip(provider_names, input_paths)
        ]

    if not args.tenant_id:
        raise ValueError("--tenant-id or AZURE_TENANT_ID is required with --source tenant")
    if not args.client_id:
        raise ValueError(
            "--client-id or DETECTION_GRAPH_CLIENT_ID is required with --source tenant"
        )
    providers: list[DetectionProvider] = []
    for name in provider_names:
        if name == "sentinel":
            if not args.workspace_resource_id:
                raise ValueError(
                    "--workspace-resource-id is required for Sentinel tenant access"
                )
            resource_id = args.workspace_resource_id.rstrip("/")
            if not resource_id.lower().startswith("/subscriptions/") or (
                "/providers/microsoft.operationalinsights/workspaces/"
                not in resource_id.lower()
            ):
                raise ValueError(
                    "--workspace-resource-id must be a Log Analytics workspace ARM resource ID"
                )
            token = acquire_interactive_token(
                args.tenant_id,
                args.client_id,
                ["https://management.azure.com/user_impersonation"],
            )
            providers.append(
                SentinelAzureProvider(
                    token,
                    f"https://management.azure.com{resource_id}",
                )
            )
        else:
            token = acquire_interactive_token(
                args.tenant_id,
                args.client_id,
                ["https://graph.microsoft.com/CustomDetection.Read.All"],
            )
            providers.append(DefenderGraphProvider(token))
    return providers


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="detection-graph",
        description="Build and analyze ATT&CK coverage from files or Microsoft tenants.",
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
    if args.source == "file":
        provider_count = 2 if args.provider == "both" else 1
        if not args.input_paths or len(args.input_paths) != provider_count:
            parser.error(
                f"--source file with --provider {args.provider} requires "
                f"{provider_count} --input/--input-path value(s)"
            )
    try:
        providers = _get_providers(args)
        attack = (
            AttackReference.from_json(args.attack_path)
            if args.attack_path
            else AttackReference.from_mitre_stix_cache()
        )
        graph = DetectionGraph(attack=attack)
        graph.add_rules(
            rule for provider in providers for rule in provider.get_rules()
        )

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
    except (OSError, RuntimeError, ValueError) as error:
        print(f"{parser.prog}: error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
