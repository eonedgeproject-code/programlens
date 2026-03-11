"""
ProgramLens CLI
───────────────
Command-line interface for Solana program analysis.

Usage:
    programlens <ADDRESS> [options]
"""

import argparse
import asyncio
import sys

from programlens import __version__
from programlens.config import AnalysisConfig, DEFAULT_RPC
from programlens.core import ProgramLens


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="programlens",
        description="ProgramLens — Autonomous Solana Program Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  programlens 6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P
  programlens <ADDRESS> --deep
  programlens <ADDRESS> --format json
  programlens <ADDRESS> --format md --output report.md
  programlens <ADDRESS> --rpc https://your-rpc.com
        """,
    )

    parser.add_argument(
        "address",
        help="Solana program address to analyze",
    )

    parser.add_argument(
        "--deep",
        action="store_true",
        default=False,
        help="Run deep analysis (more RPC calls, slower but more thorough)",
    )

    parser.add_argument(
        "--format",
        choices=["terminal", "json", "md"],
        default="terminal",
        help="Output format (default: terminal)",
    )

    parser.add_argument(
        "--output", "-o",
        type=str,
        default=None,
        help="Output file path (for json/md formats)",
    )

    parser.add_argument(
        "--rpc",
        type=str,
        default=DEFAULT_RPC,
        help=f"Solana RPC endpoint (default: {DEFAULT_RPC})",
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="RPC request timeout in seconds (default: 30)",
    )

    parser.add_argument(
        "--version", "-v",
        action="version",
        version=f"programlens {__version__}",
    )

    return parser


async def run(args: argparse.Namespace):
    """Execute analysis"""
    config = AnalysisConfig(
        rpc_url=args.rpc,
        deep_scan=args.deep,
        timeout=args.timeout,
        output_format=args.format,
        output_path=args.output,
    )

    lens = ProgramLens(config)

    try:
        report = await lens.analyze(args.address)

        if args.format == "terminal":
            lens.print_report(report)
        else:
            output = lens.export(report)
            if output and not args.output:
                print(output)
            elif args.output:
                print(f"Report saved to {args.output}")

    except KeyboardInterrupt:
        print("\n[!] Analysis interrupted")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)


def main():
    parser = build_parser()
    args = parser.parse_args()
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
