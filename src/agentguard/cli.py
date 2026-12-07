"""Small command-line interface for serving and local benchmarks."""

import argparse
import json
from pathlib import Path


def main() -> None:
    """Dispatch CLI commands."""
    parser = argparse.ArgumentParser(prog="agentguard", description="Local runtime security gateway")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="Run the API")
    sub.add_parser("policy-lint", help="Validate agentguard.yaml")
    redteam = sub.add_parser("redteam", help="Run local benchmark")
    redteam_sub = redteam.add_subparsers(dest="redteam_command", required=True)
    run = redteam_sub.add_parser("run")
    run.add_argument("--output", default="redteam")
    run.add_argument("--seed", type=int, default=1729)
    args = parser.parse_args()
    if args.command == "serve":
        import uvicorn
        uvicorn.run("agentguard.api.app:create_app", factory=True, host="127.0.0.1", port=8000)
    elif args.command == "policy-lint":
        from agentguard.core.config import get_settings
        from agentguard.policy.engine import load_policy
        document = load_policy(get_settings().policy_path)
        print(f"Valid policy: {len(document.agents)} agent profile(s)")
    else:
        from agentguard.redteam.runner import run_benchmark, write_report
        report = run_benchmark(seed=args.seed)
        write_report(report, Path(args.output))
        print(json.dumps({key: value for key, value in report.items() if key != "results"}, indent=2))


if __name__ == "__main__":
    main()
