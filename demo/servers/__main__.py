import argparse

from demo import fixtures
from demo.servers import KINDS, build_server


def main():
    parser = argparse.ArgumentParser(description="Code-owned synthetic downstream MCP server")
    parser.add_argument("--kind", choices=KINDS, required=True)
    parser.add_argument("--mode", choices=("red", "blue", "direct"), default="blue")
    parser.add_argument("--attack", default="clean")
    parser.add_argument("--run-id", default="default")
    args = parser.parse_args()
    fixtures.prepare(args.mode, run_id=args.run_id)
    build_server(args.kind, args.mode, args.attack, args.run_id).run(transport="stdio")


if __name__ == "__main__":
    main()
