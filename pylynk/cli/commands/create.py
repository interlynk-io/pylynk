"""CLI output and dispatch for explicit creation operations."""
import json
import sys
from pylynk.api.writes import WriteError


def execute(client, args):
    try:
        result = client.create_product(args.name, args.description)
    except WriteError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        if exc.partial:
            print(json.dumps({'partial': exc.partial}))
        return 1
    if args.output == 'json':
        print(json.dumps(result))
    else:
        for key, value in result.items():
            print(f"{key}: {json.dumps(value) if isinstance(value, (dict, list)) else value}")
    return 0
