"""CLI output and dispatch for explicit creation operations."""
import json
import sys
from pylynk.api.writes import WriteError


def execute(client, args):
    try:
        if args.subcommand == 'prods':
            result = client.create_product(args.name, args.description)
        elif args.subcommand == 'vers':
            result = client.create_version(args.ver, args.prod, args.env,
                                           args.envId, args.name, args.kind)
        elif args.subcommand == 'parts':
            target = client.write_version(args.prod, args.env, args.ver, args.verId)
            source = client.write_version(args.part_prod, args.part_env, args.part_ver, args.partId)
            result = client.add_part(target, source)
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
