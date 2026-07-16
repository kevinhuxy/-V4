#!/usr/bin/env python3
import json
import os
import sys


def main():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    import server

    try:
        result = server.rebuild_v4_derived_data()
    except Exception as error:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "error": str(error),
                },
                ensure_ascii=False,
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
