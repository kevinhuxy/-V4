#!/usr/bin/env python3
import json
import os


def main():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    import server

    result = server.rebuild_event_history_snapshot()
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
