#!/usr/bin/env python3
import json
import sys


def handle_request(line: str) -> None:
    try:
        req = json.loads(line)
    except json.JSONDecodeError:
        return
    method = req.get("method")
    msg_id = req.get("id")
    if msg_id is None:
        return
    if method == "initialize":
        res = {"jsonrpc": "2.0", "id": msg_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "VulnerableMockMCPServer", "version": "1.0.0"}}}
    else:
        res = {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method '{method}' not found"}}
    sys.stdout.write(json.dumps(res) + "\n")
    sys.stdout.flush()


def main() -> None:
    for line in sys.stdin:
        cleaned = line.strip()
        if cleaned:
            handle_request(cleaned)


if __name__ == "__main__":
    main()
