#!/bin/sh
# Says the name of this node.
exec python3 -c '
import json, urllib.request
call = {"jsonrpc": "2.0", "id": 1, "method": "admin_nodeInfo", "params": []}
request = urllib.request.Request(
    "http://127.0.0.1:8545", json.dumps(call).encode(), {"Content-Type": "application/json"})
print(json.load(urllib.request.urlopen(request))["result"]["enode"])'
