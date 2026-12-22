"""Starts eth-rattle in ethereum-package, to which package.py adds it.

The package gives it options of the kind that another client takes. This turns them into those of
eth-rattle, and offers the metrics at the port where the package wants them.
"""

import http.server
import signal
import socket
import subprocess
import sys
import threading
import urllib.request

CONSENSUS = "ethlambda lighthouse lodestar teku nimbus prysm grandine".split()


class Metrics(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            body = urllib.request.urlopen("http://127.0.0.1:8545/metrics", timeout=5).read()
            self.send_response(200)
        except OSError:
            body = b""
            self.send_response(503)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def main():
    given = dict(one.partition("=")[::2] for one in sys.argv[1:])
    own = given.get("--nat.extip") or socket.gethostbyname(socket.gethostname())
    # The names by which other containers call this one.
    numbers = [*range(1, 10), *("%02d" % number for number in range(1, 20))]
    hosts = ["el-%s-eth-rattle-%s" % (number, name) for number in numbers for name in CONSENSUS]
    command = ["/usr/local/bin/client", "--genesis", given["--network"]]
    command += ["--data", given["--datadir"], "--jwt", given["--authrpc.jwtsecret"]]
    command += ["--engine", "0.0.0.0:" + given["--authrpc.port"]]
    command += ["--rpc", "0.0.0.0:" + given["--http.port"], "--hosts", ",".join(hosts)]
    command += ["--listen", "0.0.0.0:" + given["--p2p.port"], "--public", own]
    command += ["--sync", given.get("--syncmode", "full")]
    if given.get("--bootnodes"):
        command += ["--peers", given["--bootnodes"]]

    place = ("0.0.0.0", int(given["--metrics.port"]))
    server = http.server.ThreadingHTTPServer(place, Metrics)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    child = subprocess.Popen(command)
    # A stop of the container goes to the client, so that it ends as it would alone.
    signal.signal(signal.SIGTERM, lambda *_: child.terminate())
    sys.exit(child.wait())


if __name__ == "__main__":
    main()
