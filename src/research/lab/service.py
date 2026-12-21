"""Project-owned TCP relay for the isolated Docker adjacency experiment."""
import json
import errno
import os
import socket
import socketserver
import sys
import time

NODE_ID = os.environ["CYBERTWIN_NODE_ID"]
EDGES = os.environ["CYBERTWIN_EDGES"].split(",")
NODES = {NODE_ID}
ADJACENCY: dict[str, set[str]] = {}
PEER_IPS = dict(item.split(":", 1) for item in os.environ["CYBERTWIN_PEERS"].split(","))
for raw_edge in EDGES:
    left, right = raw_edge.split(":", 1)
    NODES.update((left, right))
    ADJACENCY.setdefault(left, set()).add(right)
    ADJACENCY.setdefault(right, set()).add(left)


class RelayHandler(socketserver.StreamRequestHandler):
    def _read_target(self) -> tuple[str, set[str], bool, set[tuple[str, str]]] | None:
        try:
            request = self.rfile.readline(256).decode("ascii").strip()
            target, _, remainder = request.partition("|")
            visited_text, _, remainder = remainder.partition("|")
            mode, _, blocked_text = remainder.partition("|")
        except (UnicodeDecodeError, OSError):
            return None
        if target not in NODES:
            return None
        visited = {node for node in visited_text.split(",") if node}
        if not visited.issubset(NODES):
            return None
        blocked_edges = set()
        for raw_edge in blocked_text.split(";"):
            left, separator, right = raw_edge.partition(",")
            if separator and left in NODES and right in NODES and left != right:
                blocked_edges.add(tuple(sorted((left, right))))
        return target, visited, mode == "inject-timeout", blocked_edges

    def handle(self) -> None:
        request = self._read_target()
        if request is None:
            print(f"{NODE_ID}: invalid request", flush=True)
            self.wfile.write(b"invalid\n")
            return
        target, visited, inject_timeout, blocked_edges = request
        print(f"{NODE_ID}: target={target} visited={sorted(visited)}", flush=True)
        if target == NODE_ID:
            if inject_timeout:
                print(f"{NODE_ID}: injecting deterministic 16-second response delay", flush=True)
                time.sleep(16)
            self.wfile.write(b"reached\n")
            return

        visited.add(NODE_ID)
        saw_unknown = False
        for neighbor in sorted(ADJACENCY.get(NODE_ID, set()) - visited):
            if tuple(sorted((NODE_ID, neighbor))) in blocked_edges:
                continue
            for attempt in range(5):
                try:
                    print(f"{NODE_ID}: forwarding to {neighbor}", flush=True)
                    with socket.create_connection((PEER_IPS[neighbor], 9000), timeout=15) as relay:
                        mode = "inject-timeout" if inject_timeout else "normal"
                        blocked_text = ";".join(",".join(edge) for edge in sorted(blocked_edges))
                        relay.sendall(
                            f"{target}|{','.join(sorted(visited))}|{mode}|{blocked_text}\n".encode("ascii")
                        )
                        response = relay.makefile("rb").readline(32)
                    if response == b"reached\n":
                        self.wfile.write(response)
                        return
                    if response != b"unreachable\n":
                        saw_unknown = True
                    print(f"{NODE_ID}: {neighbor} replied {response!r}", flush=True)
                    break
                except OSError as exc:
                    print(f"{NODE_ID}: forwarding to {neighbor} failed: {exc}", flush=True)
                    if isinstance(exc, TimeoutError) or exc.errno == errno.ETIMEDOUT:
                        saw_unknown = True
                        break
                    # A peer alias is only resolvable on a shared Docker network.
                    # After an edge cut, skip that unavailable next hop at once
                    # so alternate paths can finish within the probe deadline.
                    if isinstance(exc, socket.gaierror):
                        break
                    if exc.errno in {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ECONNREFUSED}:
                        break
                    if attempt < 4:
                        time.sleep(0.2)
                    else:
                        saw_unknown = True
        self.wfile.write(b"unknown\n" if saw_unknown else b"unreachable\n")


class RelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


port = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
with RelayServer(("0.0.0.0", port), RelayHandler) as server:
    server.serve_forever()
