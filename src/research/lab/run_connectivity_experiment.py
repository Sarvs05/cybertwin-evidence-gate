"""Validate and run the project's isolated, benign TCP connectivity lab."""
from __future__ import annotations

import json
import argparse
import re
import subprocess
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from research.run_manifest import write_manifest


_NAME = re.compile(r"^[a-zA-Z0-9_-]+$")


def _section(text: str, name: str) -> str:
    match = re.search(rf"(?ms)^{re.escape(name)}:\s*\n(.*?)(?=^[A-Za-z][A-Za-z0-9_-]*:\s*$|\Z)", text)
    return match.group(1) if match else ""


def _service_blocks(text: str) -> dict[str, str]:
    services = _section(text, "services")
    starts = list(re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):\s*$", services))
    return {
        match.group(1): services[match.end():starts[index + 1].start() if index + 1 < len(starts) else len(services)]
        for index, match in enumerate(starts)
    }


def _attached_networks(service_block: str) -> set[str]:
    match = re.search(r"(?m)^\s+networks:\s*\[([^\]]*)\]", service_block)
    if match:
        return {name.strip().strip("'\" ") for name in match.group(1).split(",") if name.strip()}
    block = re.search(r"(?ms)^\s+networks:\s*\n(.*?)(?=^\s{2,4}[A-Za-z_][\w-]*:\s*(?:\n|\{)|^  [A-Za-z_][\w-]*:\s*$|\Z)", service_block)
    if not block:
        return set()
    return set(re.findall(r"(?m)^\s{6}([A-Za-z_][\w-]*):\s*\{", block.group(1)))


def validate_lab_config(compose_text: str, topology: dict | None = None) -> list[str]:
    """Fail closed for public bindings, external networks, or inconsistent edges.

    This validator intentionally accepts the project's compact Compose syntax;
    Docker Compose performs its own schema validation before any containers run.
    """
    errors: list[str] = []
    if re.search(r"(?m)^\s+ports\s*:", compose_text):
        errors.append("published ports are forbidden; the lab must remain container-internal")
    if re.search(r"\bexternal\s*:\s*['\"]?true\b", compose_text, re.IGNORECASE):
        errors.append("external Docker networks are forbidden")
    if re.search(r"(?m)^\s+privileged\s*:\s*['\"]?true\b", compose_text, re.IGNORECASE):
        errors.append("privileged containers are forbidden")
    if re.search(r"(?m)^\s+network_mode\s*:\s*['\"]?host\b", compose_text, re.IGNORECASE):
        errors.append("host networking is forbidden")
    if re.search(r"(?m)^\s+(cap_add|devices|volumes)\s*:", compose_text):
        errors.append("host capabilities, devices, and volume mounts are forbidden")

    network_text = _section(compose_text, "networks")
    network_names = re.findall(r"(?m)^  ([A-Za-z0-9_-]+):", network_text)
    network_blocks = [(name, network_text) for name in network_names]
    if not network_blocks:
        errors.append("network declarations must use explicit internal network mappings")
    declared = {name for name, _ in network_blocks}
    if not re.search(r"\binternal\s*:\s*true\b", network_text, re.IGNORECASE):
        errors.append("every declared lab network must be internal")
    if not network_text:
        errors.append("Compose file has no network declarations")

    if topology is None:
        return errors
    nodes = topology.get("nodes")
    links = topology.get("links")
    if not isinstance(nodes, list) or not nodes or any(not isinstance(node, str) or not _NAME.fullmatch(node) for node in nodes):
        return errors + ["topology nodes must be a non-empty list of safe service names"]
    if len(nodes) != len(set(nodes)):
        errors.append("topology node names must be unique")
    if not isinstance(links, list):
        return errors + ["topology links must be a list"]

    services = _service_blocks(compose_text)
    for node in nodes:
        if node not in services:
            errors.append(f"topology node {node} has no matching Compose service")
    seen_links: set[tuple[str, str]] = set()
    for link in links:
        if not isinstance(link, dict):
            errors.append("each topology link must be an object")
            continue
        source, target, network = link.get("source"), link.get("target"), link.get("network")
        if source not in nodes or target not in nodes or source == target:
            errors.append(f"invalid topology edge {source!r}->{target!r}")
            continue
        if not isinstance(network, str) or network not in declared:
            errors.append(f"unknown network for edge {source}->{target}")
            continue
        edge = tuple(sorted((source, target)))
        if edge in seen_links:
            errors.append(f"duplicate undirected edge {source}<->{target}")
        seen_links.add(edge)
        for endpoint in (source, target):
            if endpoint in services and network not in _attached_networks(services[endpoint]):
                errors.append(f"service {endpoint} is not attached to edge network {network}")
    return errors


def validate_files(compose_path: Path, topology_path: Path) -> list[str]:
    return validate_lab_config(
        compose_path.read_text(encoding="utf-8"),
        json.loads(topology_path.read_text(encoding="utf-8")),
    )


def _run(command: list[str], *, cwd: Path, timeout: int = 120) -> str:
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()[-3000:]
        raise RuntimeError(f"Command failed ({result.returncode}): {' '.join(command)}\n{detail}")
    return result.stdout.strip()


def _reachable(adjacency: dict[str, set[str]], source: str, target: str) -> bool:
    pending = deque([source])
    seen = {source}
    while pending:
        current = pending.popleft()
        if current == target:
            return True
        for neighbor in adjacency[current] - seen:
            seen.add(neighbor)
            pending.append(neighbor)
    return False


def _probe_pair(compose: list[str], service: str, target: str, lab_dir: Path,
                timeout: int, inject_timeout: bool = False,
                blocked_edges: set[tuple[str, str]] | None = None,
                diagnostics: list[str | None] | None = None) -> str:
    probe = (
        "import os,socket,sys; "
        "s=socket.create_connection(('127.0.0.1',9000),timeout=15); "
        "mode='inject-timeout' if sys.argv[2]=='1' else 'normal'; "
        "s.sendall((sys.argv[1]+'|'+os.environ.get('CYBERTWIN_NODE_ID','')+'|'+mode+'|'+sys.argv[3]+'\\n').encode()); "
        "r=s.makefile('rb').readline(32); s.close(); "
        "print('reachable' if r==b'reached\\n' else ('unreachable' if r==b'unreachable\\n' else 'unknown'))"
    )
    try:
        output = _run(
            compose + ["exec", "-T", service, "python", "-c", probe, target,
                       "1" if inject_timeout else "0",
                       ";".join(",".join(sorted(edge)) for edge in sorted(blocked_edges or set()))],
            cwd=lab_dir,
            timeout=timeout,
        )
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        if diagnostics is not None:
            lines = [line.strip() for line in str(exc).splitlines() if line.strip()]
            diagnostics.append(lines[-1] if lines else type(exc).__name__)
        return "unknown"
    if output not in {"reachable", "unreachable"}:
        if diagnostics is not None:
            diagnostics.append(f"unexpected probe output: {output[:240]!r}")
        return "unknown"
    if diagnostics is not None:
        diagnostics.append(None)
    return output


def _probe_direct_pair(compose: list[str], service: str, target: str,
                       lab_dir: Path, timeout: int,
                       diagnostics: list[str | None] | None = None) -> str:
    probe = (
        "import socket,sys; "
        "try_conn=lambda: socket.create_connection((sys.argv[1],9000),timeout=3); "
        "s=None; "
        "\ntry:\n s=try_conn(); s.sendall((sys.argv[1]+'\\n').encode()); "
        "r=s.makefile('rb').readline(32); print('reachable' if r==b'reached\\n' else ('unreachable' if r==b'unreachable\\n' else 'unknown'))"
        "\nexcept ConnectionRefusedError:\n print('unreachable')"
        "\nexcept OSError as exc:\n print('unknown:'+type(exc).__name__+':'+str(exc))"
        "\nfinally:\n s.close() if s else None"
    )
    try:
        output = _run(
            compose + ["exec", "-T", service, "python", "-c", probe, target],
            cwd=lab_dir,
            timeout=timeout,
        )
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        if diagnostics is not None:
            lines = [line.strip() for line in str(exc).splitlines() if line.strip()]
            diagnostics.append(lines[-1] if lines else type(exc).__name__)
        return "unknown"
    if output not in {"reachable", "unreachable"}:
        if diagnostics is not None:
            diagnostics.append(output[:240] if output.startswith("unknown:") else f"unexpected probe output: {output[:240]!r}")
        return "unknown"
    if diagnostics is not None:
        diagnostics.append(None)
    return output


def _aggregate_observations(observations: list[str]) -> str:
    """Conservatively aggregate repeated probe outcomes without making timeout negative."""
    if not observations:
        return "unknown"
    if "unknown" not in observations and observations.count("reachable") >= len(observations) - 1:
        return "reachable"
    if observations.count("unreachable") == len(observations):
        return "unreachable"
    return "unknown"


def _probe_summary(observations: list[str], errors: list[str | None] | None = None) -> dict:
    summary = {
        "probe_observations": observations,
        "probe_successes": observations.count("reachable"),
        "probe_unreachable": observations.count("unreachable"),
        "probe_unknown": observations.count("unknown"),
        "evidence_state": _aggregate_observations(observations),
    }
    if errors is not None:
        summary["probe_errors"] = errors
    return summary


def _probe_all(compose: list[str], nodes: list[str], adjacency: dict[str, set[str]],
               repetitions: int, lab_dir: Path, timeout: int,
               timeout_pairs: set[tuple[str, str]] | None = None,
               blocked_edges: set[tuple[str, str]] | None = None) -> list[dict]:
    pairs = []
    for source in nodes:
        for target in nodes:
            if source == target:
                continue
            predicted = _reachable(adjacency, source, target)
            errors: list[str | None] = []
            observations = []
            for _ in range(repetitions):
                diagnostics: list[str | None] = []
                observations.append(_probe_pair(
                    compose, source, target, lab_dir, timeout,
                    inject_timeout=(source, target) in (timeout_pairs or set()),
                    blocked_edges=blocked_edges,
                    diagnostics=diagnostics,
                ))
                errors.append(diagnostics[0] if diagnostics else None)
            measured = _aggregate_observations(observations)
            pairs.append({
                "source": source,
                "target": target,
                "predicted_reachable": predicted,
                "probe_successes": observations.count("reachable"),
                "probe_unreachable": observations.count("unreachable"),
                "probe_unknown": observations.count("unknown"),
                "probe_observations": observations,
                "probe_errors": errors,
                "repetitions": repetitions,
                "measured_state": measured,
                "measured_reachable_majority": None if measured == "unknown" else measured == "reachable",
                "agreement": None if measured == "unknown" else predicted == (measured == "reachable"),
            })
    return pairs


def _wait_for_relays(compose: list[str], nodes: list[str], lab_dir: Path,
                     timeout: int) -> None:
    deadline = time.monotonic() + 60
    pending = set(nodes)
    while pending and time.monotonic() < deadline:
        for node in tuple(pending):
            try:
                _run(compose + ["exec", "-T", node, "python", "-c",
                     "import socket; s=socket.create_connection(('127.0.0.1',9000),timeout=2); s.close()"],
                     cwd=lab_dir, timeout=timeout)
                pending.remove(node)
            except (RuntimeError, subprocess.TimeoutExpired):
                continue
        if pending:
            time.sleep(1)
    if pending:
        raise RuntimeError(f"Lab relays did not become ready within 60 seconds: {sorted(pending)}")


def run_connectivity_experiment(compose_path: Path, topology_path: Path,
                                repetitions: int = 5, output_dir: Path | None = None,
                                timeout: int = 120) -> dict:
    """Run baseline probes, remove one project edge, probe again, then clean up.

    Docker must already be installed and available. The Compose file is checked
    both statically and by Docker before the project starts any container.
    """
    if repetitions != 5:
        raise ValueError("the frozen three-state protocol requires exactly five attempts per probe")
    compose_path = compose_path.resolve()
    topology_path = topology_path.resolve()
    lab_dir = compose_path.parent
    topology = json.loads(topology_path.read_text(encoding="utf-8"))
    errors = validate_lab_config(compose_path.read_text(encoding="utf-8"), topology)
    if errors:
        raise ValueError("Unsafe or invalid lab configuration: " + "; ".join(errors))

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    project = f"cybertwin_research_{stamp.lower()}"
    docker_version = _run(["docker", "version", "--format", "{{.Server.Version}}"], cwd=lab_dir)
    compose_version = _run(["docker", "compose", "version", "--short"], cwd=lab_dir)
    _run(["docker", "compose", "-p", project, "-f", str(compose_path), "config", "--quiet"], cwd=lab_dir)
    compose = ["docker", "compose", "-p", project, "-f", str(compose_path)]
    adjacency = {node: set() for node in topology["nodes"]}
    for link in topology["links"]:
        adjacency[link["source"]].add(link["target"])
        adjacency[link["target"]].add(link["source"])

    report: dict = {
        "study": "CyberTwin isolated Docker TCP connectivity experiment",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "project-owned services on internal Docker bridge networks; no published ports",
        "docker_server_version": docker_version,
        "docker_compose_version": compose_version,
        "repetitions_per_ordered_pair": repetitions,
        "probe_state_policy": "5 attempts: reachable if >=4 succeed and none unknown; unreachable if all explicitly fail; otherwise unknown",
        "end_to_end_probe_deadline_seconds": 15,
        "topology": topology,
    }
    output_dir = (output_dir or (lab_dir.parent / "results")).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    result_path = output_dir / f"docker_connectivity_{stamp}.json"
    manifest_path = output_dir / f"docker_connectivity_{stamp}_manifest.json"

    try:
        _run(compose + ["up", "--build", "--detach"], cwd=lab_dir, timeout=timeout * 10)
        container_ids = {
            node: _run(compose + ["ps", "-q", node], cwd=lab_dir)
            for node in topology["nodes"]
        }
        if any(not value for value in container_ids.values()):
            raise RuntimeError("Docker Compose did not start every topology service")
        _wait_for_relays(compose, topology["nodes"], lab_dir, timeout)
        image_ids = {
            node: _run(["docker", "inspect", "--format", "{{.Image}}", container_id], cwd=lab_dir)
            for node, container_id in container_ids.items()
        }
        # Resolve Compose labels rather than assuming generated Docker network names.
        network_ids = _run(["docker", "network", "ls", "--filter",
                            f"label=com.docker.compose.project={project}", "--format", "{{.ID}}"], cwd=lab_dir).splitlines()
        network_by_label = {}
        for network_id in network_ids:
            detail = json.loads(_run(["docker", "network", "inspect", network_id], cwd=lab_dir))[0]
            label = detail.get("Labels", {}).get("com.docker.compose.network")
            if label:
                network_by_label[label] = network_id
        report["image_ids"] = image_ids
        report["baseline_pairs"] = _probe_all(compose, topology["nodes"], adjacency, repetitions, lab_dir, timeout)
        timeout_pair = (topology["nodes"][0], topology["nodes"][-1])
        report["timeout_injection"] = {
            "pairs": [list(timeout_pair)],
            "delay_seconds": 16,
            "probe_socket_timeout_seconds": 15,
            "pairs_observed": _probe_all(
                compose, topology["nodes"], adjacency, repetitions, lab_dir, timeout,
                timeout_pairs={timeout_pair},
            ),
        }

        edge = topology["links"][0]
        edge_network = network_by_label.get(edge["network"])
        if not edge_network:
            raise RuntimeError(f"Could not resolve Compose network {edge['network']!r}")
        source_errors: list[str | None] = []
        target_errors: list[str | None] = []
        source_baseline = []
        target_baseline = []
        for _ in range(repetitions):
            diagnostics = []
            source_baseline.append(_probe_direct_pair(
                compose, edge["source"], edge["target"], lab_dir, timeout, diagnostics
            ))
            source_errors.append(diagnostics[0] if diagnostics else None)
            diagnostics = []
            target_baseline.append(_probe_direct_pair(
                compose, edge["target"], edge["source"], lab_dir, timeout, diagnostics
            ))
            target_errors.append(diagnostics[0] if diagnostics else None)
        report["edge_direct_baseline"] = {
            "edge": edge,
            "source_to_target": _probe_summary(source_baseline, source_errors),
            "target_to_source": _probe_summary(target_baseline, target_errors),
            "repetitions": repetitions,
        }
        _run(["docker", "network", "disconnect", edge_network, container_ids[edge["source"]]], cwd=lab_dir)
        adjacency[edge["source"]].remove(edge["target"])
        adjacency[edge["target"]].remove(edge["source"])
        try:
            source_errors = []
            target_errors = []
            source_isolated = []
            target_isolated = []
            for _ in range(repetitions):
                diagnostics = []
                source_isolated.append(_probe_direct_pair(
                    compose, edge["source"], edge["target"], lab_dir, timeout, diagnostics
                ))
                source_errors.append(diagnostics[0] if diagnostics else None)
                diagnostics = []
                target_isolated.append(_probe_direct_pair(
                    compose, edge["target"], edge["source"], lab_dir, timeout, diagnostics
                ))
                target_errors.append(diagnostics[0] if diagnostics else None)
            report["edge_isolation"] = {
                "removed_edge": edge,
                "source_to_target": _probe_summary(source_isolated, source_errors),
                "target_to_source": _probe_summary(target_isolated, target_errors),
                "repetitions": repetitions,
                "pairs": _probe_all(
                    compose, topology["nodes"], adjacency, repetitions, lab_dir, timeout,
                    blocked_edges={tuple(sorted((edge["source"], edge["target"])))},
                ),
            }
        finally:
            _run(["docker", "network", "connect", edge_network, container_ids[edge["source"]]], cwd=lab_dir)

        # A separate split-topology condition removes both links incident to
        # node_a. Relays remain available on the internal lab networks, so a
        # complete negative response can be observed across the partition.
        split_edges = {
            tuple(sorted((link["source"], link["target"])))
            for link in topology["links"]
            if topology["nodes"][0] in {link["source"], link["target"]}
        }
        split_adjacency = {node: set(neighbors) for node, neighbors in adjacency.items()}
        for left, right in split_edges:
            split_adjacency[left].discard(right)
            split_adjacency[right].discard(left)
        report["partition_isolation"] = {
            "isolated_node": topology["nodes"][0],
            "blocked_edges": [list(edge) for edge in sorted(split_edges)],
            "pairs": _probe_all(
                compose, topology["nodes"], split_adjacency, repetitions, lab_dir, timeout,
                blocked_edges=split_edges,
            ),
        }
        result_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except Exception as exc:
        try:
            logs = _run(compose + ["logs", "--no-color"], cwd=lab_dir, timeout=30)
        except Exception as log_exc:
            logs = f"Unable to collect container logs: {log_exc}"
        raise RuntimeError(f"{exc}\nContainer logs before cleanup:\n{logs}") from exc
    finally:
        _run(compose + ["down", "--volumes", "--remove-orphans"], cwd=lab_dir, timeout=timeout)

    write_manifest(
        [compose_path, topology_path, lab_dir / "Dockerfile", lab_dir / "service.py", Path(__file__).resolve()],
        [result_path],
        {"experiment": "baseline and one-edge-disconnected connectivity", "repetitions": repetitions,
         "docker_server_version": docker_version, "docker_compose_version": compose_version},
        manifest_path,
    )
    return report


def main() -> None:
    lab_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Run isolated CyberTwin connectivity probes")
    parser.add_argument("--rebuilds", type=int, default=10,
                        help="independent Compose rebuilds (default: 10; use 1 for a quick diagnostic)")
    args = parser.parse_args()
    if args.rebuilds < 1:
        parser.error("--rebuilds must be at least 1")
    summaries = []
    for index in range(args.rebuilds):
        report = run_connectivity_experiment(lab_dir / "compose.yaml", lab_dir / "topology.json")
        summaries.append({
            "rebuild": index + 1,
            "created_utc": report["created_utc"],
            "probe_deadline_seconds": report["end_to_end_probe_deadline_seconds"],
            "timeout_delay_seconds": report["timeout_injection"]["delay_seconds"],
            "baseline_pair_count": len(report["baseline_pairs"]),
            "baseline_unknown_pairs": sum(pair["measured_state"] == "unknown" for pair in report["baseline_pairs"]),
            "timeout_injected_unknown_pairs": sum(
                pair["measured_state"] == "unknown"
                for pair in report["timeout_injection"]["pairs_observed"]
            ),
            "edge_isolation_pair_count": len(report["edge_isolation"]["pairs"]),
            "edge_direct_isolation_states": {
                "source_to_target": report["edge_isolation"]["source_to_target"]["evidence_state"],
                "target_to_source": report["edge_isolation"]["target_to_source"]["evidence_state"],
            },
            "edge_isolation_states": {
                state: sum(pair["measured_state"] == state for pair in report["edge_isolation"]["pairs"])
                for state in ("reachable", "unreachable", "unknown")
            },
            "edge_isolation_prediction_mismatches": sum(
                pair["agreement"] is False for pair in report["edge_isolation"]["pairs"]
            ),
            "partition_isolation_states": {
                state: sum(pair["measured_state"] == state for pair in report["partition_isolation"]["pairs"])
                for state in ("reachable", "unreachable", "unknown")
            },
        })
        print(json.dumps(summaries[-1]), flush=True)
    print(json.dumps({"independent_rebuilds": len(summaries), "runs": summaries}, indent=2))
    print(f"Saved raw experiments: {lab_dir.parent / 'results'}")


if __name__ == "__main__":
    main()
