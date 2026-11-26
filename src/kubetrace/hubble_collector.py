"""Bounded, optional Hubble flow evidence collection."""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable, Mapping
from concurrent.futures import Future
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from io import BufferedReader
from threading import Thread
from typing import Any, BinaryIO, Protocol

from kubetrace.engine import EvidenceCollector, _normalize_flow


@dataclass(frozen=True)
class HubbleRequest:
    start: datetime
    end: datetime
    max_flows: int
    timeout_seconds: float
    max_output_bytes: int


class HubbleClient(Protocol):
    def observe(self, request: HubbleRequest) -> str | bytes: ...


class _PartialRelayOutput(bytes):
    """Bounded CLI stdout with relay coverage loss reported on stderr."""


class SubprocessHubbleClient:
    """Invoke the Hubble CLI without a shell or cluster-controlled arguments."""

    def __init__(self, executable: str = "hubble", server: str | None = None) -> None:
        self._executable = executable
        self._server = server

    def observe(self, request: HubbleRequest) -> bytes:
        command = [self._executable]
        if self._server:
            command.extend(("--server", self._server))
        command.extend(
            (
                "observe",
                "--output",
                "json",
                "--since",
                _render_time(request.start),
                "--until",
                _render_time(request.end),
                "--last",
                str(request.max_flows + 1),
            )
        )
        deadline = time.monotonic() + request.timeout_seconds
        with subprocess.Popen(
            command,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        ) as process:
            assert process.stdout is not None and process.stderr is not None
            result: Future[bytes] = Future()
            node_gap: Future[bool] = Future()
            reader = Thread(
                target=_read_bounded_output,
                args=(process.stdout, request.max_output_bytes, result),
                daemon=True,
            )
            stderr_reader = Thread(
                target=_read_node_status, args=(process.stderr, node_gap), daemon=True
            )
            try:
                reader.start()
                stderr_reader.start()
                output = result.result(timeout=max(0.0, deadline - time.monotonic()))
                nodes_unavailable = node_gap.result(
                    timeout=max(0.0, deadline - time.monotonic())
                )
                if process.wait(timeout=max(0.0, deadline - time.monotonic())):
                    raise RuntimeError("hubble command failed")
                if nodes_unavailable:
                    return _PartialRelayOutput(output)
                return output
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()


def _read_bounded_output(stream: BinaryIO, limit: int, result: Future[bytes]) -> None:
    output = bytearray()
    try:
        while True:
            chunk = stream.read(min(65_536, limit + 1 - len(output)))
            if not chunk:
                result.set_result(bytes(output))
                return
            if len(output) + len(chunk) > limit:
                raise ValueError("hubble output limit exceeded")
            output.extend(chunk)
    except (OSError, ValueError) as error:
        result.set_exception(error)


def _read_node_status(stream: BinaryIO, result: Future[bool]) -> None:
    """Drain CLI diagnostics, retaining only whether relay coverage degraded."""

    unavailable = False
    try:
        with BufferedReader(stream) as reader:
            while line := reader.readline(65_537):
                if len(line) > 65_536:
                    unavailable |= line.lstrip().startswith(b"{")
                    while line and not line.endswith(b"\n"):
                        line = reader.readline(65_537)
                    continue
                if not line.lstrip().startswith(b"{"):
                    continue
                try:
                    record = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if isinstance(record, Mapping):
                    unavailable |= _protocol_issue(record) == "nodes_unavailable"
        result.set_result(unavailable)
    except (OSError, ValueError) as error:
        result.set_exception(error)


class HubbleCollector:
    """Decorate Kubernetes evidence with a sanitized Hubble flow window."""

    def __init__(
        self,
        base_collector: EvidenceCollector,
        client: HubbleClient,
        clock: Callable[[], datetime],
        *,
        window_seconds: int = 60,
        max_flows: int = 100,
        timeout_seconds: float = 10.0,
        max_output_bytes: int = 1_048_576,
    ) -> None:
        if not 1 <= window_seconds <= 3600:
            raise ValueError("window_seconds must be between 1 and 3600")
        if not 1 <= max_flows <= 1000:
            raise ValueError("max_flows must be between 1 and 1000")
        if timeout_seconds <= 0 or max_output_bytes <= 0:
            raise ValueError("Hubble budgets must be positive")
        self._base = base_collector
        self._client = client
        self._clock = clock
        self._window_seconds = window_seconds
        self._max_flows = max_flows
        self._timeout_seconds = timeout_seconds
        self._max_output_bytes = max_output_bytes

    def collect(self) -> Mapping[str, Any]:
        evidence = deepcopy(dict(self._base.collect()))
        service = evidence.get("service")
        if isinstance(service, Mapping) and isinstance(service.get("spec"), Mapping):
            if service["spec"].get("type") == "ExternalName":
                return evidence
        end = self._clock().astimezone(UTC)
        start = end - timedelta(seconds=self._window_seconds)
        collection = evidence.setdefault("collection", {})
        flow_collection: dict[str, Any] = {
            "status": "incomplete",
            "window": {"start": _render_time(start), "end": _render_time(end)},
            "truncated": False,
            "issues": [],
        }
        collection["hubbleFlowCollection"] = flow_collection
        evidence["flows"] = []
        request = HubbleRequest(
            start, end, self._max_flows, self._timeout_seconds, self._max_output_bytes
        )
        try:
            payload = self._client.observe(request)
            if isinstance(payload, bytes):
                if len(payload) > self._max_output_bytes:
                    raise ValueError
                lines = payload.split(b"\n")
            elif isinstance(payload, str):
                if len(payload.encode("utf-8")) > self._max_output_bytes:
                    raise ValueError
                lines = payload.split("\n")
            else:
                raise TypeError
            projected = []
            issues = (
                {"nodes_unavailable"}
                if isinstance(payload, _PartialRelayOutput)
                else set()
            )
            for line in lines:
                if not line.strip():
                    continue
                try:
                    record = json.loads(
                        line.decode("utf-8") if isinstance(line, bytes) else line
                    )
                    if not isinstance(record, Mapping):
                        raise TypeError
                    protocol_issue = _protocol_issue(record)
                    if protocol_issue is not None:
                        if protocol_issue:
                            issues.add(protocol_issue)
                        continue
                    flow = _project_response(record)
                    errors: list[str] = []
                    _normalize_flow(flow, "flow", errors)
                    if errors:
                        raise ValueError
                except (TypeError, ValueError, RecursionError):
                    issues.add("malformed_response")
                    continue
                if len(projected) == self._max_flows:
                    flow_collection["truncated"] = True
                else:
                    projected.append(flow)
            for code in sorted(issues):
                _issue(flow_collection, code, _RECORD_ISSUES[code])
            evidence["flows"] = projected
            flow_collection["status"] = (
                "incomplete" if issues or flow_collection["truncated"] else "complete"
            )
        except (subprocess.TimeoutExpired, TimeoutError):
            _issue(flow_collection, "timeout", "Hubble observation timed out.")
        except (UnicodeError, json.JSONDecodeError, TypeError, ValueError, KeyError):
            _issue(
                flow_collection, "malformed_response", "Hubble returned invalid data."
            )
        except (OSError, RuntimeError):
            _issue(flow_collection, "transport_error", "Hubble observation failed.")
        except Exception:
            _issue(flow_collection, "client_error", "Hubble observation failed.")
        return evidence


def _issue(collection: dict[str, Any], code: str, message: str) -> None:
    collection["issues"].append(
        {"operation": "observe_flows", "code": code, "message": message, "status": None}
    )


def _render_time(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


_RECORD_ISSUES = {
    "malformed_response": "Hubble returned invalid records.",
    "lost_events": "Hubble reported lost events in the observation.",
    "nodes_unavailable": "Hubble reported incomplete relay node coverage.",
}


def _protocol_issue(record: Mapping[str, Any]) -> str | None:
    """Return a completeness issue, an informational marker, or None for a flow."""

    if "lost_events" in record or "lostEvents" in record:
        return "lost_events"
    if "node_status" in record or "nodeStatus" in record:
        status = record.get("node_status", record.get("nodeStatus"))
        if isinstance(status, Mapping):
            state = status.get("state_change", status.get("stateChange"))
            if state in (1, "NODE_CONNECTED"):
                return ""
        return "nodes_unavailable"
    return None


def _project_response(response: Mapping[str, Any]) -> dict[str, Any]:
    flow = response.get("flow", response)
    if not isinstance(flow, Mapping):
        raise TypeError
    source = _endpoint(flow.get("source"), flow, "source")
    destination = _endpoint(flow.get("destination"), flow, "destination")
    protocol, source_port, destination_port = _layer4(flow.get("l4"))
    verdict = flow.get("verdict")
    timestamp = flow.get("time", flow.get("timestamp"))
    if not isinstance(verdict, str) or not isinstance(timestamp, str):
        raise TypeError
    drop_reason = flow.get("drop_reason_desc", flow.get("dropReason"))
    if drop_reason is not None and not isinstance(drop_reason, str):
        raise TypeError
    denied_by = (
        *_policy_list(flow.get("ingress_denied_by")),
        *_policy_list(flow.get("egress_denied_by")),
    )
    policy_related = drop_reason in {"POLICY_DENIED", "POLICY_DENY"} or bool(denied_by)
    direction = flow.get("traffic_direction", flow.get("direction"))
    if isinstance(direction, str):
        direction = direction.lower()
        if direction == "traffic_direction_unknown":
            direction = None
    elif direction is not None:
        raise TypeError
    return {
        "timestamp": timestamp,
        "verdict": verdict.upper(),
        "direction": direction,
        "source": source,
        "destination": destination,
        "protocol": protocol,
        "sourcePort": source_port,
        "destinationPort": destination_port,
        "dropReason": drop_reason,
        "policyRelated": policy_related,
    }


def _endpoint(value: Any, flow: Mapping[str, Any], side: str) -> dict[str, Any]:
    item = {} if value is None else value
    ip_layer = flow.get("IP", flow.get("ip"))
    ip_layer = {} if ip_layer is None else ip_layer
    if not isinstance(item, Mapping) or not isinstance(ip_layer, Mapping):
        raise TypeError
    return {
        "namespace": item.get("namespace"),
        "pod": item.get("pod_name", item.get("pod")),
        "identity": item.get("identity"),
        "ip": ip_layer.get(side),
    }


def _layer4(value: Any) -> tuple[str | None, int | None, int | None]:
    if value is None:
        return None, None, None
    if not isinstance(value, Mapping):
        raise TypeError
    for key in ("TCP", "UDP", "SCTP", "tcp", "udp", "sctp"):
        ports = value.get(key)
        if isinstance(ports, Mapping):
            return (
                key.upper(),
                ports.get("source_port", ports.get("sourcePort")),
                ports.get("destination_port", ports.get("destinationPort")),
            )
    return None, None, None


def _policy_list(value: Any) -> tuple[Mapping[str, Any], ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(
        isinstance(item, Mapping) for item in value
    ):
        raise TypeError
    return tuple(value)
