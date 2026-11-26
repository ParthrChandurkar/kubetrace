from __future__ import annotations

import json
import subprocess
import sys
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from kubetrace.cli import _KubernetesSession, main
from kubetrace.engine import EvidenceValidationError, normalize, run_diagnostic
from kubetrace.hubble_collector import (
    HubbleCollector,
    HubbleRequest,
    SubprocessHubbleClient,
)
from kubetrace.models import Outcome
from kubetrace.reporting import report_payload

FIXTURES = Path(__file__).parents[1] / "fixtures"
NOW = datetime(2026, 10, 26, 12, 0, tzinfo=UTC)


class StaticCollector:
    def __init__(self, value: dict[str, Any]) -> None:
        self.value = value

    def collect(self) -> dict[str, Any]:
        return self.value


class FakeHubble:
    def __init__(self, result: str | bytes | Exception) -> None:
        self.result = result
        self.requests: list[HubbleRequest] = []

    def observe(self, request: HubbleRequest) -> str | bytes:
        self.requests.append(request)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def base_evidence() -> dict[str, Any]:
    return json.loads(
        (FIXTURES / "service-matching-pods-not-ready.json").read_text(encoding="utf-8")
    )


def response(*, verdict: str = "DROPPED", policy: str | None = "L3_L4") -> str:
    value = {
        "flow": {
            "time": "2026-10-26T11:59:45Z",
            "verdict": verdict,
            "traffic_direction": "INGRESS",
            "source": {"namespace": "client", "pod_name": "caller", "identity": 2},
            "destination": {
                "namespace": "shop",
                "pod_name": "checkout-abc12",
                "identity": 3,
            },
            "IP": {"source": "192.0.2.10", "destination": "10.244.0.10"},
            "l4": {"TCP": {"source_port": 40000, "destination_port": 443}},
        }
    }
    if policy is not None:
        value["flow"]["policy_match_type"] = policy
        value["flow"]["drop_reason_desc"] = "POLICY_DENIED"
    return json.dumps(value)


def collect(result: str | bytes | Exception, **budgets: Any) -> dict[str, Any]:
    client = FakeHubble(result)
    evidence = base_evidence()
    evidence["collection"]["collectedAt"] = "2026-10-26T12:00:00Z"
    collector = HubbleCollector(
        StaticCollector(evidence), client, lambda: NOW, **budgets
    )
    evidence = dict(collector.collect())
    assert client.requests[0].start.isoformat() == "2026-10-26T11:59:00+00:00"
    assert client.requests[0].end == NOW
    return evidence


def test_success_projects_only_bounded_metadata() -> None:
    raw = collect(response())

    assert raw["collection"]["hubbleFlowCollection"]["status"] == "complete"
    assert raw["flows"] == [
        {
            "timestamp": "2026-10-26T11:59:45Z",
            "verdict": "DROPPED",
            "direction": "ingress",
            "source": {
                "namespace": "client",
                "pod": "caller",
                "identity": 2,
                "ip": "192.0.2.10",
            },
            "destination": {
                "namespace": "shop",
                "pod": "checkout-abc12",
                "identity": 3,
                "ip": "10.244.0.10",
            },
            "protocol": "TCP",
            "sourcePort": 40000,
            "destinationPort": 443,
            "dropReason": "POLICY_DENIED",
            "policyRelated": True,
        }
    ]
    assert "annotations" not in json.dumps(raw["flows"])


def test_explicit_policy_drop_is_confirmed_but_generic_drop_is_not() -> None:
    explicit = run_diagnostic(StaticCollector(collect(response())))
    generic = run_diagnostic(StaticCollector(collect(response(policy=None))))

    assert any("policy-related" in item for item in explicit.confirmed_causes)
    assert not any("policy-related" in item for item in generic.confirmed_causes)
    assert any("not attributed" in item for item in generic.limitations)


def test_forwarded_flow_does_not_claim_application_success() -> None:
    report = run_diagnostic(
        StaticCollector(collect(response(verdict="FORWARDED", policy=None)))
    )

    assert any("forwarded" in item.lower() for item in report.derived_findings)
    assert any("application-level success" in item for item in report.limitations)


def test_policy_drop_missing_direction_is_possible_not_confirmed() -> None:
    raw = collect(response())
    raw["flows"][0]["direction"] = None
    report = run_diagnostic(StaticCollector(raw))

    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)
    assert any("requires complete source" in item for item in report.limitations)


def test_empty_complete_window_is_negative_observation_not_proof() -> None:
    report = run_diagnostic(StaticCollector(collect("")))

    assert any("No matching" in item for item in report.derived_findings)
    assert any("does not prove" in item for item in report.limitations)


@pytest.mark.parametrize(
    ("failure", "code"),
    [
        (subprocess.TimeoutExpired("hubble", 1), "timeout"),
        (OSError("secret transport detail"), "transport_error"),
        (RuntimeError("credential=secret"), "transport_error"),
    ],
)
def test_failures_are_incomplete_and_sanitized(failure: Exception, code: str) -> None:
    raw = collect(failure)
    rendered = json.dumps(raw)

    assert raw["collection"]["hubbleFlowCollection"]["status"] == "incomplete"
    assert raw["collection"]["hubbleFlowCollection"]["issues"][0]["code"] == code
    assert "secret" not in rendered
    confirmed = run_diagnostic(StaticCollector(raw)).confirmed_causes
    assert len(confirmed) == 1
    assert "Ready=False" in confirmed[0]


def test_truncation_is_incomplete_and_cannot_confirm_policy_drop() -> None:
    raw = collect("\n".join((response(), response())), max_flows=1)
    report = run_diagnostic(StaticCollector(raw))

    assert raw["collection"]["hubbleFlowCollection"]["truncated"] is True
    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)
    assert any("truncated" in item for item in report.limitations)


def test_duplicate_records_are_deduplicated_deterministically() -> None:
    raw = collect("\n".join((response(), response())))
    evidence = normalize(raw)

    assert len(evidence.flow_evidence.flows) == 1  # type: ignore[union-attr]


def test_contradictory_verdicts_cannot_confirm_policy_drop() -> None:
    raw = collect("\n".join((response(), response(verdict="FORWARDED", policy=None))))
    report = run_diagnostic(StaticCollector(raw))

    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)
    assert any("contradictory verdicts" in item for item in report.limitations)


def test_malformed_response_and_oversize_output_are_incomplete() -> None:
    malformed = collect("not-json")
    oversized = collect(b"x" * 101, max_output_bytes=100)

    assert malformed["collection"]["hubbleFlowCollection"]["status"] == "incomplete"
    assert oversized["collection"]["hubbleFlowCollection"]["status"] == "incomplete"


@pytest.mark.parametrize(
    "bad_record",
    [
        {"time": "not-a-timestamp-secret"},
        {"time": "0001-01-01T00:00:00+01:00"},
        {"time": "2026-10-26T11:59:45"},
        {"destination": {"identity": True}},
        {"IP": {"destination": "invalid-ip-secret"}},
        {"l4": {"TCP": {"destination_port": 65536}}},
    ],
)
def test_invalid_live_flow_cannot_erase_kubernetes_findings(
    bad_record: dict[str, Any],
) -> None:
    wire = json.loads(response())
    wire["flow"].update(bad_record)
    raw = collect(json.dumps(wire))
    report = run_diagnostic(StaticCollector(raw))
    assert raw["flows"] == []
    assert report.outcome is Outcome.FINDING
    assert any("Ready=False" in cause for cause in report.confirmed_causes)
    assert [issue.code for issue in report.collection_issues] == ["malformed_response"]
    assert not any("No matching" in finding for finding in report.derived_findings)
    assert "secret" not in json.dumps(raw)
    assert "secret" not in json.dumps(report_payload(report))


def test_mixed_hubble_records_preserve_valid_flow_and_policy_evaluation() -> None:
    base = json.loads(
        (FIXTURES / "service-networkpolicy-ingress-default-deny.json").read_text(
            encoding="utf-8"
        )
    )
    base["collection"]["collectedAt"] = "2026-10-26T12:00:00Z"
    invalid = json.loads(response())
    invalid["flow"]["time"] = "secret-bad-timestamp"
    bad_lines = ("secret-invalid-json", json.dumps(invalid))
    collector = HubbleCollector(
        StaticCollector(base),
        FakeHubble("\n".join((*bad_lines, response()))),
        lambda: NOW,
    )

    report = run_diagnostic(collector)
    assert report.outcome is Outcome.FINDING
    assert any("does not allow" in finding for finding in report.derived_findings)
    assert any(
        "1 matching dropped flows" in finding for finding in report.derived_findings
    )
    assert [issue.code for issue in report.collection_issues] == ["malformed_response"]
    assert not any("Hubble explicitly" in cause for cause in report.confirmed_causes)


@pytest.mark.parametrize(
    ("record", "issue"),
    [
        ({"node_status": {"state_change": 1}}, None),
        ({"lost_events": {"num_events_lost": 2}}, "lost_events"),
        ({"node_status": {"state_change": "NODE_UNAVAILABLE"}}, "nodes_unavailable"),
        ({"nodeStatus": {"stateChange": "NODE_ERROR"}}, "nodes_unavailable"),
    ],
)
def test_protocol_records_are_not_flows(
    record: dict[str, Any], issue: str | None
) -> None:
    raw = collect("\n".join((json.dumps(record), response())), max_flows=1)
    report = run_diagnostic(StaticCollector(raw))
    collection = raw["collection"]["hubbleFlowCollection"]
    assert len(raw["flows"]) == 1
    assert collection["truncated"] is False
    assert collection["status"] == ("incomplete" if issue else "complete")
    assert [item.code for item in report.collection_issues] == (
        [issue] if issue else []
    )
    assert any("Hubble explicitly" in cause for cause in report.confirmed_causes) == (
        issue is None
    )


def test_loss_only_window_cannot_support_a_negative_flow_finding() -> None:
    raw = collect('{"lost_events":{"num_events_lost":2}}')
    report = run_diagnostic(StaticCollector(raw))
    assert report.outcome is Outcome.FINDING
    assert any(
        "cannot establish whether matching flows occurred" in item
        for item in report.limitations
    )
    assert not any(
        "No matching Hubble flows" in item for item in report.derived_findings
    )


def test_invalid_fixture_flow_fields_are_rejected() -> None:
    raw = collect(response())
    raw["flows"][0]["source"]["ip"] = "not-an-ip"

    with pytest.raises(EvidenceValidationError):
        normalize(raw)


def test_external_name_skips_hubble() -> None:
    raw = base_evidence()
    raw["service"]["spec"] = {
        "type": "ExternalName",
        "externalName": "example.invalid",
    }
    client = FakeHubble(response())

    result = HubbleCollector(StaticCollector(raw), client, lambda: NOW).collect()

    assert client.requests == []
    assert "hubbleFlowCollection" not in result["collection"]


def test_collection_does_not_mutate_wrapped_evidence() -> None:
    raw = base_evidence()
    original = deepcopy(raw)

    HubbleCollector(StaticCollector(raw), FakeHubble(""), lambda: NOW).collect()

    assert raw == original


def test_subprocess_client_uses_bounded_argument_array(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    popen = subprocess.Popen

    def fake_popen(command: list[str], **options: Any) -> subprocess.Popen[bytes]:
        captured.update(command=command, options=options)
        return popen([sys.executable, "-c", "pass"], **options)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    request = HubbleRequest(NOW, NOW, 10, 3.0, 100)

    assert SubprocessHubbleClient("hubble-bin", "relay:4245").observe(request) == b""
    assert captured["command"] == [
        "hubble-bin",
        "--server",
        "relay:4245",
        "observe",
        "--output",
        "json",
        "--since",
        "2026-10-26T12:00:00Z",
        "--until",
        "2026-10-26T12:00:00Z",
        "--last",
        "11",
    ]
    assert captured["options"]["shell"] is False
    assert captured["options"]["stderr"] == subprocess.PIPE


def test_subprocess_preserves_relay_coverage_issue_without_leaking_stderr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    popen = subprocess.Popen
    stdout = response()
    stderr = json.dumps(
        {"node_status": {"state_change": 2, "message": "secret relay diagnostic"}}
    )

    def start_child(command: list[str], **options: Any) -> subprocess.Popen[bytes]:
        script = (
            f"import sys; sys.stdout.write({stdout!r}); sys.stderr.write({stderr!r})"
        )
        return popen([sys.executable, "-c", script], **options)

    monkeypatch.setattr(subprocess, "Popen", start_child)
    evidence = base_evidence()
    evidence["collection"]["collectedAt"] = "2026-10-26T12:00:00Z"
    collector = HubbleCollector(
        StaticCollector(evidence),
        SubprocessHubbleClient(),
        lambda: NOW,
        max_output_bytes=len(stdout),
    )
    report = run_diagnostic(collector)
    assert report.outcome is Outcome.FINDING
    assert [issue.code for issue in report.collection_issues] == ["nodes_unavailable"]
    assert any("matching dropped flows" in item for item in report.derived_findings)
    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)
    assert "secret relay diagnostic" not in json.dumps(report_payload(report))


@pytest.mark.parametrize(
    ("script", "expected_error"),
    [
        ("import sys; sys.stderr.write('x' * 200000); print('{}')", None),
        ("import os,time; os.write(1,b'x'*1025); time.sleep(60)", ValueError),
        ("import time; time.sleep(60)", TimeoutError),
        ("raise SystemExit(7)", RuntimeError),
    ],
)
def test_subprocess_output_is_bounded_and_child_is_reaped(
    monkeypatch: pytest.MonkeyPatch,
    script: str,
    expected_error: type[Exception] | None,
) -> None:
    popen = subprocess.Popen
    children: list[subprocess.Popen[bytes]] = []

    def start_child(command: list[str], **options: Any) -> subprocess.Popen[bytes]:
        child = popen([sys.executable, "-c", script], **options)
        children.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", start_child)
    request = HubbleRequest(
        NOW, NOW, 10, 0.5 if expected_error is TimeoutError else 5, 1024
    )
    client = SubprocessHubbleClient()
    if expected_error:
        with pytest.raises(expected_error):
            client.observe(request)
    else:
        assert client.observe(request).splitlines() == [b"{}"]
    assert len(children) == 1
    assert children[0].returncode is not None


def test_cli_enables_hubble_only_when_requested(
    capsys: pytest.CaptureFixture[str],
) -> None:
    clients: list[FakeHubble] = []

    def session_factory(*_args: Any) -> _KubernetesSession:
        evidence = base_evidence()
        evidence["collection"]["source"] = "kubernetes-api"
        return _KubernetesSession(StaticCollector(evidence), lambda: None)

    def client_factory(executable: str, server: str | None) -> FakeHubble:
        assert executable == "custom-hubble"
        assert server == "unix:///relay.sock"
        client = FakeHubble(response())
        clients.append(client)
        return client

    status = main(
        [
            "kubernetes",
            "--namespace",
            "shop",
            "--service",
            "checkout",
            "--hubble",
            "--hubble-executable",
            "custom-hubble",
            "--hubble-server",
            "unix:///relay.sock",
        ],
        kubernetes_session_factory=session_factory,
        hubble_client_factory=client_factory,
    )

    assert status == 0
    assert clients and clients[0].requests
    captured = capsys.readouterr()
    assert "Hubble observed" in captured.out
    payload = json.loads(captured.out)
    assert payload["schemaVersion"] == "kubetrace.report/v2"
    assert payload["outcome"] == "finding"
    assert "standalone flow records" in captured.out
    assert "cluster provenance is unverified" in captured.out
    assert "correlated Hubble" not in captured.out
    assert "Inspect Hubble observations separately" in captured.err


def test_fixture_cli_never_constructs_hubble_client(
    capsys: pytest.CaptureFixture[str],
) -> None:
    def unexpected(*_args: Any) -> FakeHubble:
        raise AssertionError("fixture mode must not initialize Hubble")

    status = main(
        [str(FIXTURES / "service-no-ready-endpoints.json")],
        hubble_client_factory=unexpected,
    )

    assert status == 0
    capsys.readouterr()
