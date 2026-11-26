from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from kubetrace.engine import run_diagnostic
from kubetrace.models import DiagnosticReason, Outcome
from kubetrace.reporting import report_payload

FIXTURES = Path(__file__).parents[1] / "fixtures"


class StaticCollector:
    def __init__(self, evidence: dict[str, Any]) -> None:
        self.evidence = evidence

    def collect(self) -> dict[str, Any]:
        return self.evidence


def fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def diagnose(value: dict[str, Any]):
    return run_diagnostic(StaticCollector(value))


def add_flow_collection(
    value: dict[str, Any],
    flows: list[dict[str, Any]],
    *,
    start: str = "2026-10-26T11:59:00Z",
    end: str = "2026-10-26T12:00:00Z",
    status: str = "complete",
) -> None:
    collection: dict[str, Any] = {
        "status": status,
        "window": {"start": start, "end": end},
        "truncated": False,
        "issues": [],
    }
    if status == "incomplete":
        collection["issues"] = [
            {
                "operation": "observe_flows",
                "code": "timeout",
                "message": "Hubble observation timed out.",
                "status": None,
            }
        ]
    value["collection"]["hubbleFlowCollection"] = collection
    value["flows"] = flows


def relevant_flow(
    *,
    verdict: str = "DROPPED",
    policy_related: bool = True,
    timestamp: str = "2026-10-26T11:59:45Z",
) -> dict[str, Any]:
    return {
        "timestamp": timestamp,
        "verdict": verdict,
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
        "dropReason": "POLICY_DENIED" if policy_related else "CT_UNKNOWN",
        "policyRelated": policy_related,
    }


def test_successful_correlation_preserves_each_source_provenance() -> None:
    report = diagnose(fixture("service-hubble-policy-drop.json"))

    assert report.outcome is Outcome.FINDING
    assert any(
        "all Service-selected Pods Ready=False" in item
        for item in report.derived_findings
    )
    assert any("policy-related" in item for item in report.confirmed_causes)
    resources = {item.resource for item in report.observed_evidence}
    assert "Service/shop/checkout (uid=svc-1)" in resources
    assert "PodList/shop@201" in resources
    assert "HubbleFlowWindow/2026-10-26T11:59:00Z..2026-10-26T12:00:00Z" in resources


def test_ready_endpoint_and_relevant_drop_are_both_reported() -> None:
    report = diagnose(fixture("service-ready-endpoint-hubble-drop.json"))

    assert report.outcome is Outcome.NO_FINDING
    assert report.summary.endswith("correlated Hubble drops were observed")
    assert any("reports a ready endpoint" in item for item in report.derived_findings)
    assert any("matching dropped flows" in item for item in report.derived_findings)
    assert any("does not establish" in item for item in report.limitations)


@pytest.mark.parametrize(
    ("kubernetes_id", "hubble_id", "hubble_status"),
    [
        ("cluster-a", "cluster-b", "complete"),
        ("cluster-a", "cluster-a", "complete"),
        ("cluster-a", None, "complete"),
        (None, "cluster-b", "complete"),
        (None, None, "incomplete"),
    ],
    ids=["different", "same-unverified", "no-hubble-id", "no-kube-id", "incomplete"],
)
def test_live_hubble_observations_are_unattributed(
    kubernetes_id: str | None, hubble_id: str | None, hubble_status: str
) -> None:
    value = fixture("incident-explicit-policy-denial.json")
    value["collection"]["source"] = "kubernetes-api"
    add_flow_collection(value, value["flows"], status=hubble_status)
    # These are merely claims in the input, including when their values agree.
    if kubernetes_id is not None:
        value["collection"]["clusterId"] = kubernetes_id
    if hubble_id is not None:
        value["collection"]["hubbleFlowCollection"]["clusterId"] = hubble_id

    report = diagnose(value)
    payload = report_payload(report)

    assert payload["schemaVersion"] == "kubetrace.report/v2"
    assert report.outcome is Outcome.FINDING
    assert any("Ready=False" in item for item in report.confirmed_causes)
    assert any("does not allow" in item for item in report.derived_findings)
    assert not any("Hubble" in item for item in report.confirmed_causes)
    assert not any("Hubble" in item for item in report.derived_findings)
    assert not any("drops" in item for item in report.possible_causes)
    assert "correlated Hubble" not in report.summary
    observation = next(
        item for item in report.observed_evidence if item.source == "hubble"
    )
    assert "1 dropped" in observation.statement
    assert "1 marked policy-related" in observation.statement
    assert "checkout" not in observation.statement
    assert any("cluster provenance" in item for item in report.limitations)
    if hubble_status == "incomplete":
        assert any(issue.code == "timeout" for issue in report.collection_issues)


def test_empty_unverified_relay_window_says_nothing_about_service_traffic() -> None:
    value = fixture("service-ready-endpoint-hubble-drop.json")
    value["collection"]["source"] = "kubernetes-api"
    add_flow_collection(value, [])

    report = diagnose(value)

    assert report.outcome is Outcome.NO_FINDING
    assert not any("Hubble" in item for item in report.derived_findings)
    assert any(
        "cluster provenance is unverified" in item for item in report.limitations
    )


@pytest.mark.parametrize("hubble_status", ["complete", "incomplete"])
def test_partial_ready_endpoint_cannot_enrich_independent_drop(
    hubble_status: str,
) -> None:
    value = fixture("incident-explicit-policy-denial.json")
    value["collection"]["status"] = "incomplete"
    value["endpointSliceList"]["items"][0]["endpoints"][0]["conditions"]["ready"] = True
    # The complete Pod snapshot supports the flow match independently of slice IPs.
    flow = value["flows"][0]
    flow["destination"]["ip"] = None
    add_flow_collection(value, [flow], status=hubble_status)

    report = diagnose(value)

    assert report.outcome is Outcome.INCONCLUSIVE
    assert "collection status is incomplete" in report.limitations
    assert not any(
        "reports a ready endpoint" in item for item in report.derived_findings
    )
    assert any("matching dropped flows" in item for item in report.derived_findings)
    assert any(
        "all Service-selected Pods Ready=False" in item
        for item in report.derived_findings
    )
    if hubble_status == "incomplete":
        assert any(issue.code == "timeout" for issue in report.collection_issues)
        assert not any("Hubble explicitly" in item for item in report.confirmed_causes)


@pytest.mark.parametrize("slice_status", ["partial", "unknown", "conflicting"])
def test_inconclusive_endpoint_readiness_does_not_contradict_forwarded_flow(
    slice_status: str,
) -> None:
    value = fixture("incident-forwarded-with-unready-endpoints.json")
    endpoints = value["endpointSliceList"]["items"][0]["endpoints"]
    if slice_status == "partial":
        value["endpointSliceList"]["metadata"]["continue"] = "next"
        value["flows"][0]["destination"]["ip"] = None
    elif slice_status == "unknown":
        endpoints[0]["conditions"]["ready"] = None
    else:
        duplicate = deepcopy(endpoints[0])
        duplicate["conditions"]["ready"] = None
        endpoints.append(duplicate)

    report = diagnose(value)

    assert report.outcome is Outcome.INCONCLUSIVE
    assert any("matching forwarded flows" in item for item in report.derived_findings)
    assert not any("zero ready endpoints" in item for item in report.derived_findings)
    if slice_status == "conflicting":
        assert DiagnosticReason.EVIDENCE_CONFLICT in report.reasons
        assert any("Conflicting readiness" in item for item in report.limitations)
    else:
        assert DiagnosticReason.EVIDENCE_CONFLICT not in report.reasons


def test_partial_slices_without_independent_identity_do_not_correlate_flows() -> None:
    value = fixture("service-ready-endpoint-hubble-drop.json")
    value["collection"]["status"] = "incomplete"
    del value["collection"]["podListCollection"]
    del value["podList"]

    report = diagnose(value)

    assert report.outcome is Outcome.INCONCLUSIVE
    assert report.derived_findings == ()
    assert report.confirmed_causes == ()
    assert any("required for Hubble correlation" in item for item in report.limitations)


def test_incomplete_hubble_preserves_validated_endpoint_readiness() -> None:
    value = fixture("service-ready-endpoint-hubble-drop.json")
    add_flow_collection(value, value["flows"], status="incomplete")

    report = diagnose(value)

    assert report.outcome is Outcome.NO_FINDING
    assert any("reports a ready endpoint" in item for item in report.derived_findings)
    assert any("matching dropped flows" in item for item in report.derived_findings)
    assert any(issue.code == "timeout" for issue in report.collection_issues)
    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)


def test_endpoint_slice_ip_can_correlate_when_hubble_pod_name_is_missing() -> None:
    value = fixture("service-hubble-policy-drop.json")
    value["flows"][0]["destination"]["namespace"] = None
    value["flows"][0]["destination"]["pod"] = None

    report = diagnose(value)

    hubble = next(item for item in report.observed_evidence if item.source == "hubble")
    assert any("1 EndpointSlice-IP matches" in item for item in hubble.transformations)
    assert any("policy-related" in item for item in report.confirmed_causes)


@pytest.mark.parametrize("pod_index", ["selectorless", "empty", "missing", "partial"])
def test_matching_slice_pair_without_pod_index_remains_qualified(
    pod_index: str,
) -> None:
    value = fixture("service-hubble-policy-drop.json")
    if pod_index == "selectorless":
        del value["service"]["spec"]["selector"]
    elif pod_index == "empty":
        value["podList"]["items"] = []
    elif pod_index == "missing":
        del value["collection"]["podListCollection"]
        del value["podList"]
    else:
        value["collection"]["podListCollection"]["status"] = "incomplete"

    report = diagnose(value)

    assert report.outcome is Outcome.FINDING
    assert any("matching dropped flows" in item for item in report.derived_findings)
    assert not any("conflicting Pod-identity" in item for item in report.limitations)
    assert any("verify the Pod/IP pair" in item for item in report.limitations)
    assert not any("policy-related" in item for item in report.confirmed_causes)
    hubble = next(item for item in report.observed_evidence if item.source == "hubble")
    assert any(
        "0 Pod-identity matches and 1 EndpointSlice-IP matches" in item
        for item in hubble.transformations
    )


def test_partial_endpoint_collection_does_not_contradict_independent_pod_match() -> (
    None
):
    value = fixture("service-hubble-policy-drop.json")
    value["endpointSliceList"]["metadata"]["continue"] = "next"

    report = diagnose(value)

    assert report.outcome is Outcome.INCONCLUSIVE
    assert any("matching dropped flows" in item for item in report.derived_findings)
    assert not any("conflicting Pod-identity" in item for item in report.limitations)
    assert any("verify the Pod/IP pair" in item for item in report.limitations)
    assert not any("policy-related" in item for item in report.confirmed_causes)


def test_slice_reference_does_not_override_disagreement_with_populated_pod_index() -> (
    None
):
    value = fixture("service-hubble-policy-drop.json")
    value["podList"]["items"][0]["metadata"]["name"] = "different-selected-pod"

    report = diagnose(value)

    assert any("conflicting Pod-identity" in item for item in report.limitations)
    assert not any("matching dropped flows" in item for item in report.derived_findings)
    assert not any("policy-related" in item for item in report.confirmed_causes)


@pytest.mark.parametrize("change", ["wrong-ip", "wrong-pod", "no-reference", "partial"])
def test_selectorless_slice_association_requires_supporting_evidence(
    change: str,
) -> None:
    value = fixture("service-hubble-policy-drop.json")
    del value["service"]["spec"]["selector"]
    endpoint = value["endpointSliceList"]["items"][0]["endpoints"][0]
    if change == "wrong-ip":
        value["flows"][0]["destination"]["ip"] = "10.244.0.11"
    elif change == "wrong-pod":
        endpoint["targetRef"]["name"] = "different-pod"
    elif change == "no-reference":
        del endpoint["targetRef"]
    else:
        value["endpointSliceList"]["metadata"]["continue"] = "next"

    report = diagnose(value)

    assert not any("policy-related" in item for item in report.confirmed_causes)
    assert any(
        "matching dropped flows" in item for item in report.derived_findings
    ) == (change == "no-reference")
    if change == "wrong-pod":
        assert any("conflicting Pod-identity" in item for item in report.limitations)
    if change == "no-reference":
        assert any("verify the Pod/IP pair" in item for item in report.limitations)
    if change == "partial":
        assert report.outcome is Outcome.INCONCLUSIVE
        assert any(
            "required for Hubble correlation" in item for item in report.limitations
        )


def test_conflicting_pod_identity_and_endpoint_ip_are_not_correlated() -> None:
    value = fixture("service-hubble-policy-drop.json")
    value["flows"][0]["destination"]["namespace"] = "other"

    report = diagnose(value)

    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)
    assert any("conflicting Pod-identity" in item for item in report.limitations)


def test_crossed_pair_is_rejected_even_when_both_backends_match_service() -> None:
    value = fixture("service-hubble-policy-drop.json")
    pods = value["podList"]["items"]
    second_pod = deepcopy(pods[0])
    second_pod["metadata"].update(name="checkout-2", uid="pod-2")
    pods.append(second_pod)
    endpoints = value["endpointSliceList"]["items"][0]["endpoints"]
    endpoints.append(
        {
            "addresses": ["10.244.0.11"],
            "conditions": {"ready": False},
            "targetRef": {"kind": "Pod", "namespace": "shop", "name": "checkout-2"},
        }
    )
    value["flows"][0]["destination"]["ip"] = "10.244.0.11"

    report = diagnose(value)
    assert not any("policy-related" in item for item in report.confirmed_causes)
    assert any("conflicting Pod-identity" in item for item in report.limitations)


def test_legacy_endpoint_without_target_reference_qualifies_policy_drop() -> None:
    value = fixture("service-hubble-policy-drop.json")
    del value["endpointSliceList"]["items"][0]["endpoints"][0]["targetRef"]

    report = diagnose(value)
    assert any("matching dropped flows" in item for item in report.derived_findings)
    assert not any("policy-related" in item for item in report.confirmed_causes)
    assert any("verify the Pod/IP pair" in item for item in report.limitations)


def test_duplicate_address_with_different_pod_references_is_ambiguous() -> None:
    value = fixture("service-hubble-policy-drop.json")
    endpoints = value["endpointSliceList"]["items"][0]["endpoints"]
    duplicate = deepcopy(endpoints[0])
    duplicate["targetRef"]["name"] = "checkout-2"
    endpoints.append(duplicate)

    report = diagnose(value)
    assert not any("policy-related" in item for item in report.confirmed_causes)
    assert any("conflicting Pod-identity" in item for item in report.limitations)


def test_namespace_and_selector_mismatch_do_not_correlate_flow() -> None:
    value = fixture("service-hubble-policy-drop.json")
    value["podList"]["items"][0]["metadata"]["labels"]["app"] = "other"
    value["flows"][0]["destination"].update(
        {"namespace": "other", "pod": "checkout-abc12", "ip": "10.244.9.9"}
    )

    report = diagnose(value)

    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)
    assert any("did not match" in item for item in report.limitations)


def test_network_policy_restriction_without_flow_drop_remains_possible() -> None:
    value = fixture("service-networkpolicy-ingress-default-deny.json")
    add_flow_collection(value, [])

    report = diagnose(value)

    assert any(
        "did not establish a corresponding policy drop" in item
        for item in report.possible_causes
    )
    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)


def test_explicit_policy_drop_and_policy_spec_are_correlated_but_not_conflated() -> (
    None
):
    value = fixture("service-networkpolicy-ingress-default-deny.json")
    add_flow_collection(value, [relevant_flow()])

    report = diagnose(value)

    assert any(
        "independently reports explicit policy-denial" in item
        for item in report.derived_findings
    )
    assert any("does not identify which policy" in item for item in report.limitations)


def test_policy_allow_and_explicit_hubble_denial_are_reported_as_disagreement() -> None:
    value = fixture("service-networkpolicy-ingress-default-deny.json")
    value["networkPolicyList"]["items"][0]["spec"]["ingress"] = [
        {"from": [], "ports": []}
    ]
    add_flow_collection(value, [relevant_flow()])

    report = diagnose(value)

    assert any(
        "allows the described traffic" in item and "Hubble reports" in item
        for item in report.derived_findings
    )
    assert any("another policy source" in item for item in report.limitations)


def test_forwarded_flow_does_not_erase_no_ready_endpoint_finding() -> None:
    value = fixture("service-hubble-policy-drop.json")
    value["flows"][0].update(
        {"verdict": "FORWARDED", "dropReason": None, "policyRelated": False}
    )

    report = diagnose(value)

    assert report.outcome is Outcome.FINDING
    assert any("forwarded traffic" in item for item in report.derived_findings)
    assert any("different packets or moments" in item for item in report.limitations)
    assert any("application-level success" in item for item in report.limitations)


def test_ready_endpoint_and_all_matching_pods_unready_are_qualified() -> None:
    value = fixture("service-matching-pods-not-ready.json")
    value["endpointSliceList"]["items"][0]["endpoints"][0]["conditions"]["ready"] = True

    report = diagnose(value)

    assert report.outcome is Outcome.NO_FINDING
    assert any("while PodList" in item for item in report.derived_findings)
    assert any("reads are not atomic" in item for item in report.limitations)


@pytest.mark.parametrize(
    ("publish", "pod_ready", "endpoint_ready", "expected", "conflict"),
    [
        (True, False, True, Outcome.NO_FINDING, False),
        (False, False, True, Outcome.NO_FINDING, True),
        (None, False, True, Outcome.NO_FINDING, True),
        (True, True, True, Outcome.NO_FINDING, False),
        (True, False, False, Outcome.FINDING, False),
        (True, False, None, Outcome.INCONCLUSIVE, False),
    ],
)
def test_publish_not_ready_respects_independent_readiness(
    publish: bool | None,
    pod_ready: bool,
    endpoint_ready: bool | None,
    expected: Outcome,
    conflict: bool,
) -> None:
    value = fixture("service-ready-endpoint-hubble-drop.json")
    if publish is not None:
        value["service"]["spec"]["publishNotReadyAddresses"] = publish
    value["podList"]["items"][0]["status"]["ready"] = pod_ready
    value["endpointSliceList"]["items"][0]["endpoints"][0]["conditions"]["ready"] = (
        endpoint_ready
    )

    report = diagnose(value)
    payload = report_payload(report)

    assert report.outcome is expected
    assert (DiagnosticReason.EVIDENCE_CONFLICT in report.reasons) is conflict
    assert any("matching dropped flows" in item for item in report.derived_findings)
    assert any(
        "reports a ready endpoint" in item and "Hubble" in item
        for item in report.derived_findings
    ) == (expected is Outcome.NO_FINDING)
    assert payload["schemaVersion"] == "kubetrace.report/v2"
    assert set(payload["service"]) == {"namespace", "name", "uid"}
    if publish and expected is Outcome.NO_FINDING:
        assert report.service is not None and report.service.publish_not_ready_addresses
        assert any(
            "publishNotReadyAddresses=true" in item.statement
            for item in report.observed_evidence
        )
        assert any(
            "Pod readiness or application-level success" in item
            for item in report.limitations
        )
        assert any(
            item.resource.startswith("PodList/") and "Ready=False" in item.statement
            for item in report.observed_evidence
        ) == (not pod_ready)
        assert not any(
            "Compare the conflicting source" in step
            for step in report.investigation_guidance
        )


@pytest.mark.parametrize("incomplete", ["endpoints", "pods"])
def test_publish_not_ready_does_not_compensate_for_incomplete_collection(
    incomplete: str,
) -> None:
    value = fixture("service-ready-endpoint-hubble-drop.json")
    value["service"]["spec"]["publishNotReadyAddresses"] = True
    value["podList"]["items"][0]["status"]["ready"] = False
    if incomplete == "endpoints":
        value["endpointSliceList"]["metadata"]["continue"] = "next"
    else:
        value["collection"]["podListCollection"]["status"] = "incomplete"

    report = diagnose(value)

    assert report.outcome is (
        Outcome.INCONCLUSIVE if incomplete == "endpoints" else Outcome.NO_FINDING
    )
    assert DiagnosticReason.EVIDENCE_CONFLICT not in report.reasons
    assert not any("while PodList" in item for item in report.derived_findings)
    assert any(
        "reports a ready endpoint" in item for item in report.derived_findings
    ) == (incomplete == "pods")


def test_incomplete_hubble_collection_cannot_confirm_policy_drop() -> None:
    value = fixture("service-hubble-policy-drop.json")
    add_flow_collection(value, value["flows"], status="incomplete")

    report = diagnose(value)

    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)
    assert any(issue.code == "timeout" for issue in report.collection_issues)
    assert any("collection status is incomplete" in item for item in report.limitations)


def test_missing_service_endpoint_identifiers_are_insufficient() -> None:
    value = fixture("service-hubble-policy-drop.json")
    value["flows"][0]["destination"] = {
        "namespace": None,
        "pod": None,
        "identity": 3,
        "ip": None,
    }

    report = diagnose(value)

    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)
    assert any("did not match" in item for item in report.limitations)


def test_out_of_window_flow_is_excluded_as_stale() -> None:
    value = fixture("service-hubble-policy-drop.json")
    value["flows"][0]["timestamp"] = "2026-10-26T11:58:59Z"

    report = diagnose(value)

    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)
    assert any(
        "outside the declared Hubble window" in item for item in report.limitations
    )


def test_fractional_timestamp_after_window_is_excluded() -> None:
    value = fixture("service-hubble-policy-drop.json")
    value["flows"][0]["timestamp"] = "2026-10-26T12:00:00.500000Z"

    report = diagnose(value)

    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)
    assert any(
        "outside the declared Hubble window" in item for item in report.limitations
    )


def test_non_overlapping_flow_window_is_not_correlated() -> None:
    value = fixture("service-hubble-policy-drop.json")
    value["collection"]["hubbleFlowCollection"]["window"] = {
        "start": "2026-10-26T10:59:00Z",
        "end": "2026-10-26T11:00:00Z",
    }
    value["flows"][0]["timestamp"] = "2026-10-26T10:59:45Z"

    report = diagnose(value)

    assert not any("Hubble explicitly" in item for item in report.confirmed_causes)
    assert any("does not overlap" in item for item in report.derived_findings)
    assert any("stale" in item for item in report.limitations)


def test_exact_duplicate_flow_does_not_change_report() -> None:
    value = fixture("service-hubble-policy-drop.json")
    duplicate = deepcopy(value)
    duplicate["flows"].append(deepcopy(duplicate["flows"][0]))

    assert report_payload(diagnose(value)) == report_payload(diagnose(duplicate))


def test_report_schema_remains_v2() -> None:
    payload = report_payload(diagnose(fixture("service-hubble-policy-drop.json")))

    assert payload["schemaVersion"] == "kubetrace.report/v2"
