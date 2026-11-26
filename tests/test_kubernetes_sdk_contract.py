"""Offline contracts for the generated Kubernetes client and live collector."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import pytest

from kubetrace.engine import evaluate_service_no_ready_endpoints, normalize
from kubetrace.kubernetes_collector import KubernetesCollector
from kubetrace.models import DiagnosticReason
from kubetrace.reporting import report_payload

sdk = pytest.importorskip("kubernetes.client", reason="requires the Kubernetes extra")

SERVICE = "/api/v1/namespaces/shop/services/checkout"
SLICES = "/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices"
PODS = "/api/v1/namespaces/shop/pods"
POLICIES = "/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies"
HOST = "https://kubetrace-test.invalid"


def collect_from_http(
    monkeypatch: pytest.MonkeyPatch,
    responses: list[tuple[str, int, dict[str, Any]]],
) -> tuple[Mapping[str, Any], list[dict[str, Any]], list[Any]]:
    from urllib3.response import HTTPResponse

    remaining = iter(responses)
    queries: list[dict[str, Any]] = []
    decoded: list[Any] = []
    configuration = sdk.Configuration()
    configuration.host = HOST
    with sdk.ApiClient(configuration=configuration) as api:
        deserialize = api.deserialize

        def record_decode(response: Any, response_type: str) -> Any:
            model = deserialize(response, response_type)
            decoded.append(model)
            return model

        def request(method: str, url: str, **options: Any) -> HTTPResponse:
            expected_path, status, body = next(remaining)
            assert method == "GET"
            assert url == HOST + expected_path
            queries.append(dict(options.get("fields") or ()))
            return HTTPResponse(
                body=json.dumps(body).encode("utf-8"),
                status=status,
                reason="Forbidden" if status == 403 else "OK",
                headers={"Content-Type": "application/json"},
            )

        monkeypatch.setattr(api, "deserialize", record_decode)
        monkeypatch.setattr(api.rest_client.pool_manager, "request", request)
        collector = KubernetesCollector(
            core_api=sdk.CoreV1Api(api),
            discovery_api=sdk.DiscoveryV1Api(api),
            networking_api=sdk.NetworkingV1Api(api),
            namespace="shop",
            service_name="checkout",
            clock=lambda: datetime(2026, 10, 26, 12, tzinfo=UTC),
            page_size=1,
            monotonic_clock=lambda: 0.0,
        )
        evidence = collector.collect()
        assert len(queries) == len(responses)
        return evidence, queries, decoded


def service() -> dict[str, Any]:
    return {
        "kind": "Service",
        "apiVersion": "v1",
        "metadata": {"name": "checkout", "namespace": "shop", "uid": "service-1"},
        "spec": {
            "type": "ClusterIP",
            "selector": {"app": "checkout"},
            "ports": [{"port": 443, "targetPort": 8443}],
        },
    }


def page(
    kind: str,
    version: str,
    resource_version: str,
    items: list[dict[str, Any]],
    *,
    continuation: str | None = None,
) -> dict[str, Any]:
    metadata = {"resourceVersion": resource_version}
    if continuation is not None:
        metadata["continue"] = continuation
    return {"kind": kind, "apiVersion": version, "metadata": metadata, "items": items}


@pytest.mark.parametrize("with_item_types", [True, False], ids=["explicit", "omitted"])
@pytest.mark.parametrize("publish", [False, True], ids=["default", "publish-unready"])
def test_sdk_models_project_paginated_resources(
    monkeypatch: pytest.MonkeyPatch, with_item_types: bool, publish: bool
) -> None:
    def typed(kind: str, version: str, **fields: Any) -> dict[str, Any]:
        if with_item_types:
            fields.update(kind=kind, apiVersion=version)
        return fields

    slice_item = typed(
        "EndpointSlice",
        "discovery.k8s.io/v1",
        metadata={
            "name": "checkout-a",
            "namespace": "shop",
            "labels": {"kubernetes.io/service-name": "checkout"},
        },
        addressType="IPv4",
        endpoints=[
            {
                "addresses": ["192.0.2.80"],
                "conditions": {"ready": publish},
                "targetRef": {
                    "kind": "Pod",
                    "name": "checkout-abc",
                    "namespace": "shop",
                    "uid": "pod-1",
                },
            }
        ],
    )
    pod_item = typed(
        "Pod",
        "v1",
        metadata={
            "name": "checkout-abc",
            "namespace": "shop",
            "uid": "pod-1",
            "labels": {"app": "checkout", "tier": "frontend", "ignore": "drop-me"},
        },
        spec={"containers": [{"name": "web", "image": "example.invalid/web"}]},
        status={"conditions": [{"type": "Ready", "status": "False"}]},
    )
    policy_item = typed(
        "NetworkPolicy",
        "networking.k8s.io/v1",
        metadata={"name": "checkout", "namespace": "shop", "uid": "policy-1"},
        spec={
            "podSelector": {"matchLabels": {"tier": "frontend"}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {
                    "from": [{"namespaceSelector": {"matchLabels": {"team": "shop"}}}],
                    "ports": [{"port": 8443, "endPort": 8450}],
                }
            ],
            "egress": [
                {
                    "to": [
                        {
                            "ipBlock": {
                                "cidr": "198.51.100.0/24",
                                "except": ["198.51.100.128/25"],
                            }
                        }
                    ],
                    "ports": [{"protocol": "UDP", "port": 53}],
                }
            ],
        },
    )
    slice_kind = ("EndpointSliceList", "discovery.k8s.io/v1")
    service_body = service()
    if publish:
        service_body["spec"]["publishNotReadyAddresses"] = True
    evidence, queries, models = collect_from_http(
        monkeypatch,
        [
            (SERVICE, 200, service_body),
            (
                SLICES,
                200,
                page(*slice_kind, "120", [slice_item], continuation="next+/="),
            ),
            (SLICES, 200, page(*slice_kind, "120", [])),
            (
                POLICIES,
                200,
                page("NetworkPolicyList", "networking.k8s.io/v1", "121", [policy_item]),
            ),
            (PODS, 200, page("PodList", "v1", "122", [pod_item])),
        ],
    )

    service_model, first, last, policies, pods = models
    assert isinstance(service_model, sdk.V1Service)
    assert (service_model.kind, service_model.api_version) == ("Service", "v1")
    assert service_model.spec.publish_not_ready_addresses is (True if publish else None)
    assert evidence["service"]["spec"].get("publishNotReadyAddresses") is (
        True if publish else None
    )
    assert isinstance(first, sdk.V1EndpointSliceList)
    assert (first.kind, first.api_version) == slice_kind
    assert first.metadata.resource_version == "120"
    assert first.metadata._continue == "next+/="
    assert last.items == [] and last.metadata._continue is None
    for model, model_type, fixture_item in [
        (first.items[0], sdk.V1EndpointSlice, slice_item),
        (policies.items[0], sdk.V1NetworkPolicy, policy_item),
        (pods.items[0], sdk.V1Pod, pod_item),
    ]:
        assert isinstance(model, model_type)
        assert (model.kind, model.api_version) == (
            fixture_item.get("kind"),
            fixture_item.get("apiVersion"),
        )
        assert model.metadata.namespace == "shop"

    assert queries[1] == {
        "labelSelector": "kubernetes.io/service-name=checkout",
        "limit": 1,
    }
    assert queries[2] == {**queries[1], "continue": "next+/="}
    assert evidence["service"]["spec"]["selector"] == {"app": "checkout"}
    assert evidence["endpointSliceList"]["metadata"] == {
        "resourceVersion": "120",
        "continue": "",
    }
    endpoint = evidence["endpointSliceList"]["items"][0]["endpoints"][0]
    assert endpoint == {
        "addresses": ["192.0.2.80"],
        "conditions": {"ready": publish},
        "targetRef": {"kind": "Pod", "namespace": "shop", "name": "checkout-abc"},
    }
    assert evidence["podList"]["metadata"]["resourceVersion"] == "122"
    pod = evidence["podList"]["items"][0]
    assert pod["metadata"]["labels"] == {"app": "checkout", "tier": "frontend"}
    assert pod["status"] == {"ready": False}
    assert evidence["networkPolicyList"]["metadata"]["resourceVersion"] == "121"
    policy = evidence["networkPolicyList"]["items"][0]["spec"]
    assert policy["podSelector"]["matchLabels"] == {"tier": "frontend"}
    assert policy["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"] == {
        "team": "shop"
    }
    assert policy["ingress"][0]["ports"] == [
        {"protocol": "TCP", "port": 8443, "endPort": 8450}
    ]
    assert policy["egress"][0]["to"][0]["ipBlock"] == {
        "cidr": "198.51.100.0/24",
        "except": ["198.51.100.128/25"],
    }
    assert policy["egress"][0]["ports"] == [{"protocol": "UDP", "port": 53}]
    normalized = normalize(evidence)
    assert normalized.service is not None
    assert normalized.service.publish_not_ready_addresses is publish
    diagnostic = evaluate_service_no_ready_endpoints(normalized)
    report = report_payload(diagnostic)
    assert report["schemaVersion"] == "kubetrace.report/v2"
    if publish:
        assert report["outcome"] == "no_finding"
        assert DiagnosticReason.EVIDENCE_CONFLICT not in diagnostic.reasons
        assert any(
            "publishNotReadyAddresses=true" in item for item in report["limitations"]
        )
        assert any("while PodList" in item for item in report["derivedFindings"])
    else:
        assert report["outcome"] == "finding"
        assert any("Ready=False" in cause for cause in report["confirmedCauses"])


def test_empty_lists_decode_and_remain_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evidence, _, _ = collect_from_http(
        monkeypatch,
        [
            (SERVICE, 200, service()),
            (SLICES, 200, page("EndpointSliceList", "discovery.k8s.io/v1", "120", [])),
            (
                POLICIES,
                200,
                page("NetworkPolicyList", "networking.k8s.io/v1", "121", []),
            ),
            (PODS, 200, page("PodList", "v1", "122", [])),
        ],
    )
    for key in ("endpointSliceList", "podList", "networkPolicyList"):
        assert evidence[key]["items"] == []
        assert evidence[key]["metadata"]["continue"] == ""
    report = report_payload(evaluate_service_no_ready_endpoints(normalize(evidence)))
    assert report["outcome"] == "finding"
    assert report["collectionIssues"] == []
    assert report["confirmedCauses"] == []


@pytest.mark.parametrize("wrong_type", [{"kind": "Pod"}, {"apiVersion": "v1"}])
def test_list_item_with_conflicting_type_is_rejected(
    monkeypatch: pytest.MonkeyPatch, wrong_type: dict[str, str]
) -> None:
    item = {
        **wrong_type,
        "metadata": {
            "name": "checkout-a",
            "namespace": "shop",
            "labels": {"kubernetes.io/service-name": "checkout"},
        },
        "addressType": "IPv4",
        "endpoints": [],
    }
    evidence, _, _ = collect_from_http(
        monkeypatch,
        [
            (SERVICE, 200, service()),
            (
                SLICES,
                200,
                page("EndpointSliceList", "discovery.k8s.io/v1", "120", [item]),
            ),
        ],
    )
    report = report_payload(evaluate_service_no_ready_endpoints(normalize(evidence)))
    assert report["outcome"] == "inconclusive"
    assert [issue["code"] for issue in report["collectionIssues"]] == [
        "invalid_response"
    ]


def test_sdk_forbidden_response_is_sanitized(monkeypatch: pytest.MonkeyPatch) -> None:
    evidence, _, _ = collect_from_http(
        monkeypatch,
        [
            (SERVICE, 200, service()),
            (
                SLICES,
                403,
                {
                    "kind": "Status",
                    "apiVersion": "v1",
                    "status": "Failure",
                    "reason": "Forbidden",
                    "message": "synthetic confidential server detail",
                    "code": 403,
                },
            ),
        ],
    )
    report = report_payload(evaluate_service_no_ready_endpoints(normalize(evidence)))
    assert report["outcome"] == "inconclusive"
    assert [
        (issue["code"], issue["status"]) for issue in report["collectionIssues"]
    ] == [("forbidden", 403)]
    assert "synthetic confidential server detail" not in json.dumps(report)
