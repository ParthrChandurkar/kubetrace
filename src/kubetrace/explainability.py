"""Deterministic report explanations and evidence-conditional guidance."""

from __future__ import annotations

from dataclasses import replace

from kubetrace.models import (
    DiagnosticExplanation,
    DiagnosticReason,
    DiagnosticReport,
    EvidenceBundle,
    Outcome,
)

_MISSING_MARKERS = (
    "cannot",
    "conflicting",
    "does not overlap",
    "incomplete",
    "is missing",
    "not collected",
    "required",
    "stale",
    "unknown",
    "unresolved",
    "unavailable",
)


def _unique(values: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(value for value in values if value))


def _established(report: DiagnosticReport) -> tuple[str, ...]:
    established: list[str] = []
    if report.outcome is Outcome.FINDING:
        established.append(
            "Complete EndpointSlice evidence establishes that the Service has zero "
            "explicitly ready logical endpoints."
        )
    elif report.outcome is Outcome.NO_FINDING:
        established.append(
            "At least one associated logical endpoint is explicitly ready, so the "
            "no-ready-endpoints rule does not produce a finding."
        )
    elif report.outcome is Outcome.NOT_APPLICABLE:
        established.append(
            "The endpoint-readiness rule does not apply to this ExternalName Service."
        )
    established.extend(report.confirmed_causes)
    return _unique(established)


def _missing_evidence(report: DiagnosticReport) -> tuple[str, ...]:
    missing = [
        limitation
        for limitation in report.limitations
        if any(marker in limitation.lower() for marker in _MISSING_MARKERS)
    ]
    missing.extend(
        f"{issue.operation}: {issue.message}" for issue in report.collection_issues
    )
    return _unique(missing)


def _does_not_establish(report: DiagnosticReport) -> tuple[str, ...]:
    limits = list(report.limitations)
    if report.possible_causes:
        limits.append(
            "Possible causes are hypotheses supported or suggested by the available "
            "evidence; they are not confirmed causes."
        )
    if len({item.source for item in report.observed_evidence}) > 1:
        limits.append(
            "Agreement or timing correlation between evidence sources does not by "
            "itself establish causation."
        )
    if report.outcome is Outcome.INCONCLUSIVE:
        limits.append(
            "The available evidence does not establish whether the Service has a "
            "ready endpoint."
        )
    return _unique(limits)


def _guidance(report: DiagnosticReport, evidence: EvidenceBundle) -> tuple[str, ...]:
    collection: list[str] = []
    verification: list[str] = []
    observed: list[str] = []
    possible: list[str] = []
    fallback: list[str] = []
    service = evidence.service
    identity = (
        service.identity
        if service is not None
        else f"{evidence.scope.namespace}/{evidence.scope.service_name}"
    )
    reasons = report.reasons

    if service is None:
        if any(
            issue.code in {"forbidden", "unauthorized"}
            for issue in report.collection_issues
        ):
            collection.append(
                "Verify that the active Kubernetes identity can get the target "
                "Service and list the required namespace-scoped resources."
            )
        else:
            collection.append(
                "Verify Kubernetes client configuration, authentication, and API "
                f"connectivity, then recollect Service {identity}."
            )
    elif report.outcome is Outcome.NOT_APPLICABLE:
        observed.append(
            f"Investigate DNS resolution and destination reachability for "
            f"ExternalName Service {identity}; EndpointSlice readiness is not used."
        )
    elif report.outcome is Outcome.FINDING:
        if service.selector is None:
            fallback.append(
                f"Inspect the manually managed EndpointSlices for selectorless "
                f"Service {identity}, including addresses and readiness conditions."
            )
        else:
            fallback.append(
                f"Inspect Pods selected by Service {identity} and compare their "
                "labels and Ready conditions with the associated EndpointSlices."
            )
    elif report.outcome is Outcome.NO_FINDING:
        if service.publish_not_ready_addresses:
            fallback.append(
                f"Check backend readiness independently for Service {identity}. "
                "Published EndpointSlice readiness alone cannot establish it."
            )
        else:
            fallback.append(
                "No endpoint-readiness correction is indicated for "
                f"Service {identity}; continue with the other reported network "
                "evidence."
            )
    elif report.outcome is Outcome.INCONCLUSIVE:
        collection.append(
            f"Resolve the reported missing or inconsistent evidence and recollect "
            f"Service {identity} before drawing an endpoint-readiness conclusion."
        )

    if DiagnosticReason.SELECTOR_MATCHES_NO_PODS in reasons:
        observed.append(
            f"Compare the selector on Service {identity} with labels on the intended "
            "Pods and correct only the owning configuration after verification."
        )
    elif DiagnosticReason.NO_PODS_OBSERVED in reasons:
        observed.append(
            f"Inspect the workload controllers expected to create Pods in namespace "
            f"{evidence.scope.namespace}."
        )
    if DiagnosticReason.MATCHING_PODS_UNREADY in reasons:
        observed.append(
            "Inspect the matching Pods' Ready conditions, readiness probes, events, "
            "and container status to determine why readiness is failing."
        )

    if DiagnosticReason.POLICY_MAY_RESTRICT in reasons:
        direction = (
            evidence.traffic.direction if evidence.traffic is not None else "relevant"
        )
        possible.append(
            f"Inspect the applicable NetworkPolicy {direction} selectors, peers, "
            "protocols, and ports for the Service-selected Pods."
        )

    pod_incomplete = DiagnosticReason.POD_COLLECTION_INCOMPLETE in reasons
    policy_incomplete = DiagnosticReason.POLICY_COLLECTION_INCOMPLETE in reasons
    if pod_incomplete and policy_incomplete:
        collection.append(
            "Resolve the reported Pod and NetworkPolicy list access, pagination, "
            "or consistency issues and repeat both bounded collections."
        )
    elif pod_incomplete:
        collection.append(
            "Resolve the reported Pod list access, pagination, or consistency "
            "issue and repeat the bounded Pod collection."
        )

    elif policy_incomplete:
        collection.append(
            "Resolve the reported NetworkPolicy list access, pagination, or "
            "consistency issue and repeat the bounded policy collection."
        )

    if DiagnosticReason.HUBBLE_POLICY_DROP in reasons:
        observed.insert(
            0,
            "Inspect the correlated Hubble drop reason, direction, identities, and "
            "ports, then verify the Cilium policy enforcement state for that path.",
        )
    elif DiagnosticReason.HUBBLE_DROP in reasons:
        observed.append(
            "Inspect the correlated Hubble drop reasons and flow identities; do not "
            "attribute generic drops to policy without explicit denial metadata."
        )

    if DiagnosticReason.HUBBLE_COLLECTION_INCOMPLETE in reasons:
        collection.append(
            "Verify Hubble CLI or Relay availability and repeat the bounded flow "
            "collection after resolving its reported completeness issues."
        )

    if DiagnosticReason.EVIDENCE_CONFLICT in reasons:
        verification.append(
            "Compare the conflicting source resource versions and timestamps, then "
            "recollect the sources in a tighter window before choosing a cause."
        )
    if DiagnosticReason.HUBBLE_CLUSTER_UNVERIFIED in reasons:
        verification.append(
            "Inspect Hubble observations separately and verify the relay's cluster "
            "association before using them to explain the Kubernetes finding."
        )
    if DiagnosticReason.HUBBLE_ASSOCIATION_UNCERTAIN in reasons:
        verification.append(
            "Verify Hubble endpoint identities against the Pod references and IPs "
            "in the associated EndpointSlices before attributing drops to policy."
        )
    return _unique([*collection, *verification, *observed, *possible, *fallback])


def explain_report(
    report: DiagnosticReport, evidence: EvidenceBundle
) -> DiagnosticReport:
    """Attach a deterministic evidence chain and bounded next steps."""

    reasoning = report.derived_findings
    if not reasoning and report.outcome is Outcome.INCONCLUSIVE:
        reasoning = (
            "Validation and completeness checks prevented the rule from reaching a "
            "definitive outcome.",
        )
    explanation = DiagnosticExplanation(
        reasoning=reasoning,
        establishes=_established(report),
        does_not_establish=_does_not_establish(report),
        missing_evidence=_missing_evidence(report),
    )
    return replace(
        report,
        explanation=explanation,
        investigation_guidance=_guidance(report, evidence),
    )
