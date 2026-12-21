"""Deterministic, testable context-aware risk policy."""


_SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_CRITICALITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def calculate_cvss_severity(score: float) -> str:
    if score == 0:
        return "none"
    if score <= 3.9:
        return "low"
    if score <= 6.9:
        return "medium"
    if score <= 8.9:
        return "high"
    return "critical"


def criticality_value(criticality: str) -> int:
    return _CRITICALITY_ORDER.get((criticality or "medium").lower(), 2)


def determine_risk(
    cvss_score: float,
    asset_criticality: str,
    internet_exposed: bool,
    exploit_available: bool,
    attack_path_detected: bool,
    downstream_critical_asset: bool,
) -> tuple[str, list[str]]:
    """Apply the documented first-match policy and return its rationale.

    A path to a critical asset is retained as an adverse signal for every
    severity band, so adding this signal cannot reduce the assigned level.
    """
    severity = calculate_cvss_severity(cvss_score)
    asset_value = criticality_value(asset_criticality)

    critical_context = exploit_available or internet_exposed or downstream_critical_asset
    medium_context = (
        internet_exposed
        or exploit_available
        or attack_path_detected
        or downstream_critical_asset
        or asset_value >= 3
    )

    if severity == "critical" and critical_context:
        risk_level = "critical"
        trigger_signals = []
        if internet_exposed:
            trigger_signals.append("Internet-exposed asset")
        if exploit_available:
            trigger_signals.append("Exploit availability reported")
        if downstream_critical_asset:
            trigger_signals.append("Modeled path can reach a critical asset")
        reasons = ["Critical CVSS severity", *trigger_signals]
    elif severity == "critical" or (severity == "high" and critical_context):
        risk_level = "high"
        trigger_signals = []
        if severity == "high":
            if internet_exposed:
                trigger_signals.append("Internet-exposed asset")
            if exploit_available:
                trigger_signals.append("Exploit availability reported")
            if downstream_critical_asset:
                trigger_signals.append("Modeled path can reach a critical asset")
        reasons = [f"{severity.title()} CVSS severity", *trigger_signals]
    elif severity in {"medium", "high"} and medium_context:
        risk_level = "medium"
        reasons = [f"{severity.title()} CVSS severity"]
        if internet_exposed:
            reasons.append("Internet-exposed asset")
        if exploit_available:
            reasons.append("Exploit availability reported")
        if attack_path_detected:
            reasons.append("Successful modeled simulation reaches the affected asset")
        if downstream_critical_asset:
            reasons.append("Modeled path can reach a critical asset")
        if asset_value >= 4:
            reasons.append("Affected asset has critical business importance")
        elif asset_value == 3:
            reasons.append("Affected asset has high business importance")
    elif severity == "low" and medium_context:
        risk_level = "medium"
        reasons = ["Low CVSS severity"]
        if internet_exposed:
            reasons.append("Internet-exposed asset")
        if exploit_available:
            reasons.append("Exploit availability reported")
        if attack_path_detected:
            reasons.append("Successful modeled simulation reaches the affected asset")
        if downstream_critical_asset:
            reasons.append("Modeled path can reach a critical asset")
        if asset_value >= 4:
            reasons.append("Affected asset has critical business importance")
        elif asset_value == 3:
            reasons.append("Affected asset has high business importance")
    else:
        risk_level = "low"
        reasons = []
        if severity != "none":
            reasons.append(f"{severity.title()} CVSS severity")
        reasons.append("No qualifying contextual trigger; assigned low by policy")

    return risk_level, reasons


def severity_order(level: str) -> int:
    """Return the ordinal position used only for monotonicity checks."""
    return _SEVERITY_ORDER.get(level, -1)
