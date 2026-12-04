
from collections import Counter


SEVERITY_LEVELS = [
    "Critical",
    "High",
    "Medium",
    "Low",
    "Info"
]


def generate_security_summary(findings, pages, endpoints, forms):

    severity_counts = Counter()
    category_counts = Counter()
    confidence_counts = Counter()

    for item in findings:
        severity = str(
            item.get("severity", "Info")
        ).title()

        category = str(
            item.get("category", "Uncategorized")
        )

        confidence = str(
            item.get("confidence", "Low")
        ).title()

        if severity not in SEVERITY_LEVELS:
            severity = "Info"

        severity_counts[severity] += 1
        category_counts[category] += 1
        confidence_counts[confidence] += 1

    return {
        "total_findings": len(findings),

        "severity_counts": {
            level: severity_counts.get(level, 0)
            for level in SEVERITY_LEVELS
        },

        "category_counts": dict(
            sorted(category_counts.items())
        ),

        "confidence_counts": {
            "High": confidence_counts.get("High", 0),
            "Medium": confidence_counts.get("Medium", 0),
            "Low": confidence_counts.get("Low", 0)
        },

        "total_pages_scanned": len(pages),
        "total_endpoints_discovered": len(endpoints),
        "total_forms_discovered": len(forms)
    }
