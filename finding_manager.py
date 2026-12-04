from remediation import get_remediation
from collections import defaultdict

RISK_POINTS = {
    "Critical": 10,
    "High": 8,
    "Medium": 5,
    "Low": 2,
    "Info": 0,
    "Informational": 0
}

def score_finding(item):
    return RISK_POINTS.get(item.get("severity"), 0)

def deduplicate_findings(findings):
    groups = defaultdict(list)
    
    for item in findings:
        key = (
            item.get("category", "General"),
            item.get("issue", "Unknown"),
            item.get("severity", "Info")
        )

        groups[key].append(item)

    result = []

    for key, items in groups.items():
        urls = sorted(set(
            item.get("url", "")
            for item in items
            if item.get("url")
        ))

        first = items[0]

        result.append({
            "category": key[0],
            "issue": key[1],
            "severity": key[2],
            "confidence": first.get("confidence", "Low"),
            "evidence": first.get("evidence", ""),
            "affected_urls": urls,
            "count": len(urls),
            "score": score_finding(first),
            "remediation": get_remediation(key[1])
        })

    result.sort(
        key=lambda item: item["score"],
        reverse=True
    )

    return result
