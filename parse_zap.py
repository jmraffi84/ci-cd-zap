import json
import os
import re

REPORT_FILE = "report_json.json"
SARIF_FILE = "zap-results.sarif"


def clean_html(text):
    return re.sub(r"<[^>]+>", "", text or "").strip()


def main():
    if not os.path.exists(REPORT_FILE):
        print(f"File not found: {REPORT_FILE}")
        return

    with open(REPORT_FILE, "r", encoding="utf-8") as file:
        data = json.load(file)

    high_risks = []
    medium_risks = []
    sarif_rules = []
    sarif_results = []
    seen_rules = set()
    target_url = "Unknown URL"

    for site in data.get("site", []):
        target_url = site.get("@name", "Unknown URL")
        for alert in site.get("alerts", []):
            risk = alert.get("riskdesc", "")
            name = alert.get("name", "Unknown Alert")
            solution = clean_html(alert.get("solution", ""))
            desc = clean_html(alert.get("desc", ""))
            plugin_id = str(alert.get("pluginid", "ZAP-000"))
            cwe_id = alert.get("cweid", "")

            finding = {
                "name": name,
                "risk": risk,
                "count": len(alert.get("instances", [])),
                "solution": solution,
            }

            if risk.startswith("High"):
                high_risks.append(finding)
                sarif_level = "error"
            elif risk.startswith("Medium"):
                medium_risks.append(finding)
                sarif_level = "warning"
            else:
                sarif_level = "note"

            # Register rule metadata once per pluginid for SARIF
            if plugin_id not in seen_rules:
                seen_rules.add(plugin_id)
                tags = ["security", "dast", "owasp-zap"]
                if cwe_id and str(cwe_id) != "-1":
                    tags.append(f"external/cwe/cwe-{cwe_id}")

                sarif_rules.append({
                    "id": f"ZAP-{plugin_id}",
                    "name": name,
                    "shortDescription": {"text": name},
                    "fullDescription": {"text": desc or name},
                    "help": {
                        "text": solution or "Review OWASP ZAP guidance for remediation.",
                        "markdown": f"**Remediation:** {solution}" if solution else "",
                    },
                    "properties": {"tags": tags},
                })

            # Add prioritized (High/Medium) findings into SARIF results
            if risk.startswith(("High", "Medium")):
                sarif_results.append({
                    "ruleId": f"ZAP-{plugin_id}",
                    "level": sarif_level,
                    "message": {
                        "text": f"{name} ({risk}) detected across {finding['count']} endpoint(s) on {target_url}."
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "index.html"}
                            }
                        }
                    ],
                })

    # 1. Build clean Markdown summary for developers
    summary_lines = [
        "## Automated Security Triage Report",
        f"**Target:** `{target_url}`\n",
        f"- **High Risk Findings:** {len(high_risks)}",
        
        f"- **Medium Risk Findings:** {len(medium_risks)}\n",
    ]

    prioritized = high_risks if high_risks else medium_risks
    label = "HIGH" if high_risks else "MEDIUM (Top Priority)"

    if prioritized:
        summary_lines.append(f"### Highlighted {label} Risks for Developer Action")
        summary_lines.append("| Vulnerability | Severity | Affected URLs | Recommended Fix |")
        summary_lines.append("| :--- | :--- | :--- | :--- |")
        for item in prioritized:
            summary_lines.append(
                f"| **{item['name']}** | {item['risk']} | {item['count']} | {item['solution'][:120]}... |"
            )
    else:
        summary_lines.append("No High or Medium vulnerabilities detected!")

    report_output = "\n".join(summary_lines)
    print(report_output)

    # Write directly to the GitHub Actions Job Summary page
    github_summary = os.getenv("GITHUB_STEP_SUMMARY")
    if github_summary:
        with open(github_summary, "a", encoding="utf-8") as summary_file:
            summary_file.write(report_output + "\n")

    # 2. Write valid SARIF 2.1.0 output
    sarif_log = {
        "$schema": "https://schemastore.org",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "OWASP ZAP Baseline",
                        "informationUri": "https://zaproxy.org",
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }

    with open(SARIF_FILE, "w", encoding="utf-8") as sarif_out:
        json.dump(sarif_log, sarif_out, indent=2)

    print(f"\nExported {len(sarif_results)} prioritized findings to {SARIF_FILE}.")


if __name__ == "__main__":
    main()