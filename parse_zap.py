import json
import os

REPORT_FILE = "report_json.json"

def main():
    if not os.path.exists(REPORT_FILE):
        print(f"File not found: {REPORT_FILE}")
        return

    with open(REPORT_FILE, "r", encoding="utf-8") as file:
        data = json.load(file)

    high_risks = []
    medium_risks = []

    for site in data.get("site", []):
        target_url =site.get("@name", "Unknown URL")
        for alert in site.get("alerts",[]):
            risk =alert.get("riskdesc","")
            finding ={
                "name": alert.get("name", "Unknown Alert"),
                "risk": risk,
                "count": len(alert.get("instances", [])),
                "solution": alert.get("solution", "").replace("<p>","").replace("</p>","").strip()
            }

            if risk.startswith("High"):
                high_risks.append(finding)
            elif risk.startswith("Medium"):
                medium_risks.append(finding)

                 # Build a clean Markdown summary for developers
    summary_lines = [
        f"## Automated Security Triage Report",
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

if __name__ == "__main__":
    main()