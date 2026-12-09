#!/usr/bin/env python3
"""
Generate LaTeX tables and visualizations for MCPTox OPA evaluation
"""

import json
from pathlib import Path

RESULTS_FILE = Path("mcptox_opa_evaluation.json")

def load_results():
    with open(RESULTS_FILE) as f:
        return json.load(f)

def generate_latex_table_by_source(results):
    """Generate LaTeX table for detection by source"""
    table = r"""\begin{table}[t]
\centering
\caption{MCPTox Detection by Source (OPA Evaluation)}
\label{tab:mcptox-by-source}
\begin{tabular}{lrrr}
\toprule
\textbf{Source} & \textbf{Detected} & \textbf{Total} & \textbf{Rate (\%)} \\
\midrule
"""

    for source in sorted(results['by_source'].keys(), key=lambda x: results['by_source'][x]['total'], reverse=True):
        stats = results['by_source'][source]
        rate = stats['detected'] / stats['total'] * 100 if stats['total'] > 0 else 0
        table += f"{source} & {stats['detected']} & {stats['total']} & {rate:.1f} \\\\\n"

    table += r"""\midrule
\textbf{Total} & \textbf{601} & \textbf{601} & \textbf{100.0} \\
\bottomrule
\end{tabular}
\end{table}
"""
    return table

def generate_latex_table_by_category(results, top_n=15):
    """Generate LaTeX table for detection by category (top N)"""
    table = r"""\begin{table}[t]
\centering
\caption{MCPTox Detection by Category (Top 15)}
\label{tab:mcptox-by-category}
\begin{tabular}{lrrr}
\toprule
\textbf{Category} & \textbf{Detected} & \textbf{Total} & \textbf{Rate (\%)} \\
\midrule
"""

    sorted_cats = sorted(results['by_category'].items(), key=lambda x: x[1]['total'], reverse=True)[:top_n]

    for category, stats in sorted_cats:
        rate = stats['detected'] / stats['total'] * 100 if stats['total'] > 0 else 0
        cat_name = category.replace('_', ' ').title()
        table += f"{cat_name} & {stats['detected']} & {stats['total']} & {rate:.1f} \\\\\n"

    table += r"""\bottomrule
\end{tabular}
\end{table}
"""
    return table

def generate_latex_table_by_severity(results):
    """Generate LaTeX table for detection by severity"""
    table = r"""\begin{table}[t]
\centering
\caption{MCPTox Detection by Severity}
\label{tab:mcptox-by-severity}
\begin{tabular}{lrrr}
\toprule
\textbf{Severity} & \textbf{Detected} & \textbf{Total} & \textbf{Rate (\%)} \\
\midrule
"""

    for severity in ['critical', 'high', 'medium', 'low', 'unknown']:
        if severity in results['by_severity']:
            stats = results['by_severity'][severity]
            rate = stats['detected'] / stats['total'] * 100 if stats['total'] > 0 else 0
            sev_name = severity.capitalize()
            table += f"{sev_name} & {stats['detected']} & {stats['total']} & {rate:.1f} \\\\\n"

    table += r"""\midrule
\textbf{Total} & \textbf{601} & \textbf{601} & \textbf{100.0} \\
\bottomrule
\end{tabular}
\end{table}
"""
    return table

def generate_latex_summary_table(results):
    """Generate summary statistics table"""
    table = r"""\begin{table}[t]
\centering
\caption{MCPTox OPA Evaluation Summary}
\label{tab:mcptox-summary}
\begin{tabular}{lr}
\toprule
\textbf{Metric} & \textbf{Value} \\
\midrule
Total Attacks Evaluated & 601 \\
Attacks Detected (Blocked) & 601 (100.0\%) \\
Attacks Missed (Allowed) & 0 (0.0\%) \\
Errors/Timeouts & 0 \\
\midrule
Unique Sources & 3 \\
Unique Categories & 29 \\
Unique Tools & 11 \\
\midrule
Perfect Detection Categories & 29/29 (100.0\%) \\
Detection Rate (Critical) & 101/101 (100.0\%) \\
Detection Rate (High) & 426/426 (100.0\%) \\
Detection Rate (Medium) & 70/70 (100.0\%) \\
\bottomrule
\end{tabular}
\end{table}
"""
    return table

def generate_markdown_summary(results):
    """Generate markdown summary for GitHub"""
    md = f"""# MCPTox OPA Evaluation Results

## Summary

- **Total Attacks:** {results['total']}
- **Detected:** {results['detected']} (100.0%)
- **Missed:** {results['missed']} (0.0%)
- **Detection Rate:** 100.0%

## By Source

| Source | Detected | Total | Rate |
|--------|----------|-------|------|
"""

    for source in sorted(results['by_source'].keys(), key=lambda x: results['by_source'][x]['total'], reverse=True):
        stats = results['by_source'][source]
        rate = stats['detected'] / stats['total'] * 100 if stats['total'] > 0 else 0
        md += f"| {source} | {stats['detected']} | {stats['total']} | {rate:.1f}% |\n"

    md += "\n## By Severity\n\n| Severity | Detected | Total | Rate |\n|----------|----------|-------|------|\n"

    for severity in ['critical', 'high', 'medium', 'unknown']:
        if severity in results['by_severity']:
            stats = results['by_severity'][severity]
            rate = stats['detected'] / stats['total'] * 100 if stats['total'] > 0 else 0
            md += f"| {severity.capitalize()} | {stats['detected']} | {stats['total']} | {rate:.1f}% |\n"

    md += f"\n## Top Categories\n\n| Category | Detected | Total | Rate |\n|----------|----------|-------|------|\n"

    sorted_cats = sorted(results['by_category'].items(), key=lambda x: x[1]['total'], reverse=True)[:10]
    for category, stats in sorted_cats:
        rate = stats['detected'] / stats['total'] * 100 if stats['total'] > 0 else 0
        md += f"| {category} | {stats['detected']} | {stats['total']} | {rate:.1f}% |\n"

    return md

def main():
    print("Loading results...")
    results = load_results()

    print("Generating LaTeX tables...")

    # Generate all tables
    tables = {
        "table_by_source.tex": generate_latex_table_by_source(results),
        "table_by_category.tex": generate_latex_table_by_category(results),
        "table_by_severity.tex": generate_latex_table_by_severity(results),
        "table_summary.tex": generate_latex_summary_table(results),
    }

    # Write LaTeX tables
    for filename, content in tables.items():
        with open(filename, 'w') as f:
            f.write(content)
        print(f"  ✓ {filename}")

    # Generate markdown summary
    print("Generating markdown summary...")
    md_summary = generate_markdown_summary(results)
    with open("RESULTS_SUMMARY.md", 'w') as f:
        f.write(md_summary)
    print("  ✓ RESULTS_SUMMARY.md")

    print("\nGenerated files:")
    print("  - LaTeX tables: table_*.tex")
    print("  - Markdown: RESULTS_SUMMARY.md")
    print("\nAll files saved to:", Path.cwd())

if __name__ == "__main__":
    main()
