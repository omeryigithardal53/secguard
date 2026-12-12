import html


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def _escape(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_html_report(
    findings: list[dict],
    target: str = "",
    metadata: dict | None = None,
) -> str:
    counts = {
        severity: sum(
            str(finding.get("severity", "")).upper() == severity
            for finding in findings
        )
        for severity in SEVERITIES
    }

    cards = [
        f'<article class="summary-card"><span>{_escape(severity)}</span>'
        f'<strong>{counts[severity]}</strong></article>'
        for severity in SEVERITIES
    ]
    cards.insert(
        0,
        '<article class="summary-card"><span>Toplam bulgu</span>'
        f"<strong>{len(findings)}</strong></article>",
    )
    filters = [
        '<button type="button" class="filter-button active" data-filter="ALL">'
        "Tümü</button>"
    ]
    filters.extend(
        f'<button type="button" class="filter-button" data-filter="{_escape(severity)}">'
        f"{_escape(severity)} ({counts[severity]})</button>"
        for severity in SEVERITIES
    )

    metadata_html = ""
    if metadata:
        metadata_items = "".join(
            f"<dt>{_escape(key)}</dt><dd>{_escape(value)}</dd>"
            for key, value in metadata.items()
        )
        metadata_html = f'<dl class="metadata">{metadata_items}</dl>'

    finding_cards: list[str] = []
    for index, finding in enumerate(findings, start=1):
        severity = str(finding.get("severity", "UNKNOWN")).upper()
        severity_attr = _escape(severity)
        code_flow = finding.get("code_flow")
        flow_html = ""
        if isinstance(code_flow, list) and code_flow:
            steps = []
            for step in code_flow:
                if not isinstance(step, dict):
                    steps.append(f"<li>{_escape(step)}</li>")
                    continue
                location = (
                    f"{step.get('file', finding.get('file', 'Unknown file'))}:"
                    f"{step.get('line', '?')}"
                )
                parts = [location]
                if step.get("message"):
                    parts.append(str(step["message"]))
                if step.get("code"):
                    parts.append(str(step["code"]))
                steps.append(f"<li>{'<br>'.join(_escape(part) for part in parts)}</li>")
            flow_html = (
                "<h3>Kod akışı</h3>"
                f"<ol class=\"code-flow\">{''.join(steps)}</ol>"
            )

        patch = (
            finding.get("patch")
            or finding.get("suggested_fix")
            or finding.get("fixed_code")
            or ""
        )
        patch_html = ""
        if patch:
            patch_html = (
                "<h3>Önerilen yama</h3>"
                f"<pre><code>{_escape(patch)}</code></pre>"
            )

        triage = finding.get("triage")
        if triage is None and "is_vulnerable" in finding:
            triage = "Zafiyet var" if finding["is_vulnerable"] else "Zafiyet yok"
        triage_html = (
            f"<p><strong>AI triyajı:</strong> {_escape(triage)}</p>"
            if triage not in (None, "")
            else ""
        )
        ai_verified_html = (
            "<p><strong>AI verified:</strong> "
            f"{'Yes' if finding['ai_verified'] else 'No'}</p>"
            if "ai_verified" in finding
            else ""
        )
        call_chain_html = (
            f"<p><strong>Call chain:</strong> {_escape(finding['call_chain'])}</p>"
            if finding.get("call_chain")
            else ""
        )
        fix_hint_html = (
            f"<p><strong>Fix hint:</strong> {_escape(finding['fix_hint'])}</p>"
            if finding.get("fix_hint")
            else ""
        )
        rule_html = (
            f"<p><strong>Rule ID:</strong> {_escape(finding['rule_id'])}</p>"
            if finding.get("rule_id")
            else ""
        )
        cwe_html = (
            f"<p><strong>CWE:</strong> {_escape(finding['cwe'])}</p>"
            if finding.get("cwe")
            else ""
        )
        explanation = finding.get("explanation", "")
        explanation_html = (
            f"<p><strong>Açıklama:</strong> {_escape(explanation)}</p>"
            if explanation not in (None, "")
            else ""
        )
        code = finding.get("context") or finding.get("code") or ""

        finding_cards.append(
            f'<article class="finding-card" data-severity="{severity_attr}">'
            f"<h2>{index}. {_escape(finding.get('issue', 'Security finding'))}</h2>"
            f'<p class="finding-location"><strong>Dosya:</strong> '
            f"{_escape(finding.get('file', 'Unknown file'))}:"
            f"{_escape(finding.get('line', '?'))}</p>"
            f"<p><strong>Ciddiyet:</strong> {severity_attr}</p>"
            f'<h3>Kod bağlamı</h3><pre><code>{_escape(code)}</code></pre>'
            f"{flow_html}{call_chain_html}{rule_html}{cwe_html}"
            f"{fix_hint_html}{ai_verified_html}"
            f"{triage_html}{explanation_html}{patch_html}</article>"
        )

    empty_state = (
        '<p class="empty-state">Görüntülenecek bulgu yok.</p>'
        if not finding_cards
        else ""
    )
    return f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecGuard Güvenlik Raporu</title>
<style>
:root {{ color-scheme: light dark; font-family: system-ui, sans-serif; }}
body {{ margin: 0 auto; max-width: 1100px; padding: 1.5rem; }}
h1, h2, h3 {{ line-height: 1.3; }}
.summary, .filters {{ display: flex; flex-wrap: wrap; gap: .75rem; }}
.summary-card {{ border: 1px solid #8886; border-radius: .5rem; padding: .8rem 1rem; }}
.summary-card span, .summary-card strong {{ display: block; }}
.summary-card strong {{ font-size: 1.5rem; }}
.filter-button {{ cursor: pointer; padding: .5rem .75rem; }}
.filter-button.active {{ font-weight: 700; outline: 2px solid currentColor; }}
.finding-card {{ border: 1px solid #8886; border-radius: .5rem; margin: 1rem 0; padding: 1rem; }}
.finding-location {{ overflow-wrap: anywhere; }}
pre {{ background: #8882; border-radius: .35rem; overflow-x: auto; padding: .8rem; white-space: pre-wrap; }}
.metadata {{ display: grid; grid-template-columns: max-content 1fr; gap: .3rem .8rem; }}
.metadata dd {{ margin: 0; overflow-wrap: anywhere; }}
.empty-state {{ padding: 1rem 0; }}
</style>
</head>
<body>
<header>
<h1>SecGuard Güvenlik Raporu</h1>
<p><strong>Hedef:</strong> {_escape(target)}</p>
{metadata_html}
</header>
<section aria-label="Bulgu özeti" class="summary">{''.join(cards)}</section>
<section aria-label="Bulgu filtreleri">
<label for="finding-search">Bulgularda ara</label>
<input id="finding-search" type="search" autocomplete="off">
<div class="filters">{''.join(filters)}</div>
</section>
<main id="findings">{empty_state}{''.join(finding_cards)}</main>
<script>
(() => {{
  const search = document.getElementById("finding-search");
  const cards = Array.from(document.querySelectorAll(".finding-card"));
  const buttons = Array.from(document.querySelectorAll(".filter-button"));
  let activeSeverity = "ALL";
  const update = () => {{
    const query = search.value.toLocaleLowerCase();
    cards.forEach((card) => {{
      const matchesSeverity =
        activeSeverity === "ALL" || card.dataset.severity === activeSeverity;
      card.hidden = !matchesSeverity ||
        !card.textContent.toLocaleLowerCase().includes(query);
    }});
  }};
  search.addEventListener("input", update);
  buttons.forEach((button) => button.addEventListener("click", () => {{
    activeSeverity = button.dataset.filter;
    buttons.forEach((item) => item.classList.toggle("active", item === button));
    update();
  }}));
}})();
</script>
</body>
</html>
"""
