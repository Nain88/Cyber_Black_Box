"""Offline, printable rendering of a single deployment snapshot."""

from html import escape

from .diagnostics import Finding, Report

STYLE = """
:root {
    font-family: system-ui, sans-serif;
    color: #16283e;
    background: #f0f4f8;
}
body {
    max-width: 72rem;
    margin: auto;
    padding: 2rem;
}
header, section, footer {
    background: white;
    padding: 1.25rem;
    margin-bottom: 1rem;
    border: 1px solid #d4dfe9;
    border-radius: .5rem;
}
h1, h2 { margin-top: 0; }
h2 { font-size: 1.2rem; }
ul {
    display: flex;
    flex-wrap: wrap;
    gap: 1rem;
    padding: 0;
    list-style: none;
}
li, strong {
    padding: .2rem .45rem;
    border-radius: .25rem;
    font-size: .9rem;
    font-weight: 700;
}
.PASS { background: #d7f8e6; color: #005336; }
.INFO { background: #e0edff; color: #153a77; }
.WARN { background: #fff1c9; color: #6b4000; }
.FAIL { background: #ffe4e2; color: #8f1814; }
table {
    width: 100%;
    text-align: left;
    border-collapse: collapse;
}
th, td {
    padding: .7rem .4rem;
    vertical-align: top;
    overflow-wrap: anywhere;
    border-bottom: 1px solid #d4dfe9;
}
td p { margin: .35rem 0 0; color: #43546a; }
footer { font-size: .9rem; }
@media (max-width: 40rem) {
    body { padding: .5rem; }
    header, section, footer { padding: .7rem; }
    table, tbody, tr, th, td { display: block; }
    thead { position: absolute; clip-path: inset(50%); }
    th, td { border: 0; padding: .3rem 0; }
    tr { border-bottom: 1px solid #d4dfe9; padding: .6rem 0; }
}
@media print {
    body { padding: 0; font-size: 10pt; background: white; }
    header, section, footer { border: 0; padding: 0; }
    h2 { break-after: avoid; }
    tr { break-inside: avoid; }
}
"""


def row(item: Finding):
    action = f"<p>{escape(item.action)}</p>" if item.action else ""
    level = escape(item.level)
    return (
        "<tr>"
        f'<td><strong class="{level}">{level}</strong></td>'
        f'<th scope="row">{escape(item.check)}</th>'
        f"<td>{escape(item.detail)}{action}</td>"
        "</tr>"
    )


def section(title, items):
    if not items:
        return ""
    body = "\n".join(row(item) for item in items)
    return f"""
    <section>
        <h2>{escape(title)}</h2>
        <table>
            <thead>
                <tr>
                    <th scope="col">Status</th>
                    <th scope="col">Check</th>
                    <th scope="col">Observation and next step</th>
                </tr>
            </thead>
            <tbody>{body}</tbody>
        </table>
    </section>
    """


def render(report: Report):
    counts = "".join(
        f'<li class="{key}">{key} {value}</li>' for key, value in report.counts.items()
    )
    attention = [f for f in report.findings if f.level in ("FAIL", "WARN")]
    attention.sort(key=lambda item: item.level != "FAIL")
    remaining = [f for f in report.findings if f.level in ("PASS", "INFO")]
    observed = escape(report.observed_at)
    return f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Cyber Black Box | Setup check</title>
    <style>{STYLE}</style>
</head>
<body>
    <header>
        <h1>Cyber Black Box setup check</h1>
        <time datetime="{observed}">{observed}</time>
        <ul aria-label="Check totals">{counts}</ul>
    </header>
    <main>
        {section("Needs attention", attention)}
        {section("Other observations", remaining)}
    </main>
    <footer>
        This local snapshot reflects the time shown above. A current heartbeat reports
        connectivity only. Verify original records and custody separately.
        Review operational details before sharing this file.
    </footer>
</body>
</html>
"""
