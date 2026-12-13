"""Script-free, printable presentation of the allowlisted numeric summary."""

from datetime import datetime
from pathlib import Path

from snapshot import LEVELS, validate

CSS = Path(__file__).with_name("screen.css").read_text(encoding="utf-8")
NAMES = ("Critique", "Élevée", "Moyenne", "Faible", "Information", "Non classée")


def date_label(row):
    return datetime.fromisoformat(row["at"]).strftime("%d/%m/%Y · %H:%M UTC")


def render(data, standalone=False):
    validate(data)
    present, previous = data["current"], data["previous"]
    amounts = present["counts"]
    total = sum(amounts.values())
    urgent = amounts["CRITICAL"] + amounts["HIGH"]
    demo = '<strong class="demo">Données fictives</strong>' if data["demo"] else ""
    if not total:
        guidance = "Aucun constat dans cet export. La couverture reste à confirmer."
    elif urgent:
        guidance = (
            "Examiner les priorités critiques et élevées avec les responsables de la remédiation."
        )
    else:
        guidance = (
            "Aucune priorité critique ou élevée déclarée. Vérifier la couverture de l’export."
        )
    if amounts["UNKNOWN"]:
        guidance += " Vérifier les constats non classés."
    old = previous["counts"] if previous else None

    def change(n, before):
        if before is None:
            return '<span class="neutral">—</span>'
        diff = n - before
        kind = "up" if diff > 0 else "down" if diff < 0 else "neutral"
        return f'<span class="{kind}">{diff:+d}</span>'

    before = sum(old.values()) if old else None
    scale = max(1, *amounts.values(), *(old or {}).values())
    bars = []
    for key, name in zip(LEVELS, NAMES):
        value = amounts[key]
        prev = old[key] if old else None
        bars.append(f"""
        <tr><th scope="row"><i class="{key}"></i>{name}</th>
          <td class="scale"><progress max="{scale}" value="{value}" class="{key}"
            aria-label="{name}"></progress></td>
          <td><b>{value}</b></td><td>{prev if prev is not None else "—"}</td>
          <td>{change(value, prev)}</td></tr>""")
    compare = "Référence du " + date_label(previous) if previous else "Sans rapport de référence"
    export = (
        ""
        if standalone
        else '<a href="/api/v1/summary" download="synthese.json">Exporter le JSON ↓</a>'
    )
    stamp = date_label(present)
    return f"""<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>IoTBreaker · Synthèse de remédiation</title><link rel="icon" href="data:,">
<style>{CSS}</style></head>
<body><main><header><div class="brand"><svg viewBox="0 0 42 42" aria-hidden="true">
<rect width="42" height="42" rx="12" fill="#183247"/>
<path d="M11 26V15l10-6 10 6v11l-10 6zM11 15l10 6 10-6M21 21v11"
 stroke="#74edca" stroke-width="2.4" fill="none"/></svg>IoTBreaker</div>
{demo}<span class="right">Lecture seule</span></header>
<section class="title"><div><p class="label">SUIVI DE REMÉDIATION</p><h1>État des constats</h1>
<p>Rapport du {stamp}</p></div>{export}</section>
<div class="metrics">
<section><h2>Constats</h2><strong>{total}</strong>{change(total, before)}</section>
<section class="focus"><h2>Critiques et élevés</h2><strong>{urgent}</strong>
{change(urgent, old["CRITICAL"] + old["HIGH"] if old else None)}</section>
<section><h2>À classer</h2><strong>{amounts["UNKNOWN"]}</strong>
{change(amounts["UNKNOWN"], old["UNKNOWN"] if old else None)}</section></div>
<article><div class="cap"><h2>Répartition par gravité</h2><p>{compare}</p></div>
<table><thead><tr><th>Gravité</th><th class="scale"></th><th>Actuel</th><th>Réf.</th><th>Écart</th>
</tr></thead><tbody>{"".join(bars)}</tbody></table>
<p class="notice">{guidance}</p></article>
<footer>Les écarts indiquent des variations de volume. Une baisse ne confirme pas une correction.
Les rapports ne contiennent pas de mesure de couverture comparable.</footer></main></body></html>""".encode()


def metrics(data):
    validate(data)
    label = "true" if data["demo"] else "false"
    lines = ["# TYPE iotbreaker_findings gauge"]
    for key in LEVELS:
        count = data["current"]["counts"][key]
        lines.append(f'iotbreaker_findings{{severity="{key}",demo="{label}"}} {count}')
    lines.append("# TYPE iotbreaker_report_timestamp_seconds gauge")
    seconds = int(datetime.fromisoformat(data["current"]["at"]).timestamp())
    lines.append(f'iotbreaker_report_timestamp_seconds{{demo="{label}"}} {seconds}')
    return ("\n".join(lines) + "\n").encode()
