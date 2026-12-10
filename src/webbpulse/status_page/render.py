"""Render the status document as `index.html` and `status.json`.

The HTML page is self-contained: one inline `<style>` block and no script, so it renders
under the distribution's `default-src 'self'` policy without loading anything. Every piece of
configured or operator-supplied text passes through `html.escape` before it reaches markup.
"""

from __future__ import annotations

import html
from typing import Final

from webbpulse.status_page.models import (
    STATUS_LABELS,
    ComponentStatus,
    ComponentView,
    PublicIncident,
    StatusDocument,
)

HTML_CONTENT_TYPE: Final = "text/html; charset=utf-8"
JSON_CONTENT_TYPE: Final = "application/json"

_COLORS: Final[dict[ComponentStatus, str]] = {
    "operational": "#1f883d",
    "maintenance": "#0969da",
    "degraded": "#bf8700",
    "partial_outage": "#d1680b",
    "major_outage": "#cf222e",
}

_OVERALL_HEADLINES: Final[dict[ComponentStatus, str]] = {
    "operational": "All systems operational",
    "maintenance": "Scheduled maintenance in progress",
    "degraded": "Some systems are degraded",
    "partial_outage": "Partial outage",
    "major_outage": "Major outage",
}

_STYLE: Final = """
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;
color:#1f2328;background:#f6f8fa;line-height:1.5}
main{max-width:46rem;margin:0 auto;padding:2rem 1rem}
h1{font-size:1.6rem;margin:0 0 1.5rem}
h2{font-size:1.1rem;margin:2rem 0 .75rem}
.banner{color:#fff;border-radius:8px;padding:1rem 1.25rem;font-weight:600;font-size:1.1rem}
ul{list-style:none;margin:0;padding:0;background:#fff;border:1px solid #d0d7de;border-radius:8px}
li.component{display:flex;justify-content:space-between;gap:1rem;padding:.85rem 1.25rem;
border-top:1px solid #d0d7de}
li.component:first-child{border-top:0}
.description{display:block;color:#59636e;font-size:.875rem}
.status{font-weight:600;white-space:nowrap}
article{background:#fff;border:1px solid #d0d7de;border-radius:8px;padding:1rem 1.25rem;margin-bottom:1rem}
article h3{margin:0 0 .25rem;font-size:1rem}
.meta{color:#59636e;font-size:.875rem;margin:0 0 .5rem}
.update{margin:.5rem 0 0}
.update strong{text-transform:capitalize}
footer{margin-top:2rem;color:#59636e;font-size:.8rem}
""".strip()


def render_json(document: StatusDocument) -> bytes:
    """Serialise the status document as `status.json`.

    Args:
        document: The document to publish.

    Returns:
        UTF-8 JSON bytes.
    """
    return document.model_dump_json().encode("utf-8")


def render_html(document: StatusDocument, *, title: str, url: str) -> bytes:
    """Render the status document as a standalone HTML page.

    Args:
        document: The document to publish.
        title: The page title from configuration.
        url: The page's public URL, used as its canonical link.

    Returns:
        UTF-8 HTML bytes.
    """
    escaped_title = _e(title)
    open_incidents = [incident for incident in document.incidents if incident.status != "resolved"]
    past_incidents = [incident for incident in document.incidents if incident.status == "resolved"]
    names = {component.key: component.name for component in document.components}
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{escaped_title}</title>",
        f'<link rel="canonical" href="{_e(url)}">',
        '<link rel="alternate" type="application/json" href="status.json">',
        f"<style>{_STYLE}</style>",
        "</head>",
        "<body>",
        "<main>",
        f"<h1>{escaped_title}</h1>",
        _banner(document.overall),
    ]
    if open_incidents:
        parts.append("<h2>Active incidents</h2>")
        parts.extend(_incident(incident, names) for incident in open_incidents)
    parts.append("<h2>Components</h2>")
    parts.append("<ul>")
    parts.extend(_component(component) for component in document.components)
    parts.append("</ul>")
    if past_incidents:
        parts.append("<h2>Past incidents</h2>")
        parts.extend(_incident(incident, names) for incident in past_incidents)
    parts.extend(
        [
            f'<footer>Updated <time datetime="{_e(document.generated_at)}">{_e(document.generated_at)}</time>. '
            '<a href="status.json">status.json</a></footer>',
            "</main>",
            "</body>",
            "</html>",
        ]
    )
    return ("\n".join(parts) + "\n").encode("utf-8")


def _e(text: str) -> str:
    """Escape text for an HTML element body or a quoted attribute.

    Args:
        text: Any text, trusted or not.

    Returns:
        The text with `&`, `<`, `>`, `"` and `'` escaped.
    """
    return html.escape(text, quote=True)


def _banner(overall: ComponentStatus) -> str:
    """The coloured headline for the overall status.

    Args:
        overall: The worst component status.

    Returns:
        The banner markup.
    """
    return (
        f'<div class="banner" style="background:{_COLORS[overall]}" data-status="{overall}">'
        f"{_e(_OVERALL_HEADLINES[overall])}</div>"
    )


def _component(component: ComponentView) -> str:
    """One row of the component list.

    Args:
        component: The component and its status.

    Returns:
        The list item markup.
    """
    description = f'<span class="description">{_e(component.description)}</span>' if component.description else ""
    return (
        f'<li class="component" data-key="{_e(component.key)}" data-status="{component.status}">'
        f"<span>{_e(component.name)}{description}</span>"
        f'<span class="status" style="color:{_COLORS[component.status]}">{_e(STATUS_LABELS[component.status])}</span>'
        "</li>"
    )


def _incident(incident: PublicIncident, names: dict[str, str]) -> str:
    """One incident with its updates, newest first.

    Args:
        incident: The incident.
        names: Component display names by key; an unknown key shows as itself.

    Returns:
        The article markup.
    """
    affected = ", ".join(names.get(key, key) for key in incident.component_keys)
    resolved = f" Resolved {_e(incident.resolved_at)}." if incident.resolved_at else ""
    updates = "".join(
        f'<p class="update"><strong>{_e(update.status)}</strong> '
        f'<time datetime="{_e(update.at)}">{_e(update.at)}</time><br>{_e(update.message)}</p>'
        for update in incident.updates
    )
    impact: ComponentStatus = incident.impact
    return (
        f'<article data-incident="{_e(incident.id)}">'
        f"<h3>{_e(incident.title)}</h3>"
        f'<p class="meta"><span style="color:{_COLORS[impact]}">{_e(STATUS_LABELS[impact])}</span>'
        f" affecting {_e(affected)}. Started {_e(incident.started_at)}.{resolved}</p>"
        f"{updates}"
        "</article>"
    )
