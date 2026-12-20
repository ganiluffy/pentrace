"""HTML and PDF reports (Jinja2, autoescaped: tool output can never inject markup).

PDF uses WeasyPrint when it is installed (pip install -e ".[pdf]"; needs Pango, standard on
Linux). Without it, open the HTML report and use the browser's Print -> Save as PDF.
"""

import json
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session

from pentrace import __version__
from pentrace.core import findings
from pentrace.db import Assessment, Asset, Job, utcnow

_env = Environment(
    loader=PackageLoader("pentrace.reporting", "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
)
_env.filters["fromjson"] = json.loads


class PdfUnavailable(RuntimeError):
    pass


def render_html(s: Session, a: Assessment) -> str:
    return _env.get_template("report.html.j2").render(
        a=a,
        version=__version__,
        generated=utcnow(),
        counts=findings.counts(s, a.id),
        findings=findings.query(s, a.id),
        assets=list(
            s.scalars(select(Asset).where(Asset.assessment_id == a.id).order_by(Asset.address))
        ),
        jobs=list(s.scalars(select(Job).where(Job.assessment_id == a.id).order_by(Job.id))),
    )


def html_report(s: Session, a: Assessment, path: Path) -> Path:
    html = render_html(s, a)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    return path


def pdf_bytes(s: Session, a: Assessment) -> bytes:
    try:
        from weasyprint import HTML  # optional: needs the Pango libraries (install.sh adds them)
    except (ImportError, OSError) as e:
        raise PdfUnavailable(
            'PDF export needs WeasyPrint (pip install -e ".[pdf]"). Open the HTML report and '
            "use the browser's Print -> Save as PDF instead."
        ) from e
    # base_url=None and no url_fetcher access: the report is self-contained, nothing is fetched
    return bytes(HTML(string=render_html(s, a), url_fetcher=_no_fetch).write_pdf())


def _no_fetch(url: str, *args: object, **kwargs: object) -> dict[str, object]:
    raise ValueError(f"report tried to load {url} - blocked")
