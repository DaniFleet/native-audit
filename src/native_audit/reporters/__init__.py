"""Report writers: Markdown for a reader, SARIF for CI."""

from .markdown import render_report, write_report
from .sarif import render_sarif, write_sarif

__all__ = ["render_report", "render_sarif", "write_report", "write_sarif"]
