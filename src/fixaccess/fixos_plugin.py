"""Optional FixOS diagnostic entry point. Never export executable shell text."""
from fixos.plugins.base import DiagnosticPlugin, DiagnosticResult, Finding, Severity

from . import __version__, run
from .cli import explain


class Plugin(DiagnosticPlugin):
    name = "fixaccess"
    description = "Kontrola lokalnych uprawnień sesji i katalogów tymczasowych"
    version = __version__
    platforms = ["linux"]

    def diagnose(self):
        report = run()
        findings = [
            Finding(title=f"FixAccess · {row['path']}", severity=Severity.WARNING,
                    description=explain(row["reason"]),
                    suggestion="Sprawdź proponowane zmiany w trybie --dry-run."
                    if row["status"] == "planned" else "Sprawdź ręcznie lokalną konfigurację.",
                    command=None, data=row)
            for row in report["results"] if row["status"] not in {"ok", "skipped"}
        ]
        return DiagnosticResult(plugin_name=self.name, status=Severity.WARNING if findings else Severity.OK,
                                findings=findings, raw_data=report)
