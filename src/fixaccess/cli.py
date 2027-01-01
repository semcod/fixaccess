"""Small command-line adapter shared by FixOS, the wheel and the offline launcher."""
import argparse
import json
import sys

from . import IDS, __version__, run
from .explain import MAX_LOG_BYTES, explain_log, read_log_file, render_explain
from .limits import audit_limits
from .recurrence import analyze_recurrence, read_input_file, render_recurrence
from .watch import watch_once
from .xdg_audit import audit_xdg_paths


def explain(reason):
    return {
        "no_local_session": "Uruchom jako użytkownik z aktywnym XDG_RUNTIME_DIR, bez sudo.",
        "metadata_match": "Właściciel i tryb zgodne z profilem.",
        "verified": "Potwierdzono ponownym odczytem metadanych.",
        "dry_run": "Podgląd, nic nie zmieniono.",
        "optional_absent": "Brak opcjonalnego katalogu, pomijam.",
        "admin_required": "Zapis wymaga administratora. Użyj zweryfikowanej instalacji systemowej.",
        "unsafe_parent": "Niestandardowe uprawnienia katalogu nadrzędnego.",
        "after_tmp_repair": "W trybie auto ocena i ewentualna naprawa nastąpi po naprawie /tmp.",
        "unsafe_tmp": "Najpierw sprawdź właściciela i tryb /tmp.",
        "separate_mount": "Sprawdź montowanie, w tym bind mount kontenera.",
        "inspect_mount": "Tylko odczyt. Sprawdź sposób montowania /dev/shm.",
        "custom_acl": "Wykryto ACL. Wymagana weryfikacja administratora.",
        "local_policy_conflict": "Konflikt z lokalnymi regułami tmpfiles.d.",
        "no_unique_policy": "Brak jednoznacznego wpisu tmpfiles.d.",
        "active_private_socket": "Poszerzenie dostępu przy istniejących gniazdach wymaga przeglądu.",
        "unexpected_content": "Katalog zawiera inne wpisy lub ponad 128 gniazd.",
        "stale_target": "W trakcie kontroli zmienił się katalog. Ponów diagnostykę.",
        "non_host": "Wykryto środowisko kontenerowe lub WSLg.",
        "temp_mode": "Ten tryb katalogu tymczasowego wymaga przeglądu.",
        "temp_owner": "Niestandardowy właściciel katalogu tymczasowego.",
        "ENOTDIR": "Oczekiwano rzeczywistego katalogu. Sprawdź dowiązania.",
        "EACCES": "Brak dostępu do metadanych.",
        "ENOENT": "Brak oczekiwanego katalogu.",
    }.get(reason, reason)


def _format(data):
    if data is None:
        return "?"
    return f"{data['uid']}:{data.get('gid', '*')} {data['mode']}"


def render(report):
    print("FixAccess", report["version"], "·", report["mode"])
    for row in report["results"]:
        detail = _format(row["before"]) if row["before"] else ""
        if row["after"] is not None:
            detail += " → " + _format(row["after"])
        elif row["plan"]:
            detail += "  cel " + _format(row["expected"])
        if row["status"] == "partial":
            detail += "  UWAGA: częściowa zmiana"
        print(f"{row['status']:>11}  {row['path']}  {detail}  {explain(row['reason'])}")
    print(" · ".join(f"{key}={value}" for key, value in report["counts"].items()))
    if any(r["id"] == "x11" and r["status"] == "repaired" for r in report["results"]):
        print("Sprawdź ekran logowania. Nie restartowano GDM ani sesji.")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="fixaccess", allow_abbrev=False,
        description="Lokalne reguły dostępu Linux. Domyślnie sam odczyt.")
    parser.add_argument("action", choices=("check", "auto", "explain", "recurrence", "xdg", "limits", "watch"), default="check", nargs="?")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--only", action="append", choices=IDS, help="Ogranicz do reguły. Można powtarzać.")
    parser.add_argument("--dry-run", action="store_true", help="Pokaż plan bez zmian.")
    parser.add_argument("--file", help="Plik z wycinkiem logu dla polecenia explain (albo '-' dla stdin).")
    parser.add_argument("--before", help="Poprzedni raport JSON FixAccess dla polecenia recurrence.")
    parser.add_argument("--after", help="Aktualny raport JSON FixAccess dla polecenia recurrence.")
    parser.add_argument("--compose", help="Plik Compose YAML dostarczony przez użytkownika (bez gniazda Dockera).")
    parser.add_argument("--enable-watch", action="store_true", help="Jawnie włącz pojedynczy przebieg watch (domyślnie wyłączony).")
    parser.add_argument("--state-file", help="Plik stanu deduplikacji dla polecenia watch (0600).")
    parser.add_argument("--json", action="store_true", help="Raport JSON na stdout.")
    options = parser.parse_args(argv)
    if options.action == "xdg":
        if options.only or options.dry_run or options.file or options.before or options.after or options.compose or options.enable_watch or options.state_file:
            parser.error("xdg akceptuje wyłącznie --json (zawsze tylko odczyt metadanych)")
        report = audit_xdg_paths()
        if options.json:
            print(json.dumps(report, ensure_ascii=False))
        else:
            for row in report["results"]:
                flags = ",".join(row["flags"]) or "-"
                print(f"{row['status']:>12}  {row['label']:<18}  {row['path']}  {flags}")
        return 1 if report["attention_count"] else 0
    if options.action == "limits":
        if options.only or options.dry_run or options.file or options.before or options.after or options.compose or options.enable_watch or options.state_file:
            parser.error("limits akceptuje wyłącznie --json (zawsze tylko odczyt)")
        report = audit_limits()
        if options.json:
            print(json.dumps(report, ensure_ascii=False))
        else:
            for row in report["results"]:
                codes = ",".join(row["codes"]) or "-"
                print(f"{row['status']:>11}  {row['path']:<10}  {codes}  chmod_recommended=false")
        return 1 if any(r["status"] == "attention" for r in report["results"]) else 0
    if options.action == "watch":
        if options.file or options.before or options.after or options.compose:
            parser.error("watch akceptuje wyłącznie --enable-watch, --state-file, --only, --dry-run i --json")
        if not options.enable_watch:
            report = watch_once({"results": []}, enabled=False)
        else:
            probe = run(apply=False, only=options.only)
            report = watch_once(probe, enabled=True, state_path=options.state_file)
        if options.json:
            print(json.dumps(report, ensure_ascii=False))
        else:
            print(f"FixAccess watch · status={report['status']} deduplicated={report['deduplicated']} auto_repair=false")
        return 1 if report["status"] == "drift_detected" else 0
    if options.enable_watch or options.state_file is not None:
        parser.error("--enable-watch/--state-file dotyczą wyłącznie polecenia watch")
    if options.action == "recurrence":
        if options.only or options.dry_run or options.file is not None:
            parser.error("recurrence akceptuje wyłącznie --before, --after, --compose i --json")
        try:
            before = json.loads(read_input_file(options.before).decode("utf-8")) if options.before else None
            after = json.loads(read_input_file(options.after).decode("utf-8")) if options.after else None
            compose_raw = read_input_file(options.compose) if options.compose else None
            report = analyze_recurrence(before=before, after=after, compose_raw=compose_raw)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            parser.error(str(error))
        if options.json:
            print(json.dumps(report, ensure_ascii=False))
        else:
            print(render_recurrence(report))
        return report["exit_code"]
    if options.before is not None or options.after is not None or options.compose is not None:
        parser.error("--before/--after/--compose dotyczą wyłącznie polecenia recurrence")
    if options.action == "explain":
        if options.only or options.dry_run:
            parser.error("explain nie akceptuje --only ani --dry-run (zawsze tylko odczyt)")
        try:
            if options.file and options.file != "-":
                raw = read_log_file(options.file)
            else:
                raw = sys.stdin.buffer.read(MAX_LOG_BYTES + 1)
            report = explain_log(raw)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        if options.json:
            print(json.dumps(report, ensure_ascii=False))
        else:
            print(render_explain(report))
        return report["exit_code"]
    if options.file is not None:
        parser.error("--file dotyczy wyłącznie polecenia explain")
    try:
        report = run(apply=options.action == "auto" and not options.dry_run, only=options.only)
    except (RuntimeError, ValueError) as error:
        parser.error(str(error))
    if options.json:
        print(json.dumps(report, ensure_ascii=False))
    else:
        render(report)
    return report["exit_code"]


def portable():
    args = sys.argv[1:]
    global_dry = args[:1] == ["--dry-run"]
    if global_dry:
        args = args[1:]
    if args[:2] != ["fix", "auto"]:
        print("Semcod FixAccess · tylko: fixos fix auto [--dry-run] [--json] [--only ID]", file=sys.stderr)
        return 0 if args == ["--help"] else 2
    return main(["auto", *(["--dry-run"] if global_dry else []), *args[2:]])
