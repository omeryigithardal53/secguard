from contextlib import redirect_stdout
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import typer
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from secguard.scanner import scan_directory, scan_git_history
from secguard.web_scanner import scan_url
from secguard.patcher import apply_patches, preview_patches
from secguard.config import detect_provider_from_key, save_config, load_config
from secguard.ai_engine import analyze_finding, analyze_findings, analyze_url_report
from secguard.reporter import (
    render_json_report,
    render_markdown_report,
    render_sarif_report,
    render_table_report,
    render_text_report,
)
from secguard.dependency_scanner import scan_dependencies

app = typer.Typer(add_completion=False, no_args_is_help=True, help="SecGuard — Yapay Zeka Destekli Statik Kod Güvenliği (SAST) CLI Aracı")

from importlib.metadata import version as _pkg_version

def _version_cb(v: bool) -> None:
    if v:
        typer.echo("SecGuard v" + _pkg_version("secguard"))
        raise typer.Exit()

@app.callback()
def _main_cb(version: bool = typer.Option(False, "--version", "-V", callback=_version_cb, is_eager=True, help="Surum bilgisini gosterir.")) -> None:
    pass

console = Console()
diagnostic_console = Console(stderr=True)
SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _normalize_fix_text(value: str) -> str:
    return value.replace("\\n", "\n")


def _git_changed_lines(target: Path) -> dict[Path, set[int]]:
    target_path = target.resolve()
    search_path = target_path if target_path.is_dir() else target_path.parent
    try:
        repository_root = Path(
            subprocess.run(
                ["git", "rev-parse", "--show-toplevel"],
                cwd=search_path,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
        ).resolve()
        has_head = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=repository_root,
            capture_output=True,
            text=True,
        ).returncode == 0
        diff_args = ["git", "diff", "--no-ext-diff", "--no-renames", "--unified=0"]
        if has_head:
            diff = subprocess.run(
                [*diff_args, "HEAD", "--"],
                cwd=repository_root,
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        else:
            unstaged = subprocess.run(
                [*diff_args, "--"],
                cwd=repository_root,
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            staged = subprocess.run(
                [*diff_args, "--cached", "--"],
                cwd=repository_root,
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            diff = f"{staged}\n{unstaged}"
        untracked = subprocess.run(
            ["git", "ls-files", "--others", "--exclude-standard"],
            cwd=repository_root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
    except (OSError, subprocess.CalledProcessError) as error:
        raise ValueError(f"--diff için Git çalışma ağacı okunamadı: {error}") from error

    changes: dict[Path, set[int]] = {}
    current_file: Path | None = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            current_file = None
            if line.startswith("+++ b/"):
                candidate = (repository_root / line[6:]).resolve()
                if _is_within_target(candidate, target_path):
                    current_file = candidate
            continue
        if current_file is None:
            continue
        hunk = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)
        if not hunk:
            continue
        start = int(hunk.group(1))
        count = int(hunk.group(2) or 1)
        if count:
            changes.setdefault(current_file, set()).update(range(start, start + count))

    for relative_path in untracked:
        path = (repository_root / relative_path).resolve()
        if not _is_within_target(path, target_path) or not path.is_file():
            continue
        try:
            line_count = len(path.read_text(encoding="utf-8", errors="ignore").splitlines())
        except OSError:
            continue
        if line_count:
            changes[path] = set(range(1, line_count + 1))

    if target_path.is_file():
        return {path: lines for path, lines in changes.items() if path == target_path}
    return changes


def _is_within_target(path: Path, target: Path) -> bool:
    if target.is_file():
        return path == target
    try:
        path.relative_to(target)
    except ValueError:
        return False
    return True


def _validate_fail_on(fail_on: str | None) -> str | None:
    if fail_on is None:
        return None
    normalized = fail_on.upper()
    if normalized not in SEVERITY_ORDER:
        raise typer.BadParameter(
            "critical, high, medium veya low değerlerinden biri olmalı.",
            param_hint="'--fail-on'",
        )
    return normalized


def _fail_if_required(findings: list[dict], fail_on: str | None) -> None:
    threshold = _validate_fail_on(fail_on)
    if threshold is None:
        return
    if any(
        not finding.get("suppressed")
        and SEVERITY_ORDER.get(str(finding.get("severity", "")).upper(), 0)
        >= SEVERITY_ORDER[threshold]
        for finding in findings
    ):
        console.print(
            f"[bold red]CI eşiği aşıldı:[/bold red] "
            f"bastırılmamış {threshold} veya daha yüksek önem seviyesinde bulgu var."
        )
        raise typer.Exit(code=1)


def _pytest_working_directory(target: str) -> Path:
    path = Path(target).resolve()
    if path.is_file():
        path = path.parent
    for candidate in (path, *path.parents):
        if (candidate / "pyproject.toml").is_file():
            return candidate
    return Path.cwd()


def _verify_pytest(target: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "pytest"],
        cwd=_pytest_working_directory(target),
        capture_output=True,
        text=True,
        check=False,
    )


def _isolate_failed_test_patches(
    target: str,
    originals: dict[Path, str],
    patches_by_file: dict[Path, list[dict]],
) -> list[str]:
    for file_path, content in originals.items():
        file_path.write_text(content, encoding="utf-8")

    rejected = []
    for file_path, patches in patches_by_file.items():
        for patch in sorted(
            patches,
            key=lambda item: int(item.get("line", 0) or 0),
            reverse=True,
        ):
            before_patch = file_path.read_text(encoding="utf-8")
            applied, status = apply_patches(
                str(file_path),
                [patch],
                backup=False,
            )
            if not applied:
                rejected.append(f"{file_path.name}: {status}")
                continue
            try:
                result = _verify_pytest(target)
            except OSError as error:
                result = None
                reason = f"pytest çalıştırılamadı: {error}"
            else:
                reason = (
                    (result.stdout + "\n" + result.stderr).strip()[-1000:]
                    if result is not None
                    else "pytest sonucu alınamadı"
                )
            if result is None or result.returncode != 0:
                file_path.write_text(before_patch, encoding="utf-8")
                rejected.append(f"{file_path.name}: {reason}")
    return rejected


@app.command()
def config(
    model: str | None = typer.Option(None, "--model", "-m", help="İsteğe bağlı özel model adı")
):
    """API anahtarını ve yapay zeka sağlayıcısını yapılandırır."""
    console.print("\n[bold cyan]SecGuard Hızlı Kurulum[/bold cyan]")
    api_key = typer.prompt(
        "Groq, Gemini veya OpenRouter API Key yapıştırın (Yerel Ollama için boş bırakıp Enter'a basın)",
        default="",
        hide_input=True,
        show_default=False,
    )

    try:
        detected = detect_provider_from_key(api_key)
    except ValueError as e:
        console.print(f"[bold red]Hata:[/bold red] {e}")
        raise typer.Exit(code=1)

    selected_model = model if model else detected["model"]
    if not model and detected["provider"] == "groq":
        groq_models = detected.get("models", [])
        default_model = detected["model"]
        for index, available_model in enumerate(groq_models, start=1):
            console.print(f"  {index}) {available_model}")
        model_choice = typer.prompt(
            "Aktif Groq modelini numara veya model adıyla seçin",
            default=default_model,
            show_default=True,
        )
        if model_choice.isdigit():
            model_index = int(model_choice) - 1
            selected_model = (
                groq_models[model_index]
                if 0 <= model_index < len(groq_models)
                else ""
            )
        elif model_choice in groq_models:
            selected_model = model_choice
        else:
            selected_model = ""
        if not selected_model:
            console.print("[bold red]Hata:[/bold red] Seçilen model aktif listede bulunamadı.")
            raise typer.Exit(code=1)
    save_config(detected["provider"], detected["base_url"], detected["api_key"], selected_model)

    console.print(
        f"\n[bold green]Ayarlar kaydedildi![/bold green] "
        f"Algılanan Sağlayıcı: [bold]{detected['provider'].upper()}[/bold] | Model: [cyan]{selected_model}[/cyan]"
    )


app.command("setup", hidden=True)(config)


@app.command()
def scan(
    target: str = typer.Argument(".", help="Taranacak dosya veya klasör yolu"),
    ai: bool = typer.Option(True, "--ai/--no-ai", help="Yapay zeka doğrulamasını aç/kapat"),
    fix: bool = typer.Option(False, "--fix", help="Tespit edilen zafiyetleri dosyada otomatik düzelt"),
    local: bool = typer.Option(False, "--local", help="Analiz için yerel Ollama kullan"),
    report_format: str = typer.Option(
        "table",
        "--format",
        help="Rapor biçimi: table, json veya sarif",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Raporun yazılacağı dosya yolu",
    ),
    no_deps: bool = typer.Option(False, "--no-deps", help="Üçüncü parti bağımlılık taramasını kapat"),
    diff: bool = typer.Option(
        False,
        "--diff",
        help="Yalnızca Git'te değişmiş dosya ve satırları tara",
    ),
    history: bool = typer.Option(
        False,
        "--history",
        help="Git commit geçmişine eklenmiş gizli bilgileri tara",
    ),
    max_commits: int = typer.Option(
        50,
        "--max-commits",
        min=1,
        help="--history için incelenecek en fazla commit sayısı",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="Belirtilen seviyede veya üzerindeki bulguda çıkış kodu 1 döndür",
    ),
):
    """Kaynak kodları ve bağımlılıkları güvenlik açıklarına karşı tarar."""
    if report_format not in {"table", "json", "sarif", "text", "md"}:
        raise typer.BadParameter(
            "table, json veya sarif değerlerinden biri olmalı.",
            param_hint="'--format'",
        )
    fail_on = _validate_fail_on(fail_on)
    if history and max_commits < 1:
        raise typer.BadParameter("--max-commits en az 1 olmalı.", param_hint="'--max-commits'")

    table_mode = report_format in {"table", "text"}
    show_progress = table_mode or output is not None
    if show_progress:
        console.print(f"[bold cyan]Tarama başlatılıyor:[/bold cyan] {target}\n")

    def display_dependency_finding(finding: dict, destination: Console) -> None:
        version = str(finding["version"])
        version_spec = str(finding.get("version_spec", version))
        if version_spec != version:
            version = f"{version_spec} (sorgulanan: {version})"
        destination.print(
            f"[bold red][{finding['severity']}][/bold red] {finding['issue']} — "
            f"{finding['package']} {version} ({finding['ecosystem']}) "
            f"at {finding['file']}:{finding['line']}"
        )
        destination.print(finding["explanation"])
        if finding.get("fixed_version"):
            destination.print(f"Önerilen güvenli sürüm: {finding['fixed_version']}")

    def emit_report(findings: list[dict]) -> None:
        if report_format == "json":
            report = render_json_report(findings, target)
        elif report_format == "sarif":
            report = render_sarif_report(findings)
        elif report_format == "md":
            report = render_markdown_report(findings)
        elif report_format == "table":
            report = render_table_report(findings)
        else:
            report = render_text_report(findings)

        if output is not None:
            try:
                output.write_text(report, encoding="utf-8")
            except OSError as e:
                console.print(f"[bold red]Rapor yazılamadı:[/bold red] {e}")
                raise typer.Exit(code=1)
            console.print(f"[bold green]Rapor UTF-8 olarak kaydedildi:[/bold green] {output}")
        elif report_format in {"json", "sarif"}:
            sys.stdout.write(report)
        elif report_format != "text":
            console.print(report, markup=False, highlight=False)

    static_started = time.perf_counter()
    try:
        if diff:
            try:
                changed_lines = _git_changed_lines(Path(target))
            except ValueError as error:
                raise typer.BadParameter(str(error), param_hint="'--diff'") from error
            candidates = []
            scan_root = Path(target).resolve()
            for changed_file, changed_line_numbers in changed_lines.items():
                for finding in scan_directory(str(changed_file)):
                    if finding.get("line") not in changed_line_numbers:
                        continue
                    if scan_root.is_dir():
                        finding["file"] = str(changed_file.relative_to(scan_root))
                    candidates.append(finding)
        else:
            candidates = scan_directory(target)
    except FileNotFoundError as e:
        console.print(f"[bold red]Hata:[/bold red] {e}")
        raise typer.Exit(code=1)

    history_findings = []
    if history:
        try:
            history_findings = scan_git_history(target, max_commits=max_commits)
        except ValueError as error:
            console.print(f"[bold red]Git geçmişi taranamadı:[/bold red] {error}")
            raise typer.Exit(code=1)
        candidates.extend(history_findings)

    dependency_findings = [] if no_deps or diff else scan_dependencies(target)
    static_elapsed = time.perf_counter() - static_started
    candidates.extend(dependency_findings)
    code_candidates = [
        item for item in candidates
        if not item.get("is_dependency")
        and not item.get("is_history")
        and not item.get("suppressed")
    ]
    settings = None if local else load_config()
    if local:
        ai_provider = "ollama"
        ai_model = os.environ.get("SECGUARD_LOCAL_MODEL", "auto")
    elif settings:
        ai_provider = str(settings.get("provider", "unknown"))
        ai_model = str(settings.get("model", "unknown"))
    else:
        ai_provider, ai_model = "unconfigured", "none"

    def print_timing_summary(ai_elapsed: float = 0.0) -> None:
        destination = (
            console
            if table_mode or output is not None
            else diagnostic_console
        )
        destination.print(
            f"Statik: {static_elapsed:.1f}s | "
            f"AI ({ai_provider}/{ai_model}): {ai_elapsed:.1f}s",
            markup=False,
        )

    if not candidates:
        if output is not None or report_format in {"json", "sarif", "md"}:
            emit_report([])
        else:
            console.print("[bold green]Temiz! Şüpheli bir bulguya rastlanmadı.[/bold green]")
        print_timing_summary()
        return

    if not ai:
        for item in candidates:
            if item.get("suppressed"):
                destination = console if show_progress else diagnostic_console
                destination.print(
                    f"[dim][Susturuldu][/dim] {item.get('file', '?')}:{item.get('line', '?')} - "
                    f"{item.get('issue', 'Güvenlik bulgusu')}"
                )
                continue
            if item.get("is_dependency"):
                display_dependency_finding(item, console if show_progress else diagnostic_console)
            else:
                destination = console if show_progress else diagnostic_console
                history_commit = (
                    f" (commit {item['commit']})"
                    if item.get("commit")
                    else ""
                )
                destination.print(
                    f"[yellow][Ön Bulgu][/yellow] {item['file']}:{item['line']}"
                    f"{history_commit} - {item['issue']}"
                )
        if output is not None or report_format in {"json", "sarif", "md"}:
            if code_candidates and output is not None:
                console.print(
                    "[yellow]AI doğrulaması kapalı; rapor yalnızca doğrulanmış bağımlılık bulgularını içerir.[/yellow]"
                )
            emit_report([
                *dependency_findings,
                *history_findings,
                *(item for item in candidates if item.get("suppressed")),
            ])
        _fail_if_required(candidates, fail_on)
        print_timing_summary()
        return

    if code_candidates and not local and not settings:
        if not dependency_findings:
            console.print("[bold yellow]Uyarı:[/bold yellow] AI ayarları yapılmamış. Önce [bold]secguard config[/bold] çalıştırın.")
            raise typer.Exit(code=1)
        destination = console if show_progress else diagnostic_console
        destination.print(
            "[yellow]AI ayarları yok; kod bulguları doğrulanmadan bırakılıyor, "
            "OSV bağımlılık bulguları raporlanmaya devam ediyor.[/yellow]"
        )
        for item in code_candidates:
            destination.print(
                f"[yellow][Ön Bulgu][/yellow] {item['file']}:{item['line']} - {item['issue']}"
            )
        candidates = list(dependency_findings)
        code_candidates = []

    if show_progress and code_candidates:
        console.print(f"[dim]{len(code_candidates)} ön bulgu yapay zeka ile analiz ediliyor...[/dim]\n")

    verified_count = 0
    verified_findings = []
    patches_by_file: dict[Path, list[dict]] = {}
    ai_verdicts = {}
    ai_elapsed = 0.0

    if code_candidates:
        ai_started = time.perf_counter()
        try:
            if show_progress:
                with console.status("Dosya bazlı yapay zeka analizi yürütülüyor..."):
                    batch_verdicts = analyze_findings(code_candidates, local=local)
            else:
                with redirect_stdout(sys.stderr):
                    batch_verdicts = analyze_findings(code_candidates, local=local)
            ai_verdicts = {
                id(item): verdict
                for item, verdict in zip(code_candidates, batch_verdicts)
            }
            ai_elapsed = time.perf_counter() - ai_started
        except Exception as e:
            console.print(f"[bold red]AI Bağlantı Hatası:[/bold red] {e}")
            raise typer.Exit(code=1)

    for item in candidates:
        if item.get("suppressed"):
            verified_findings.append({**item, "suppressed": True})
            continue
        is_dependency = item.get("is_dependency", False)
        is_history = item.get("is_history", False)
        if is_dependency or is_history:
            verdict = item
        else:
            verdict = ai_verdicts.get(id(item))

        if verdict and not is_dependency:
            verdict = dict(verdict)
            if not verdict.get("fixed_code") and verdict.get("suggested_fix"):
                verdict["fixed_code"] = verdict["suggested_fix"]
            for code_key in ("fix", "fixed_code"):
                code = verdict.get(code_key)
                if isinstance(code, str):
                    verdict[code_key] = _normalize_fix_text(code)

        if verdict and verdict.get("is_vulnerable"):
            verified_count += 1
            verified_findings.append({
                **item,
                **verdict,
            })
            ext = Path(item["file"]).suffix.lstrip(".")
            lexer = ext if ext in {"py", "js", "php", "json"} else "python"
            destination = console if show_progress else diagnostic_console

            history_commit = f" (commit {item['commit']})" if item.get("commit") else ""
            header = (
                f"[{verdict['severity']}] {item['issue']} — "
                f"{item['file']}:{item['line']}{history_commit}"
            )
            if is_dependency:
                display_dependency_finding(item, destination)
            elif table_mode:
                console.print(Panel(f"[bold]Açıklama:[/bold] {verdict['explanation']}", title=header, border_style="red"))

            if (
                table_mode
                and not is_dependency
                and not item.get("is_binary")
                and verdict.get("fixed_code")
            ):
                console.print("[bold green]Önerilen Güvenli Kod:[/bold green]")
                console.print(Syntax(verdict["fixed_code"], lexer, theme="monokai", line_numbers=False, word_wrap=True))

            if fix:
                if is_dependency:
                    destination.print(
                        "[yellow]Bağımlılık güncellemeleri otomatik uygulanmaz; manifesti elle güncelleyin.[/yellow]"
                    )
                elif is_history:
                    destination.print(
                        "[yellow]Git geçmişindeki secret otomatik yamalanmadı; anahtarı iptal edin ve geçmişi temizleyin.[/yellow]"
                    )
                elif item.get("is_binary"):
                    console.print("[dim]Binary/APK dosyalar için otomatik kaynak kod yaması uygulanamaz.[/dim]")
                elif typer.confirm(f"\nBu düzeltme {item['file']} dosyasına uygulansın mı?"):
                    if (
                        isinstance(verdict.get("fixed_code"), str)
                        and verdict["fixed_code"].strip()
                        and verdict.get("patch_applicable") is not False
                    ):
                        target_file = Path(item["abs_path"])
                        patches_by_file.setdefault(target_file, []).append({
                            "line": item.get("line", 0),
                            "vulnerable_code": verdict.get("vulnerable_code") or item.get("code", ""),
                            "fixed_code": verdict.get("fixed_code", ""),
                        })
            if table_mode:
                console.print()

    for target_file, patches in patches_by_file.items():
        applied_indexes, status_msg = apply_patches(
            str(target_file),
            patches,
        )
        if applied_indexes:
            console.print(
                f"[bold green]{target_file.name}: {status_msg} "
                f"({len(applied_indexes)}/{len(patches)} yama)[/bold green]"
            )
        else:
            console.print(
                f"[bold yellow]{target_file.name}: {status_msg}[/bold yellow]"
            )

    if verified_count == 0 and table_mode:
        console.print("[bold green]Yapay zeka incelemesi tamamlandı: Gerçek bir zafiyet bulunmadı (yanlış alarmlar elendi).[/bold green]")

    if output is not None or report_format in {"json", "sarif", "md"}:
        emit_report(verified_findings)
    _fail_if_required(verified_findings, fail_on)
    print_timing_summary(ai_elapsed)


@app.command("fix")
def fix_command(
    target: str = typer.Argument(".", help="Yamalanacak dosya veya klasör yolu"),
    apply: bool = typer.Option(False, "--apply", help="Önizlemedeki yamaları dosyalara uygula"),
    verify_tests: bool = typer.Option(
        False,
        "--verify-tests",
        help="Yamaları uyguladıktan sonra pytest çalıştır; başarısızsa geri al",
    ),
    local: bool = typer.Option(False, "--local", help="Analiz için yerel Ollama kullan"),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="Belirtilen seviyede veya üzerindeki bulguda çıkış kodu 1 döndür",
    ),
):
    """Güvenlik yamaları üretir, diff gösterir ve isteğe bağlı uygular."""
    fail_on = _validate_fail_on(fail_on)
    if verify_tests and not apply:
        raise typer.BadParameter("--verify-tests için --apply da verilmelidir.")
    try:
        candidates = scan_directory(target)
    except FileNotFoundError as error:
        console.print(f"[bold red]Hata:[/bold red] {error}")
        raise typer.Exit(code=1)

    candidates = [
        item for item in candidates
        if not item.get("suppressed")
        and not item.get("is_binary")
    ]
    if not candidates:
        console.print("[green]Yamalanacak bulgu bulunamadı.[/green]")
        return

    verdicts: list[dict | None] = [None] * len(candidates)
    missing_indexes = []
    for index, finding in enumerate(candidates):
        fixed_code = finding.get("fixed_code") or finding.get("suggested_fix")
        if type(finding.get("is_vulnerable")) is bool and (
            not finding["is_vulnerable"]
            or (
                isinstance(fixed_code, str)
                and fixed_code.strip()
                and finding.get("patch_applicable") is not False
            )
        ):
            cached = dict(finding)
            cached["fixed_code"] = fixed_code or ""
            cached["suggested_fix"] = fixed_code or ""
            verdicts[index] = cached
        else:
            missing_indexes.append(index)

    if missing_indexes:
        try:
            new_verdicts = analyze_findings(
                [candidates[index] for index in missing_indexes],
                local=local,
            )
        except Exception as error:
            console.print(f"[bold red]AI analiz hatası:[/bold red] {error}")
            raise typer.Exit(code=1)
        for index, verdict in zip(missing_indexes, new_verdicts):
            verdicts[index] = verdict

    verified = []
    patches_applied: dict[Path, str] = {}
    patches_by_file: dict[Path, list[dict]] = {}
    patch_failed = False
    for finding, verdict in zip(candidates, verdicts):
        if not verdict or verdict.get("is_vulnerable") is not True:
            continue
        item = {**finding, **verdict}
        verified.append(item)
        fixed_code = item.get("fixed_code") or item.get("suggested_fix")
        vulnerable_code = item.get("vulnerable_code") or finding.get("code", "")
        if (
            not isinstance(fixed_code, str)
            or not fixed_code.strip()
            or item.get("patch_applicable") is False
        ):
            console.print(
                f"[yellow]Uygulanabilir yama yok:[/yellow] "
                f"{finding.get('file')}:{finding.get('line')}"
            )
            continue

        file_path = Path(str(finding.get("abs_path", "")))
        if not file_path.is_file():
            console.print(f"[yellow]Hedef dosya bulunamadı:[/yellow] {finding.get('file')}")
            patch_failed = patch_failed or apply
            continue
        patches_by_file.setdefault(file_path, []).append({
            "line": finding.get("line", 0),
            "vulnerable_code": str(vulnerable_code),
            "fixed_code": fixed_code,
        })

    for file_path, patches in patches_by_file.items():
        preview_indexes, diff = preview_patches(
            str(file_path),
            patches,
            validate=not apply,
        )
        if not preview_indexes:
            console.print(f"[yellow]Yama önizlemesi oluşturulamadı:[/yellow] {diff}")
            patch_failed = patch_failed or apply
            continue
        if diff:
            console.print(diff, markup=False, highlight=False)
        if not apply:
            continue

        original_content = file_path.read_text(encoding="utf-8")
        applied_indexes, status = apply_patches(
            str(file_path),
            patches,
            backup=False,
        )
        if applied_indexes:
            patches_applied.setdefault(file_path, original_content)
            console.print(
                f"[green]{file_path.name}: {status} "
                f"({len(applied_indexes)}/{len(patches)} yama)[/green]"
            )
        else:
            patch_failed = True
            console.print(f"[yellow]Yama uygulanmadı:[/yellow] {status}")

    if verify_tests and patches_applied:
        try:
            test_result = _verify_pytest(target)
        except OSError as error:
            test_result = None
            console.print(f"[red]pytest çalıştırılamadı:[/red] {error}")
        if test_result is None or test_result.returncode != 0:
            rejected = _isolate_failed_test_patches(
                target,
                patches_applied,
                patches_by_file,
            )
            console.print(
                "[bold yellow]Toplu pytest doğrulaması başarısız; yamalar tek tek "
                "denenerek başarısız olanlar geri alındı.[/bold yellow]"
            )
            if test_result is not None:
                details = (test_result.stdout + "\n" + test_result.stderr).strip()
                if details:
                    console.print(details[-6000:], markup=False, highlight=False)
            for rejection in rejected:
                console.print(f"[yellow]Geri alındı:[/yellow] {rejection}")
            patch_failed = patch_failed or bool(rejected)
        else:
            console.print("[green]pytest başarılı; yamalar korundu.[/green]")

    if not apply and not verified:
        console.print("[green]AI doğrulamasından geçen yama bulunamadı.[/green]")
    if apply and not patches_applied and verified:
        patch_failed = True
    _fail_if_required(verified, fail_on)
    if patch_failed:
        raise typer.Exit(code=1)




if __name__ == "__main__":
    app()
