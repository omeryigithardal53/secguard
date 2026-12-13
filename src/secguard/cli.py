from contextlib import redirect_stdout
import inspect
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Optional
import typer
from typer.core import TyperCommand
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from secguard.scanner import (
    DEFAULT_MAX_FILE_SIZE,
    finding_cwe_ids,
    filter_findings_by_changed_lines,
    normalize_cwe_id,
    scan_directory,
    scan_git_history,
    ensure_finding_severity,
)
from secguard.patcher import apply_patches, preview_patches
from secguard.config import (
    BaselineManager,
    ProjectConfig,
    detect_provider_from_key,
    save_config,
    load_config,
)
from secguard.rules_loader import (
    CustomRule,
    discover_default_rule_paths,
    load_custom_rules,
)
from secguard.ai_engine import (
    AIUnavailableError,
    analyze_finding,
    analyze_findings,
)
from secguard.cache import ScanCache
from secguard.reporter import (
    render_json_report,
    render_markdown_report,
    render_sarif_report,
    render_table_report,
    render_text_report,
)
from secguard.html_report import render_html_report
from secguard.dependency_scanner import scan_dependencies

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="SecGuard - AI-assisted static application security testing (SAST) CLI.",
)


class OptionalDiffCommand(TyperCommand):
    def parse_args(self, ctx, args):
        normalized_args = []
        for index, arg in enumerate(args):
            normalized_args.append(arg)
            if arg == "--diff" and (
                index == len(args) - 1 or args[index + 1].startswith("-")
            ):
                normalized_args.append("HEAD")
        return super().parse_args(ctx, normalized_args)


from importlib.metadata import version as _pkg_version

def _version_cb(v: bool) -> None:
    if v:
        typer.echo("SecGuard v" + _pkg_version("secguard"))
        raise typer.Exit()

@app.callback()
def _main_cb(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_cb,
        is_eager=True,
        help="Show version information.",
    ),
) -> None:
    pass

console = Console()
diagnostic_console = Console(stderr=True)
SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _normalize_fix_text(value: str) -> str:
    return value.replace("\\n", "\n")


def _git_changed_lines(target: Path, base_ref: str = "HEAD") -> dict[Path, set[int]]:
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
    except (OSError, subprocess.CalledProcessError) as error:
        raise ValueError(
            "The target is not inside a Git repository; --diff requires a Git repository."
        ) from error

    try:
        has_head = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=repository_root,
            capture_output=True,
            text=True,
        ).returncode == 0
        diff_args = ["git", "diff", "--no-ext-diff", "--no-renames", "--unified=0"]
        if has_head or base_ref != "HEAD":
            diff = subprocess.run(
                [*diff_args, base_ref, "--"],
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
        raise ValueError(
            f"Could not read the Git diff from '{base_ref}': {error}"
        ) from error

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
            "Must be one of: critical, high, medium, low.",
            param_hint="'--fail-on'",
        )
    return normalized


def _parse_cwe_options(values: list[str] | None, option: str) -> set[str]:
    normalized = set()
    invalid = []
    for value in values or []:
        for token in value.split(","):
            token = token.strip()
            if not token:
                continue
            cwe = normalize_cwe_id(token)
            if cwe is None:
                invalid.append(token)
            else:
                normalized.add(cwe)
    if invalid:
        raise typer.BadParameter(
            "Expected CWE identifiers such as CWE-78, CWE-89; invalid: "
            + ", ".join(invalid),
            param_hint=f"'{option}'",
        )
    return normalized


def _matches_cwe_filters(
    finding: dict,
    include_cwes: set[str],
    exclude_cwes: set[str],
    verdict: dict | None = None,
) -> bool:
    merged = {**finding, **(verdict or {})}
    if verdict and not finding_cwe_ids(verdict):
        merged["cwe"] = finding.get("cwe")
    found_cwes = finding_cwe_ids(merged)
    return (
        (not include_cwes or bool(found_cwes & include_cwes))
        and not bool(found_cwes & exclude_cwes)
    )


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
            "[bold red]CI threshold exceeded:[/bold red] "
            f"unsuppressed findings meet or exceed severity {threshold}."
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
                reason = f"Could not run pytest: {error}"
            else:
                reason = (
                    (result.stdout + "\n" + result.stderr).strip()[-1000:]
                    if result is not None
                    else "No pytest result was available."
                )
            if result is None or result.returncode != 0:
                file_path.write_text(before_patch, encoding="utf-8")
                rejected.append(f"{file_path.name}: {reason}")
    return rejected


@app.command(help="Configure the API key and AI provider.")
def config(
    model: str | None = typer.Option(
        None,
        "--model",
        "-m",
        help="Optional custom model name.",
    )
):
    """Configure the API key and AI provider."""
    console.print("[bold cyan]\nSecGuard Quick Setup[/bold cyan]")
    api_key = typer.prompt(
        "Paste a Groq, Gemini, or OpenRouter API key (leave empty and press Enter for local Ollama)",
        default="",
        hide_input=True,
        show_default=False,
    )

    try:
        detected = detect_provider_from_key(api_key)
    except ValueError as e:
        console.print(f"[bold red]Error:[/bold red] {e}")
        raise typer.Exit(code=1)

    selected_model = model if model else detected["model"]
    if not model and detected["provider"] == "groq":
        groq_models = detected.get("models", [])
        default_model = detected["model"]
        for index, available_model in enumerate(groq_models, start=1):
            console.print(f"  {index}) {available_model}")
        model_choice = typer.prompt(
            "Choose an active Groq model by number or model name",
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
            console.print("Selected model is not in the active model list.")
            raise typer.Exit(code=1)
    save_config(detected["provider"], detected["base_url"], detected["api_key"], selected_model)

    console.print(
        f"\nSettings saved! Provider: [bold]{detected['provider'].upper()}[/bold] "
        f"| Model: [cyan]{selected_model}[/cyan]"
    )


app.command("setup", hidden=True)(config)


@app.command(
    cls=OptionalDiffCommand,
    help="Scan source code and dependencies for security vulnerabilities.",
    context_settings={"allow_extra_args": True},
)
def scan(
    ctx: typer.Context,
    target: str = typer.Argument(".", help="File or directory to scan."),
    ai: Optional[bool] = typer.Option(None, "--ai/--no-ai", help="Enable or disable AI verification."),
    fix: bool = typer.Option(False, "--fix", help="Automatically fix detected vulnerabilities in files."),
    local: bool = typer.Option(False, "--local", help="Use local Ollama for analysis."),
    report_format: str = typer.Option(
        "table",
        "--format",
        help="Report format: table, json, sarif, text, md, or html.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Path to write the report to.",
    ),
    no_deps: bool = typer.Option(
        False,
        "--no-deps",
        help="Disable third-party dependency scanning.",
    ),
    include_tests: bool = typer.Option(
        False,
        "--include-tests",
        help="Include test, spec, Cypress, and end-to-end files in the scan.",
    ),
    no_cache: bool = typer.Option(
        False,
        "--no-cache",
        help="Disable reading and writing the local .secguard-cache.json cache.",
    ),
    max_file_size: int = typer.Option(
        None,
        "--max-file-size",
        min=0,
        help="Skip files larger than this many bytes; use 0 to disable this limit.",
    ),
    workers: int = typer.Option(
        None,
        "--workers",
        min=1,
        help="Number of worker threads used for file scanning.",
    ),
    rules: list[Path] | None = typer.Option(
        None,
        "--rules",
        help="YAML custom-rules file or directory; repeat to load multiple paths.",
    ),
    no_default_rules: bool = typer.Option(
        False,
        "--no-default-rules",
        help="Do not load .secguard-rules.yml or .secguard/rules/ automatically.",
    ),
    config: Optional[Path] = typer.Option(
        None,
        "--config",
        help="Path to a project YAML configuration file.",
    ),
    min_severity: Optional[str] = typer.Option(
        None,
        "--min-severity",
        help="Only report findings at or above LOW, MEDIUM, HIGH, or CRITICAL.",
    ),
    diff: Optional[str] = typer.Option(None, "--diff", help="Scan only changed Git files and lines; optionally provide a base ref (default: HEAD)."),
    history: bool = typer.Option(
        False,
        "--history",
        help="Scan Git commit history for added secrets.",
    ),
    max_commits: int = typer.Option(
        50,
        "--max-commits",
        min=1,
        help="Maximum commits to inspect with --history.",
    ),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="Exit with status 1 when a finding meets or exceeds this severity.",
    ),
    cwe: list[str] | None = typer.Option(
        None,
        "--cwe",
        help="Include findings with these CWE identifiers; repeat or comma-separate values.",
    ),
    exclude_cwe: list[str] | None = typer.Option(
        None,
        "--exclude-cwe",
        help="Exclude findings with these CWE identifiers; repeat or comma-separate values.",
    ),
    baseline: Optional[Path] = typer.Option(
        None,
        "--baseline",
        help="Path to a baseline JSON file; suppresses pre-existing findings.",
    ),
    update_baseline: Optional[Path] = typer.Option(
        None,
        "--update-baseline",
        help="Write current findings to the specified baseline JSON file.",
    ),
):
    """Scan source code and dependencies for security vulnerabilities."""
    include_cwes = _parse_cwe_options(cwe, "--cwe")
    exclude_cwes = _parse_cwe_options(exclude_cwe, "--exclude-cwe")
    diff_base = diff or "HEAD"
    if ctx.args and diff is not None:
        raise typer.BadParameter(
            "--diff accepts at most one base reference.",
            param_hint="'--diff'",
        )
    elif ctx.args:
        raise typer.BadParameter(
            "Unexpected argument.",
            param_hint="scan",
        )

    if report_format not in {"table", "json", "sarif", "text", "md", "html"}:
        raise typer.BadParameter(
            "Must be one of: table, json, sarif, text, md, html.",
            param_hint="'--format'",
        )
    target_path = Path(target).resolve()
    project_root = target_path if target_path.is_dir() else target_path.parent
    try:
        project_config = ProjectConfig.load(project_root, config_path=config)
    except ValueError as error:
        console.print(f"[bold red]Could not load project configuration:[/bold red] {error}")
        raise typer.Exit(code=1) from error
    try:
        automatic_rule_paths = (
            []
            if no_default_rules
            else discover_default_rule_paths(project_root)
        )
        external_rules: list[CustomRule] = load_custom_rules(
            [
                *project_config.rules_file,
                *automatic_rule_paths,
                *(rules or []),
            ]
        )
    except ValueError as error:
        console.print(f"[bold red]Could not load custom rules:[/bold red] {error}")
        raise typer.Exit(code=1) from error
    max_file_size = (
        max_file_size
        if max_file_size is not None
        else project_config.max_file_size
        if project_config.max_file_size is not None
        else DEFAULT_MAX_FILE_SIZE
    )
    workers = (
        workers
        if workers is not None
        else project_config.workers
        if project_config.workers is not None
        else min(8, os.cpu_count() or 4)
    )
    ai = ai if ai is not None else not bool(project_config.no_ai)
    min_severity = (
        min_severity
        if min_severity is not None
        else project_config.min_severity
    )
    if min_severity is not None:
        min_severity = min_severity.upper()
        if min_severity not in SEVERITY_ORDER:
            raise typer.BadParameter(
                "Must be LOW, MEDIUM, HIGH, or CRITICAL.",
                param_hint="'--min-severity'",
            )
    fail_on = _validate_fail_on(
        fail_on if fail_on is not None else project_config.fail_on
    )
    if history and max_commits < 1:
        raise typer.BadParameter(
            "--max-commits must be at least 1.",
            param_hint="'--max-commits'",
        )

    table_mode = report_format == "table"
    show_progress = table_mode or output is not None
    if show_progress:
        console.print(f"[bold cyan]Starting scan:[/bold cyan] {target}\n")

    def display_dependency_finding(finding: dict, destination: Console) -> None:
        version = str(finding["version"])
        version_spec = str(finding.get("version_spec", version))
        if version_spec != version:
            version = (
                f"{version_spec}"
                f" (queried: {version})"
            )
        destination.print(
            f"[bold red][{finding['severity']}][/bold red] {finding['issue']} — "
            f"{finding['package']} {version} ({finding['ecosystem']}) "
            + f"at {finding['file']}:{finding['line']}"
        )
        destination.print(finding["explanation"])
        if finding.get("fixed_version"):
            destination.print(
                f"Recommended safe version: {finding['fixed_version']}"
            )

    def emit_report(findings: list[dict]) -> None:
        if report_format == "json":
            report = render_json_report(findings, target)
        elif report_format == "sarif":
            report = render_sarif_report(findings)
        elif report_format == "md":
            report = render_markdown_report(findings)
        elif report_format == "html":
            report = render_html_report(findings, target)
        elif report_format == "table":
            report = render_table_report(findings)
        else:
            report = render_text_report(findings)

        if output is not None:
            try:
                output.write_text(report, encoding="utf-8")
            except OSError as e:
                console.print(f"[bold red]Could not write report:[/bold red] {e}")
                raise typer.Exit(code=1)
            console.print(f"[bold green]Report saved as UTF-8:[/bold green] {output}")
        elif report_format == "html":
            typer.echo(report)
        elif report_format in {"json", "sarif", "text"}:
            sys.stdout.write(report)
        elif report_format != "text":
            console.print(report, markup=False, highlight=False)

    def scan_target(path: str) -> list[dict]:
        scanner_parameters = inspect.signature(scan_directory).parameters.values()
        supports_cache = any(
            (
                parameter.name == "use_cache"
                and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
            )
            or parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in scanner_parameters
        )
        supports_baseline = any(
            (
                parameter.name == "baseline_fingerprints"
                and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
            )
            or parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in scanner_parameters
        )
        supports_max_file_size = any(
            (
                parameter.name == "max_file_size"
                and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
            )
            or parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in scanner_parameters
        )
        supports_workers = any(
            (
                parameter.name == "workers"
                and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
            )
            or parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in scanner_parameters
        )
        supports_project_config = any(
            (
                parameter.name == "project_config"
                and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
            )
            or parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in scanner_parameters
        )
        supports_external_rules = any(
            (
                parameter.name == "external_rules"
                and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
            )
            or parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in scanner_parameters
        )
        supports_include_tests = any(
            (
                parameter.name == "include_tests"
                and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
            )
            or parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in scanner_parameters
        )
        scan_options = {}
        if supports_cache:
            scan_options["use_cache"] = not no_cache
        if supports_baseline:
            scan_options["baseline_fingerprints"] = baseline_fingerprints
        if supports_max_file_size:
            scan_options["max_file_size"] = max_file_size
        if supports_workers:
            scan_options["workers"] = workers
        if supports_project_config:
            scan_options["project_config"] = project_config
        if supports_external_rules:
            scan_options["external_rules"] = external_rules
        if supports_include_tests:
            scan_options["include_tests"] = include_tests
        return scan_directory(path, **scan_options)

    baseline_manager = BaselineManager()
    baseline_fingerprints = None
    if baseline is not None:
        try:
            baseline_fingerprints = set(
                baseline_manager.load_fingerprints(baseline)
            )
        except (OSError, ValueError) as error:
            console.print(f"[bold red]Could not apply baseline:[/bold red] {error}")
            raise typer.Exit(code=1) from error

    def is_baseline_finding(finding: dict) -> bool:
        return (
            baseline_fingerprints is not None
            and baseline_manager.compute_fingerprint(finding) in baseline_fingerprints
        )

    def filter_baseline(findings: list[dict]) -> list[dict]:
        if baseline is None:
            return findings
        try:
            return baseline_manager.filter_new_findings(baseline, findings)
        except (OSError, ValueError) as error:
            console.print(f"[bold red]Could not apply baseline:[/bold red] {error}")
            raise typer.Exit(code=1) from error

    static_started = time.perf_counter()
    all_candidates = []
    try:
        if diff is not None:
            try:
                changed_lines = _git_changed_lines(Path(target), diff_base)
            except ValueError as error:
                raise typer.BadParameter(
                    str(error),
                    param_hint="'--diff'",
                ) from error
            candidates = []
            scan_root = Path(target).resolve()
            for changed_file, changed_line_numbers in changed_lines.items():
                scanned_file_findings = scan_target(str(changed_file))
                for finding in scanned_file_findings:
                    if scan_root.is_dir():
                        finding["file"] = str(changed_file.relative_to(scan_root))
                file_findings = filter_baseline(scanned_file_findings)
                filtered_findings = filter_findings_by_changed_lines(
                    file_findings,
                    {changed_file: changed_line_numbers},
                    scan_root if scan_root.is_dir() else scan_root.parent,
                )
                all_candidates.extend(
                    filter_findings_by_changed_lines(
                        scanned_file_findings,
                        {changed_file: changed_line_numbers},
                        scan_root if scan_root.is_dir() else scan_root.parent,
                    )
                )
                candidates.extend(filtered_findings)
        else:
            all_candidates = scan_target(target)
            candidates = filter_baseline(all_candidates)
    except FileNotFoundError as e:
        console.print(f"[bold red]Error:[/bold red] {e}")
        raise typer.Exit(code=1)
    except ValueError as error:
        console.print(f"[bold red]Could not scan target:[/bold red] {error}")
        raise typer.Exit(code=1) from error

    history_findings = []
    if history:
        try:
            scanned_history = scan_git_history(target, max_commits=max_commits)
        except ValueError as error:
            console.print(f"[bold red]Could not scan Git history:[/bold red] {error}")
            raise typer.Exit(code=1)
        all_candidates.extend(scanned_history)
        history_findings = filter_baseline(scanned_history)
        candidates.extend(history_findings)

    scanned_dependencies = [] if no_deps or diff else scan_dependencies(target)
    static_elapsed = time.perf_counter() - static_started
    all_candidates.extend(scanned_dependencies)
    dependency_findings = filter_baseline(scanned_dependencies)
    candidates.extend(dependency_findings)
    for item in all_candidates:
        if not item.get("is_dependency") and not item.get("is_history"):
            ensure_finding_severity(item)
    if min_severity is not None:
        minimum = SEVERITY_ORDER[min_severity]
        all_candidates = [
            item for item in all_candidates
            if SEVERITY_ORDER.get(str(item.get("severity", "")).upper(), 0) >= minimum
        ]
        candidates = [
            item for item in candidates
            if SEVERITY_ORDER.get(str(item.get("severity", "")).upper(), 0) >= minimum
        ]
    if update_baseline is not None:
        try:
            BaselineManager.save_baseline(update_baseline, all_candidates)
        except OSError as error:
            console.print(f"[bold red]Could not write baseline:[/bold red] {error}")
            raise typer.Exit(code=1) from error
    dependency_findings = [
        item for item in candidates if item.get("is_dependency")
    ]
    history_findings = [
        item for item in candidates if item.get("is_history")
    ]
    if not ai and (include_cwes or exclude_cwes):
        candidates = [
            item for item in candidates
            if _matches_cwe_filters(item, include_cwes, exclude_cwes)
        ]
        dependency_findings = [
            item for item in candidates if item.get("is_dependency")
        ]
        history_findings = [
            item for item in candidates if item.get("is_history")
        ]
    target_path = Path(target).resolve()
    cache_root = target_path if target_path.is_dir() else target_path.parent
    scan_cache = None if no_cache else ScanCache(cache_root)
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
            f"Static: {static_elapsed:.1f}s | "
            f"AI ({ai_provider}/{ai_model}): {ai_elapsed:.1f}s",
            markup=False,
        )

    if not candidates:
        if output is not None or report_format in {"json", "sarif", "md", "html"}:
            emit_report([])
        else:
            console.print("[bold green]Clean! No suspicious findings were detected.[/bold green]")
        print_timing_summary()
        return

    if not ai:
        for item in candidates:
            if is_baseline_finding(item):
                continue
            if item.get("suppressed"):
                destination = console if show_progress else diagnostic_console
                destination.print(
                    "[dim][Suppressed][/dim] "
                    f"{item.get('file', '?')}:{item.get('line', '?')} - "
                    f"{item.get('issue', 'Security finding')}"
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
                    f"[yellow][Preliminary finding][/yellow] {item['file']}:{item['line']}"
                    f"{history_commit} - {item['issue']}"
                )
        if output is not None or report_format in {
            "json", "sarif", "text", "md", "html",
        }:
            if code_candidates and output is not None:
                console.print(
                    "[yellow]AI verification is disabled; code findings are included as unverified.[/yellow]"
                )
            report_findings = [
                *dependency_findings,
                *history_findings,
                *(
                    {**item, "ai_verified": False}
                    for item in candidates
                    if not item.get("is_dependency") and not item.get("is_history")
                ),
            ]
            emit_report(report_findings)
        _fail_if_required(candidates, fail_on)
        print_timing_summary()
        return

    if code_candidates and not local and not settings:
        if not dependency_findings:
            console.print(
                "[bold yellow]Warning:[/bold yellow] AI is not configured. "
                "Run [bold]secguard config[/bold] first."
            )
            raise typer.Exit(code=1)
        destination = console if show_progress else diagnostic_console
        destination.print(
            "[yellow]AI is not configured; code findings remain unverified while "
            "OSV dependency findings are still reported.[/yellow]"
        )
        for item in code_candidates:
            if is_baseline_finding(item):
                continue
            destination.print(
                "[yellow][Preliminary finding][/yellow] "
                f"{item['file']}:{item['line']} - {item['issue']}"
            )
        candidates = list(dependency_findings)
        code_candidates = []

    if show_progress and code_candidates:
        console.print(
            f"[dim]{len(code_candidates)} preliminary findings are being analyzed "
            "with AI...[/dim]\n"
        )

    verified_count = 0
    unverified_count = 0
    verified_findings = []
    patches_by_file: dict[Path, list[dict]] = {}
    ai_verdicts = {}
    ai_elapsed = 0.0

    if code_candidates:
        analyzer_parameters = inspect.signature(analyze_findings).parameters.values()
        supports_cache = any(
            (
                parameter.name == "cache"
                and parameter.kind is not inspect.Parameter.POSITIONAL_ONLY
            )
            or parameter.kind is inspect.Parameter.VAR_KEYWORD
            for parameter in analyzer_parameters
        )

        def analyze_code_candidates():
            if supports_cache:
                return analyze_findings(
                    code_candidates,
                    local=local,
                    cache=scan_cache,
                )
            return analyze_findings(code_candidates, local=local)

        ai_started = time.perf_counter()
        try:
            if show_progress:
                with console.status("Running file-based AI analysis..."):
                    batch_verdicts = analyze_code_candidates()
            else:
                with redirect_stdout(sys.stderr):
                    batch_verdicts = analyze_code_candidates()
            ai_verdicts = {
                id(item): verdict
                for item, verdict in zip(code_candidates, batch_verdicts)
            }
            ai_elapsed = time.perf_counter() - ai_started
        except AIUnavailableError as e:
            destination = console if show_progress else diagnostic_console
            destination.print(
                f"[bold yellow]Warning:[/bold yellow] {e} "
                "Skipping AI triage and returning static scan results."
            )
            if show_progress:
                for item in code_candidates:
                    if is_baseline_finding(item):
                        continue
                    destination.print(
                        "[yellow][Preliminary finding][/yellow] "
                        f"{item['file']}:{item['line']} - {item['issue']}"
                    )
                for item in dependency_findings:
                    if not is_baseline_finding(item):
                        display_dependency_finding(item, destination)
            if output is not None or report_format in {"json", "sarif", "md", "html", "text"}:
                report_findings = [
                    *dependency_findings,
                    *history_findings,
                    *(
                        {**item, "ai_verified": False}
                        for item in candidates
                        if not item.get("is_dependency") and not item.get("is_history")
                    ),
                ]
                emit_report(report_findings)
            _fail_if_required(candidates, fail_on)
            print_timing_summary()
            return
        except Exception as e:
            console.print(f"[bold red]AI connection error:[/bold red] {e}")
            raise typer.Exit(code=1)

    if ai and (include_cwes or exclude_cwes):
        candidates = [
            item for item in candidates
            if _matches_cwe_filters(
                item,
                include_cwes,
                exclude_cwes,
                ai_verdicts.get(id(item)),
            )
        ]

    for item in candidates:
        if is_baseline_finding(item):
            continue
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
                console.print(
                    Panel(
                        f"[bold]Description:[/bold] {verdict['explanation']}",
                        title=header,
                        border_style="red",
                    )
                )

            if (
                table_mode
                and not is_dependency
                and not item.get("is_binary")
                and verdict.get("fixed_code")
            ):
                console.print("[bold green]Recommended safe code:[/bold green]")
                console.print(Syntax(verdict["fixed_code"], lexer, theme="monokai", line_numbers=False, word_wrap=True))

            if fix:
                if is_dependency:
                    destination.print(
                        "[yellow]Dependency updates are not applied automatically; "
                        "update the manifest manually.[/yellow]"
                    )
                elif is_history:
                    destination.print(
                        "[yellow]Secrets in Git history are not patched automatically; "
                        "revoke the key and clean the history.[/yellow]"
                    )
                elif item.get("is_binary"):
                    console.print(
                        "[dim]Automatic source-code patching is not available for "
                        "binary/APK files.[/dim]"
                    )
                elif typer.confirm(
                    f"\nApply this fix to {item['file']}?"
                ):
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
        elif verdict is None and not is_dependency:
            unverified_count += 1
            destination = console if show_progress else diagnostic_console
            destination.print(
                "[yellow][Unverified finding][/yellow] "
                f"{item.get('file', '?')}:{item.get('line', '?')} - "
                f"{item.get('issue', 'Security finding')}. "
                "AI could not validate the response; the finding is retained."
            )
            verified_findings.append({
                **item,
                "ai_verification": "unverified",
                "triage": "Unverified",
                "explanation": (
                    "AI could not validate the response; this remains a preliminary finding."
                ),
            })

    for target_file, patches in patches_by_file.items():
        applied_indexes, status_msg = apply_patches(
            str(target_file),
            patches,
        )
        if applied_indexes:
            console.print(
                f"[bold green]{target_file.name}: {status_msg} "
                f"({len(applied_indexes)}/{len(patches)} patches)[/bold green]"
            )
        else:
            console.print(
                f"[bold yellow]{target_file.name}: {status_msg}[/bold yellow]"
            )

    if verified_count == 0 and unverified_count == 0 and table_mode:
        console.print(
            "[bold green]AI review complete: no real vulnerabilities found "
            "(false positives were removed).[/bold green]"
        )

    if output is not None or report_format in {"json", "sarif", "md", "html"}:
        emit_report(verified_findings)
    _fail_if_required(verified_findings, fail_on)
    print_timing_summary(ai_elapsed)


@app.command(
    "fix",
    help="Generate security patches, show diffs, and optionally apply them.",
)
def fix_command(
    target: str = typer.Argument(".", help="File or directory to patch."),
    apply: bool = typer.Option(
        False,
        "--apply",
        help="Apply the previewed patches to files.",
    ),
    export_patch: Optional[Path] = typer.Option(
        None,
        "--export-patch",
        help="Write applicable patches to a git apply-compatible unified diff.",
    ),
    verify_tests: bool = typer.Option(
        False,
        "--verify-tests",
        help="Run pytest after applying patches and roll back if it fails.",
    ),
    local: bool = typer.Option(False, "--local", help="Use local Ollama for analysis."),
    fail_on: str | None = typer.Option(
        None,
        "--fail-on",
        help="Exit with status 1 when a finding meets or exceeds this severity.",
    ),
):
    """Generate security patches, display diffs, and optionally apply them."""
    fail_on = _validate_fail_on(fail_on)
    if verify_tests and not apply:
        raise typer.BadParameter("--verify-tests requires --apply.")
    source_paths: set[Path] = set()
    initial_target = Path(target).resolve()
    if initial_target.is_file():
        source_paths.add(initial_target)

    def write_patch_export(diffs: list[str]) -> None:
        if export_patch is None:
            return
        export_path = export_patch.resolve()
        if export_path in {path.resolve() for path in source_paths}:
            console.print(
                "[bold red]Patch export path must not overwrite a target file.[/bold red]"
            )
            raise typer.Exit(code=1)
        contents = "\n".join(diff.rstrip("\n") for diff in diffs)
        if contents:
            contents += "\n"
        try:
            export_path.write_text(contents, encoding="utf-8")
        except OSError as error:
            console.print(f"[bold red]Could not write patch export:[/bold red] {error}")
            raise typer.Exit(code=1)
        console.print(f"[green]Patch exported to {export_path}.[/green]")

    try:
        candidates = scan_directory(target)
    except FileNotFoundError as error:
        console.print(f"[bold red]Error:[/bold red] {error}")
        raise typer.Exit(code=1)

    candidates = [
        item for item in candidates
        if not item.get("suppressed")
        and not item.get("is_binary")
    ]
    source_paths.update(
        Path(str(item["abs_path"]))
        for item in candidates
        if item.get("abs_path")
    )
    if not candidates:
        console.print("[green]No findings to patch.[/green]")
        write_patch_export([])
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
            console.print(f"[bold red]AI analysis error:[/bold red] {error}")
            raise typer.Exit(code=1)
        for index, verdict in zip(missing_indexes, new_verdicts):
            verdicts[index] = verdict

    verified = []
    patches_applied: dict[Path, str] = {}
    patches_by_file: dict[Path, list[dict]] = {}
    exported_diffs: list[str] = []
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
                f"[yellow]No applicable patch:[/yellow] "
                f"{finding.get('file')}:{finding.get('line')}"
            )
            continue

        file_path = Path(str(finding.get("abs_path", "")))
        if not file_path.is_file():
            console.print(
                f"[yellow]Target file not found:[/yellow] {finding.get('file')}"
            )
            patch_failed = patch_failed or apply
            continue
        source_paths.add(file_path)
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
            console.print(f"[yellow]Could not create patch preview:[/yellow] {diff}")
            patch_failed = patch_failed or apply
            continue
        if diff:
            console.print(diff, markup=False, highlight=False)
            if export_patch is not None:
                try:
                    repository = subprocess.run(
                        ["git", "-C", str(file_path.parent), "rev-parse", "--show-toplevel"],
                        check=True,
                        capture_output=True,
                        text=True,
                    ).stdout.strip()
                    relative_path = file_path.resolve().relative_to(
                        Path(repository).resolve()
                    ).as_posix()
                except (OSError, subprocess.CalledProcessError, ValueError):
                    fallback_root = Path(target).resolve()
                    if not fallback_root.is_dir():
                        fallback_root = fallback_root.parent
                    try:
                        relative_path = file_path.resolve().relative_to(
                            fallback_root
                        ).as_posix()
                    except ValueError:
                        relative_path = os.path.relpath(
                            file_path.resolve(),
                            fallback_root,
                        ).replace(os.sep, "/")
                diff_lines = diff.splitlines()
                if len(diff_lines) >= 2:
                    diff_lines[0] = f"--- a/{relative_path}"
                    diff_lines[1] = f"+++ b/{relative_path}"
                    exported_diffs.append("\n".join(diff_lines))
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
                f"({len(applied_indexes)}/{len(patches)} patches)[/green]"
            )
        else:
            patch_failed = True
            console.print(f"[yellow]Patch was not applied:[/yellow] {status}")

    write_patch_export(exported_diffs)

    if verify_tests and patches_applied:
        try:
            test_result = _verify_pytest(target)
        except OSError as error:
            test_result = None
            console.print(f"[red]Could not run pytest:[/red] {error}")
        if test_result is None or test_result.returncode != 0:
            rejected = _isolate_failed_test_patches(
                target,
                patches_applied,
                patches_by_file,
            )
            console.print(
                "[bold yellow]Batch pytest verification failed; patches were "
                "tested individually and failing changes rolled back.[/bold yellow]"
            )
            if test_result is not None:
                details = (test_result.stdout + "\n" + test_result.stderr).strip()
                if details:
                    console.print(details[-6000:], markup=False, highlight=False)
            for rejection in rejected:
                console.print(f"[yellow]Rolled back:[/yellow] {rejection}")
            patch_failed = patch_failed or bool(rejected)
        else:
            console.print("[green]pytest passed; patches were kept.[/green]")

    if not apply and not verified:
        console.print("[green]No patch passed AI verification.[/green]")
    if apply and not patches_applied and verified:
        patch_failed = True
    _fail_if_required(verified, fail_on)
    if patch_failed:
        raise typer.Exit(code=1)




if __name__ == "__main__":
    app()
