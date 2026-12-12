import json

from typer.testing import CliRunner

from secguard import cli
from secguard.scanner import _secret_issue, get_scan_stats, scan_directory


def _findings_for(tmp_path, filename, content):
    target = tmp_path / filename
    target.write_text(content, encoding="utf-8")
    return scan_directory(str(target))


def test_js_ssrf_taint_tracks_direct_and_variable_inputs_at_high_severity(tmp_path):
    findings = _findings_for(
        tmp_path,
        "routes.js",
        "const url = req.query.url;\n"
        "fetch(url);\n"
        "axios.post(req.body.endpoint, {});\n"
        "axios.get(req.params.target);\n"
        "request.get(req.body.target);\n"
        "http.get(req.query.address);\n"
        "https.get(req.query.address);\n"
        "got(req.query.url);\n"
        "superagent.get(req.query.url);\n",
    )

    ssrf = [finding for finding in findings if "SSRF" in finding["issue"]]
    assert len(ssrf) >= 8
    assert all(finding["severity"] == "HIGH" for finding in ssrf)


def test_js_noent_xxe_and_zip_slip_are_high_severity(tmp_path):
    findings = _findings_for(
        tmp_path,
        "archive.js",
        "const xml = libxmljs.parseXml(input, { noent: true });\n"
        "libxmljs.parseXmlString(input, { resolveExternals: true });\n"
        "unzipper.Extract({ path: destination });\n"
        "archive.extractAllTo(destination);\n",
    )

    xxe = [finding for finding in findings if "XXE" in finding["issue"]]
    zip_slip = [finding for finding in findings if "Zip Slip" in finding["issue"]]
    assert len(xxe) == 2
    assert all(finding["severity"] == "HIGH" for finding in xxe)
    assert len(zip_slip) == 2
    assert all(finding["severity"] == "HIGH" for finding in zip_slip)


def test_xml_parser_with_any_receiver_and_nested_input_detects_noent(tmp_path):
    findings = _findings_for(
        tmp_path,
        "xml.js",
        "libxml.parseXml(loadXml(readInput()), { noent: true });\n"
        "libxmljs2.parseXmlString(readInput(), { noent: true });\n"
        "xmlParser.parseXml(loadXml(readInput()), { noent: true });\n"
        "parseXmlString(readInput(), { noent: false });\n",
    )

    xxe = [finding for finding in findings if "XXE" in finding["issue"]]
    assert len(xxe) == 3
    assert all(finding["severity"] == "HIGH" for finding in xxe)


def test_unzipper_stream_pipeline_is_reported_as_zip_slip(tmp_path):
    findings = _findings_for(
        tmp_path,
        "upload.js",
        "uploadStream.pipe(unzipper.Extract({ path: destination }));\n",
    )

    zip_slip = [finding for finding in findings if "Zip Slip" in finding["issue"]]
    assert len(zip_slip) == 1
    assert zip_slip[0]["severity"] == "HIGH"


def test_unzipper_open_buffer_and_file_are_reported_as_zip_slip(tmp_path):
    findings = _findings_for(
        tmp_path,
        "open-archive.js",
        "const fromBuffer = await unzipper.Open.buffer(file.buffer);\n"
        "const fromFile = await unzipper.Open.file(file.path);\n",
    )

    zip_slip = [finding for finding in findings if "Zip Slip" in finding["issue"]]
    assert len(zip_slip) == 2
    assert all(finding["severity"] == "HIGH" for finding in zip_slip)


def test_adm_zip_extract_entry_to_is_reported_as_zip_slip(tmp_path):
    findings = _findings_for(
        tmp_path,
        "adm-zip.js",
        "const archive = new AdmZip(req.file.path);\n"
        "archive.extractEntryTo(entryName, destination);\n",
    )

    zip_slip = [finding for finding in findings if "Zip Slip" in finding["issue"]]
    assert len(zip_slip) == 1
    assert zip_slip[0]["severity"] == "HIGH"


def test_archive_extraction_with_containment_check_is_not_zip_slip(tmp_path):
    findings = _findings_for(
        tmp_path,
        "safe-archive.js",
        "const target = path.resolve(destination, entryName);\n"
        "if (!target.startsWith(destination + path.sep)) throw new Error('invalid');\n"
        "archive.extractAllTo(target);\n",
    )

    assert not any("Zip Slip" in finding["issue"] for finding in findings)


def test_js_template_and_vm_taint_are_high_severity(tmp_path):
    findings = _findings_for(
        tmp_path,
        "templates.js",
        "const template = req.query.template;\n"
        "pug.compile(template);\n"
        "ejs.render(template);\n"
        "const code = req.body.code;\n"
        "vm.runInNewContext(code);\n"
        "const otherCode = req.query.otherCode;\n"
        "vm.runInThisContext(otherCode);\n",
    )

    relevant = [
        finding
        for finding in findings
        if "SSTI" in finding["issue"] or "Untrusted vm" in finding["issue"]
    ]
    assert len(relevant) >= 4
    assert all(finding["severity"] == "HIGH" for finding in relevant)


def test_js_ssti_detects_tainted_concatenation_and_template_literals(tmp_path):
    findings = _findings_for(
        tmp_path,
        "dynamic-templates.js",
        "const template = req.query.template;\n"
        'pug.compile("<h1>" + template);\n'
        "ejs.render(`<h1>${template}</h1>`);\n"
        'nunjucks.renderString("<h1>" + req.body.template);\n',
    )

    ssti = [finding for finding in findings if "SSTI" in finding["issue"]]
    assert len(ssti) == 3
    assert all(finding["severity"] == "HIGH" for finding in ssti)


def test_js_ssti_tracks_tainted_template_variable_to_pug_compile(tmp_path):
    findings = _findings_for(
        tmp_path,
        "profile.js",
        "function render(req) {\n"
        "  let template = '<h1>';\n"
        "  template += req.query.template;\n"
        "  return pug.compile(template);\n"
        "}\n",
    )

    ssti = [finding for finding in findings if "SSTI" in finding["issue"]]
    assert len(ssti) == 1
    assert ssti[0]["severity"] == "HIGH"


def test_js_ssti_tracks_dynamically_replaced_profile_template(tmp_path):
    findings = _findings_for(
        tmp_path,
        "user-profile.js",
        "function renderProfile(user) {\n"
        "  let template = readFileSync('views/profile.pug', 'utf8');\n"
        "  template = template.replace('_username_', user.username);\n"
        "  return pug.compile(template);\n"
        "}\n",
    )

    ssti = [finding for finding in findings if "SSTI" in finding["issue"]]
    assert len(ssti) == 1
    assert ssti[0]["severity"] == "HIGH"


def test_js_user_controlled_redirect_is_high_severity(tmp_path):
    findings = _findings_for(
        tmp_path,
        "redirect.js",
        "res.redirect(req.query.next);\n"
        "const target = req.body.next;\n"
        "response.redirect(target);\n",
    )

    redirect = [finding for finding in findings if "Open Redirect" in finding["issue"]]
    assert len(redirect) >= 2
    assert all(finding["severity"] == "HIGH" for finding in redirect)


def test_js_redirect_tracks_tainted_intermediate_variable_at_high_severity(tmp_path):
    findings = _findings_for(
        tmp_path,
        "redirect-alias.js",
        "function redirect(req, res) {\n"
        "  const toUrl = req.query.to;\n"
        "  return res.redirect(toUrl);\n"
        "}\n",
    )

    redirect = [finding for finding in findings if "Open Redirect" in finding["issue"]]
    assert len(redirect) == 1
    assert redirect[0]["severity"] == "HIGH"


def test_vendored_three_js_is_skipped_by_default(tmp_path):
    (tmp_path / "three.js").write_text("eval(req.query.code);\n", encoding="utf-8")
    (tmp_path / "application.js").write_text(
        "eval(req.query.code);\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(tmp_path))

    assert any(item["file"] == "application.js" for item in findings)
    assert not any(item["file"] == "three.js" for item in findings)


def test_test_files_are_opt_in_but_explicit_file_targets_are_scanned(tmp_path):
    test_dir = tmp_path / "tests"
    test_dir.mkdir()
    test_file = test_dir / "route.test.js"
    test_file.write_text(
        'fetch(req.query.url);\nconst api_key = "ReallySecretTokenString123";\n',
        encoding="utf-8",
    )
    spec_file = tmp_path / "route.spec.ts"
    spec_file.write_text("fetch(req.query.url);\n", encoding="utf-8")

    assert not scan_directory(str(tmp_path))
    included = scan_directory(str(tmp_path), include_tests=True)
    assert {item["file"] for item in included} >= {
        "tests/route.test.js",
        "route.spec.ts",
    }
    assert any("Hardcoded Secret" in item["issue"] for item in included)
    assert scan_directory(str(test_file))


def test_cli_include_tests_flag_is_forwarded_to_scanner(tmp_path):
    test_dir = tmp_path / "tests"
    test_dir.mkdir()
    (test_dir / "route.test.js").write_text(
        "fetch(req.query.url);\n",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            str(tmp_path),
            "--no-ai",
            "--no-deps",
            "--format",
            "json",
            "--include-tests",
        ],
    )

    assert result.exit_code == 0, result.output
    assert any("SSRF" in item["title"] for item in json.loads(result.stdout)["findings"])


def test_hashids_alphabets_and_evm_addresses_are_not_secrets(tmp_path):
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    findings = _findings_for(
        tmp_path,
        "constants.js",
        f'const alphabet = "{alphabet}";\n'
        f'const hashids = new Hashids("{alphabet}");\n'
        'const api_key = "0x0123456789abcdef0123456789abcdef01234567";\n',
    )

    assert not any(
        "Secret" in finding["issue"] or "API Key" in finding["issue"]
        for finding in findings
    )
    assert _secret_issue(f'"{alphabet}"', allow_unquoted=False) is None


def test_markdown_skips_generic_secrets_but_keeps_known_token_prefixes(tmp_path):
    target = tmp_path / "notes.md"
    target.write_text(
        'API_KEY = "abcdefghijklmnopABCDEFGHIJKLMNOP1234567890"\n'
        '"abcdefghijklmnopABCDEFGHIJKLMNOP1234567890"\n'
        '"ghp_123456789012345678901234567890123456"\n',
        encoding="utf-8",
    )

    findings = scan_directory(str(target))

    assert [finding["issue"] for finding in findings] == [
        "GitHub Token (Recognized Secret Format)"
    ]
