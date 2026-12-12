import subprocess

from typer.testing import CliRunner

from secguard import cli
from secguard.scanner import scan_directory


def test_terraform_reports_public_acl_open_ingress_and_unencrypted_storage(
    tmp_path,
):
    target = tmp_path / "main.tf"
    target.write_text(
        'resource "aws_s3_bucket" "public" {\n'
        '  acl = "public-read"\n'
        "}\n"
        'resource "aws_security_group" "open" {\n'
        "  ingress {\n"
        "    from_port = 22\n"
        "    to_port = 22\n"
        '    protocol = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }\n"
        "}\n"
        'resource "aws_db_instance" "unencrypted" {\n'
        "  storage_encrypted = false\n"
        "}\n"
        'resource "aws_s3_bucket" "public_write" {\n'
        '  acl = "public-read-write"\n'
        "}\n"
        'resource "aws_ebs_volume" "unencrypted" {\n'
        "  encrypted = false\n"
        "}\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))

    assert {(item["line"], item["issue"]) for item in findings} == {
        (2, "Terraform: publicly accessible S3 bucket ACL"),
        (9, "Terraform: unrestricted inbound security group traffic"),
        (13, "Terraform: unencrypted storage or RDS resource"),
        (16, "Terraform: publicly accessible S3 bucket ACL"),
        (19, "Terraform: unencrypted storage or RDS resource"),
    }


def test_terraform_reports_all_port_ipv6_ingress_and_encrypted_assignment(
    tmp_path,
):
    target = tmp_path / "network.tf"
    target.write_text(
        'resource "aws_vpc_security_group_ingress_rule" "all" {\n'
        '  ip_protocol = "-1"\n'
        '  cidr_ipv6 = "::/0"\n'
        "}\n"
        'resource "aws_ebs_volume" "encrypted" {\n'
        "  encrypted = true\n"
        "}\n"
        'resource "aws_security_group_rule" "mysql" {\n'
        '  type = "ingress"\n'
        "  from_port = 3306\n"
        "  to_port = 3306\n"
        '  protocol = "tcp"\n'
        '  ipv6_cidr_blocks = ["::/0"]\n'
        "}\n",
        encoding="utf-8",
    )

    findings = scan_directory(str(target))

    assert {(item["line"], item["issue"]) for item in findings} == {
        (3, "Terraform: unrestricted inbound security group traffic"),
        (13, "Terraform: unrestricted inbound security group traffic"),
    }


def test_terraform_ignores_secure_settings(tmp_path):
    target = tmp_path / "secure.tf"
    target.write_text(
        '# acl = "public-read"\n'
        "# encrypted = false\n"
        'resource "aws_s3_bucket" "private" {\n'
        '  acl = "private"\n'
        "}\n"
        'resource "aws_security_group" "restricted" {\n'
        "  ingress {\n"
        "    from_port = 5432\n"
        "    to_port = 5432\n"
        '    protocol = "tcp"\n'
        '    # cidr_blocks = ["0.0.0.0/0"]\n'
        '    cidr_blocks = ["10.0.0.0/8"]\n'
        "  }\n"
        "}\n"
        'resource "aws_db_instance" "encrypted" {\n'
        "  storage_encrypted = true\n"
        "}\n",
        encoding="utf-8",
    )

    assert scan_directory(str(target)) == []


def test_terraform_open_ingress_cidr_flows_through_module_variable(tmp_path):
    root = tmp_path / "main.tf"
    root.write_text(
        'variable "public_cidr" { default = "0.0.0.0/0" }\n'
        'module "network" {\n'
        '  source = "./modules/network"\n'
        '  ingress_cidr = var.public_cidr\n'
        '}\n',
        encoding="utf-8",
    )
    module = tmp_path / "modules" / "network" / "main.tf"
    module.parent.mkdir(parents=True)
    module.write_text(
        'variable "ingress_cidr" {}\n'
        'resource "aws_security_group" "open" {\n'
        '  ingress {\n'
        '    from_port = 22\n'
        '    to_port = 22\n'
        '    protocol = "tcp"\n'
        '    cidr_blocks = [var.ingress_cidr]\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )

    findings = scan_directory(str(tmp_path))

    assert [
        (item["file"], item["line"], item["issue"])
        for item in findings
        if "unrestricted inbound security group traffic" in item["issue"]
    ] == [
        (
            "modules/network/main.tf",
            7,
            "Terraform: unrestricted inbound security group traffic",
        )
    ]


def test_fix_exports_git_apply_patch_without_modifying_target(
    tmp_path,
    monkeypatch,
):
    subprocess.run(
        ["git", "init", "-q", str(tmp_path)],
        check=True,
    )
    target = tmp_path / "example.py"
    original = "value = input()\n"
    target.write_text(original, encoding="utf-8")
    export_path = tmp_path / "fixes.patch"
    finding = {
        "file": target.name,
        "abs_path": str(target),
        "line": 1,
        "issue": "Command Injection",
        "code": "value = input()",
        "context": "value = input()",
        "vulnerable_code": "value = input()",
        "fixed_code": "value = str(input())",
        "suggested_fix": "value = str(input())",
        "patch_applicable": True,
        "is_vulnerable": True,
        "suppressed": False,
    }
    monkeypatch.setattr(cli, "scan_directory", lambda _target: [finding])

    result = CliRunner().invoke(
        cli.app,
        ["fix", str(target), "--export-patch", str(export_path)],
    )

    assert result.exit_code == 0, result.output
    assert target.read_text(encoding="utf-8") == original
    patch = export_path.read_text(encoding="utf-8")
    assert patch.startswith("--- a/example.py\n+++ b/example.py\n")
    subprocess.run(
        ["git", "apply", "--check", str(export_path)],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "apply", str(export_path)],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    )
    assert target.read_text(encoding="utf-8") == "value = str(input())\n"
