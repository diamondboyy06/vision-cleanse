#!/usr/bin/env python3
"""Automated PR review bot for VisionCleanse.

Inspects the current pull request diff, title, body, and changed files against
repository guardrails (security, database, dry-run safety, PR hygiene) and
writes a concise Vietnamese Markdown review report.

Outputs:
- Writes the Markdown report to the path given by --output (default: stdout).
- Exits with code 0 when no FAIL checks occur (PASS/WARN), or 1 on FAIL.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

Status = Literal["PASS", "WARN", "FAIL"]

CONVENTIONAL_TITLE_RE = re.compile(
    r"^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-zA-Z0-9_.,/\- ]+\))?!?: .+"
)

FORBIDDEN_FILE_RE = re.compile(r"\.(db|sqlite|sqlite3|env|pem|key)$", re.IGNORECASE)

SECRET_PATTERNS = [
    (re.compile(r"ghp_[A-Za-z0-9]{30,}"), "Phát hiện chuỗi giống GitHub token (`ghp_...`)."),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "Phát hiện chuỗi giống AWS Access Key (`AKIA...`)."),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Phát hiện private key trong diff."),
]

DANGEROUS_CODE_PATTERNS = [
    (re.compile(r"\bshell\s*=\s*True\b"), "Phát hiện `shell=True` trong code mới (rủi ro command injection)."),
    (re.compile(r"\beval\s*\("), "Phát hiện `eval(` trong code mới."),
    (re.compile(r"\bexec\s*\("), "Phát hiện `exec(` trong code mới."),
]

WINDOWS_PATH_RE = re.compile(r"""['"][A-Za-z]:\\\\?""")
HARD_DELETE_RE = re.compile(r"\b(os\.remove|os\.unlink|shutil\.rmtree)\s*\(")
SQL_SELECT_STAR_RE = re.compile(r"\bSELECT\s+\*\b", re.IGNORECASE)
SQL_VACUUM_FULL_RE = re.compile(r"\bVACUUM\s+FULL\b", re.IGNORECASE)


@dataclass
class CheckResult:
    name: str
    status: Status
    detail: str


def _run_git(args: list[str]) -> str:
    result = subprocess.run(
        ["git", *args],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        return ""
    return result.stdout


def get_changed_files(base_ref: str, head_ref: str) -> list[str]:
    out = _run_git(["diff", "--name-only", "--diff-filter=ACMR", f"{base_ref}...{head_ref}"])
    return [line.strip() for line in out.splitlines() if line.strip()]


def get_added_lines_by_file(base_ref: str, head_ref: str) -> dict[str, list[str]]:
    diff = _run_git(["diff", "--unified=0", "--diff-filter=ACMR", f"{base_ref}...{head_ref}"])
    added: dict[str, list[str]] = {}
    current_file: str | None = None
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            added.setdefault(current_file, [])
        elif line.startswith("+") and not line.startswith("+++") and current_file is not None:
            added[current_file].append(line[1:])
    return added


def get_diff_stat(base_ref: str, head_ref: str) -> tuple[int, int]:
    out = _run_git(["diff", "--numstat", f"{base_ref}...{head_ref}"])
    additions = 0
    deletions = 0
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        if parts[0].isdigit():
            additions += int(parts[0])
        if parts[1].isdigit():
            deletions += int(parts[1])
    return additions, deletions


def run_checks(
    *,
    pr_title: str,
    pr_body: str,
    changed_files: list[str],
    added_by_file: dict[str, list[str]],
    additions: int,
    deletions: int,
) -> list[CheckResult]:
    results: list[CheckResult] = []

    # 1. Forbidden files (FAIL)
    forbidden = [f for f in changed_files if FORBIDDEN_FILE_RE.search(f)]
    if forbidden:
        listed = ", ".join(f"`{f}`" for f in forbidden[:5])
        results.append(
            CheckResult(
                "Tệp cấm (DB / Secret)",
                "FAIL",
                f"Không được commit file DB hoặc secret: {listed}. Hãy thêm vào `.gitignore` và xóa khỏi PR.",
            )
        )
    else:
        results.append(CheckResult("Tệp cấm (DB / Secret)", "PASS", "Không có file `.db`/`.sqlite`/`.env`/`.key` nào trong PR."))

    # 2. PR title Conventional Commits (WARN)
    if pr_title:
        if CONVENTIONAL_TITLE_RE.match(pr_title.strip()):
            results.append(CheckResult("Tiêu đề PR", "PASS", f"Đúng chuẩn Conventional Commits: `{pr_title.strip()}`"))
        else:
            results.append(
                CheckResult(
                    "Tiêu đề PR",
                    "WARN",
                    "Nên đặt theo chuẩn `feat(scope): ...`, `fix(scope): ...`, `docs: ...`, `chore: ...`.",
                )
            )
    else:
        results.append(CheckResult("Tiêu đề PR", "WARN", "Chưa có tiêu đề PR để kiểm tra."))

    # 3. PR description (WARN)
    if pr_body.strip():
        results.append(CheckResult("Mô tả PR", "PASS", "Đã có mô tả thay đổi."))
    else:
        results.append(CheckResult("Mô tả PR", "WARN", "PR chưa có mô tả. Hãy ghi ngắn gọn mục tiêu và cách kiểm tra."))

    # 4. PR size (WARN)
    total_lines = additions + deletions
    if len(changed_files) > 25 or total_lines > 800:
        results.append(
            CheckResult(
                "Kích thước PR",
                "WARN",
                f"PR khá lớn (`{len(changed_files)}` file, `+{additions}/-{deletions}` dòng). Nên cân nhắc tách nhỏ để dễ review.",
            )
        )
    else:
        results.append(
            CheckResult(
                "Kích thước PR",
                "PASS",
                f"`{len(changed_files)}` file, `+{additions}/-{deletions}` dòng.",
            )
        )

    # 5. Secrets & dangerous code patterns
    secret_hits: list[str] = []
    danger_hits: list[str] = []
    win_path_hits: list[str] = []
    hard_delete_hits: list[str] = []
    sql_star_hits: list[str] = []
    sql_vacuum_hits: list[str] = []

    for path, lines in added_by_file.items():
        if path.startswith(".github/scripts/pr_bot_review.py"):
            continue
        is_test = "tests/" in path or path.startswith("test_")
        is_web_ui = path.startswith("web/src/")
        is_core = path.startswith("src/vision_cleanse/")
        is_sql = path.endswith(".sql")

        for line in lines:
            for pattern, msg in SECRET_PATTERNS:
                if pattern.search(line):
                    secret_hits.append(f"`{path}`: {msg}")
            if not is_test:
                for pattern, msg in DANGEROUS_CODE_PATTERNS:
                    if pattern.search(line):
                        danger_hits.append(f"`{path}`: {msg}")
            if is_web_ui and WINDOWS_PATH_RE.search(line):
                win_path_hits.append(f"`{path}`: tránh hardcode đường dẫn Windows trong UI web.")
            if is_core and HARD_DELETE_RE.search(line):
                hard_delete_hits.append(f"`{path}`: kiểm tra kỹ quy tắc **không xóa cứng** (phải đưa vào quarantine).")
            if is_sql and SQL_SELECT_STAR_RE.search(line):
                sql_star_hits.append(f"`{path}`: phát hiện `SELECT *`.")
            if is_sql and SQL_VACUUM_FULL_RE.search(line):
                sql_vacuum_hits.append(f"`{path}`: phát hiện `VACUUM FULL`.")

    if secret_hits:
        results.append(CheckResult("Quét Secret", "FAIL", "<br>".join(sorted(set(secret_hits))[:5])))
    else:
        results.append(CheckResult("Quét Secret", "PASS", "Không phát hiện token/key nhạy cảm trong diff."))

    if danger_hits:
        results.append(CheckResult("An toàn mã nguồn", "WARN", "<br>".join(sorted(set(danger_hits))[:5])))
    else:
        results.append(CheckResult("An toàn mã nguồn", "PASS", "Không phát hiện mẫu `eval`/`exec`/`shell=True` mới."))

    if win_path_hits:
        results.append(CheckResult("Đường dẫn UI Web", "WARN", "<br>".join(sorted(set(win_path_hits))[:5])))

    if hard_delete_hits:
        results.append(CheckResult("Quy tắc Quarantine", "WARN", "<br>".join(sorted(set(hard_delete_hits))[:5])))

    # 6. PostgreSQL schema transaction guard (FAIL if missing BEGIN;/COMMIT;)
    pg_schema = Path("web/backend/schema_postgres.sql")
    if "web/backend/schema_postgres.sql" in changed_files and pg_schema.exists():
        content = pg_schema.read_text(encoding="utf-8", errors="replace")
        has_begin = bool(re.search(r"^BEGIN;", content, re.MULTILINE))
        has_commit = bool(re.search(r"^COMMIT;", content, re.MULTILINE))
        if has_begin and has_commit:
            results.append(CheckResult("PostgreSQL Schema", "PASS", "`schema_postgres.sql` được bọc trong `BEGIN; ... COMMIT;`."))
        else:
            results.append(
                CheckResult(
                    "PostgreSQL Schema",
                    "FAIL",
                    "`web/backend/schema_postgres.sql` phải được bọc trong `BEGIN;` và `COMMIT;`.",
                )
            )

    if sql_star_hits or sql_vacuum_hits:
        combined = sorted(set(sql_star_hits + sql_vacuum_hits))[:5]
        results.append(CheckResult("Chuẩn SQL", "WARN", "<br>".join(combined)))

    # 7. SQLite migration reminder
    touched_sqlite_schema = any(f.startswith("web/backend/schema_") and f != "web/backend/schema_postgres.sql" for f in changed_files)
    if touched_sqlite_schema:
        if "web/backend/infrastructure/sqlite_profile_repo.py" in changed_files:
            results.append(CheckResult("SQLite Migration", "PASS", "Đã cập nhật cả `schema_*.sql` và `sqlite_profile_repo.py`."))
        else:
            results.append(
                CheckResult(
                    "SQLite Migration",
                    "WARN",
                    "Bạn có sửa `schema_*.sql` — hãy kiểm tra xem có cần thêm cột mới vào `_migrate_existing_columns()` trong `sqlite_profile_repo.py` không.",
                )
            )

    # 8. Test coverage reminder
    touched_code = any(
        f.startswith(("src/vision_cleanse/", "web/backend/"))
        and f.endswith(".py")
        and "/tests/" not in f
        for f in changed_files
    )
    touched_tests = any(
        (f.startswith("tests/") or "web/backend/tests/" in f) and f.endswith(".py")
        for f in changed_files
    )
    if touched_code and not touched_tests:
        results.append(
            CheckResult(
                "Kiểm thử đi kèm",
                "WARN",
                "PR có sửa logic Python nhưng chưa thấy thêm/cập nhật file test.",
            )
        )
    elif touched_code and touched_tests:
        results.append(CheckResult("Kiểm thử đi kèm", "PASS", "Đã có cập nhật test đi kèm thay đổi code."))

    return results


def render_report(results: list[CheckResult]) -> tuple[str, bool]:
    icon = {"PASS": "✅", "WARN": "⚠️", "FAIL": "❌"}
    has_fail = any(r.status == "FAIL" for r in results)
    has_warn = any(r.status == "WARN" for r in results)

    if has_fail:
        headline = "❌ **Cần chỉnh sửa trước khi merge** (có mục bắt buộc bị lỗi)"
    elif has_warn:
        headline = "⚠️ **Đã duyệt sơ bộ — có một vài lưu ý** (có thể review thủ công tiếp)"
    else:
        headline = "✅ **Đã duyệt tự động — mọi kiểm tra đều đạt!**"

    lines = [
        "<!-- vision-cleanse-pr-bot -->",
        "## 🤖 VisionCleanse PR Review Bot",
        "",
        headline,
        "",
        "| Hạng mục | Trạng thái | Ghi chú |",
        "|---|---|---|",
    ]
    for r in results:
        lines.append(f"| {r.name} | {icon[r.status]} {r.status} | {r.detail} |")

    lines.extend(
        [
            "",
            "_Bot kiểm tra tự động dựa trên quy tắc của repo (bảo mật, SQL, quarantine, quy ước PR). "
            "Kết quả CI đầy đủ (test, lint, build web) xem ở các check phía dưới._",
        ]
    )
    return "\n".join(lines) + "\n", has_fail


def main() -> int:
    parser = argparse.ArgumentParser(description="VisionCleanse automated PR reviewer")
    parser.add_argument("--base", required=True, help="Base commit/ref for diff")
    parser.add_argument("--head", default="HEAD", help="Head commit/ref for diff")
    parser.add_argument("--output", default="", help="Optional path to write Markdown report")
    args = parser.parse_args()

    pr_title = os.environ.get("PR_TITLE", "")
    pr_body = os.environ.get("PR_BODY", "")

    changed_files = get_changed_files(args.base, args.head)
    added_by_file = get_added_lines_by_file(args.base, args.head)
    additions, deletions = get_diff_stat(args.base, args.head)

    results = run_checks(
        pr_title=pr_title,
        pr_body=pr_body,
        changed_files=changed_files,
        added_by_file=added_by_file,
        additions=additions,
        deletions=deletions,
    )
    report, has_fail = render_report(results)

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)

    return 1 if has_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
