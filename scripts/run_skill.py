#!/usr/bin/env python3
"""Python runner and input validator for ops-dependency-supplychain-security."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "448",
  "slug": "ops-dependency-supplychain-security",
  "title": "Quét lỗ hổng thư viện mã nguồn mở (npm audit, Trivy) và khóa phiên bản",
  "description": "Thiết lập lớp bảo vệ chuỗi cung ứng phần mềm (Software Supply Chain Security): khóa chính xác phiên bản qua lockfile, quét lỗ hổng CVE trong thư viện (npm/pip/go) và Docker base image bằng Trivy/OSV-Scanner, cùng quy trình nâng cấp bản vá an toàn.",
  "category": "Hạ tầng Cloud, VPS, DevOps & SecOps",
  "language": "vi",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Ngôn ngữ & Trình quản lý gói",
      "detail": "package-lock.json / pnpm-lock.yaml, requirements.txt / poetry.lock, go.sum hoặc Dockerfile."
    },
    {
      "field": "Ngưỡng chặn phát hành",
      "detail": "Chính sách chặn build khi phát hiện lỗ hổng mức Critical/High có bản vá."
    },
    {
      "field": "Công cụ tự động hóa",
      "detail": "GitHub Dependabot / Renovate và Trivy / OSV-Scanner trong CI."
    },
    {
      "field": "Danh sách Docker Base Images",
      "detail": "Các image nền đang dùng (node:20-alpine, python:3.12-slim, postgres:16)."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Khóa phiên bản phụ thuộc bằng Lockfile và lệnh cài đặt chuẩn CI",
      "actions": [
        "Đảm bảo tệp lockfile (package-lock.json, pnpm-lock.yaml, poetry.lock) luôn được commit vào Git và giữ đồng bộ.",
        "Trong Dockerfile và CI, luôn dùng npm ci (hoặc pnpm install --frozen-lockfile) thay cho npm install để đảm bảo bản build tái lập chính xác 100%."
      ]
    },
    {
      "stepTitle": "Quét lỗ hổng thư viện ứng dụng và Docker Image bằng Trivy",
      "actions": [
        "Chạy npm audit (hoặc pip-audit / govulncheck) và trivy fs . để phát hiện các thư viện có lỗ hổng CVE đã biết.",
        "Chạy trivy image <image_name> sau khi build Docker image để phát hiện lỗ hổng ở tầng hệ điều hành (Alpine/Debian packages) và ưu tiên dùng image slim/distroless."
      ]
    },
    {
      "stepTitle": "Kích hoạt Dependabot hoặc Renovate cập nhật định kỳ",
      "actions": [
        "Cấu hình .github/dependabot.yml (hoặc renovate.json) để tự động tạo PR vá lỗi bảo mật hàng tuần cho cả npm/pip, Dockerfile và GitHub Actions.",
        "Gom nhóm các bản cập nhật nhỏ (patch/minor) để giảm tải cho đội ngũ review nhưng ưu tiên xử lý ngay các bản vá bảo mật Critical."
      ]
    },
    {
      "stepTitle": "Phân tích và xử lý lỗ hổng an toàn (Tránh dùng --force mù quáng)",
      "actions": [
        "Đánh giá ngữ cảnh khai thác thực tế của CVE (lỗi ở devDependencies như eslint/jest thường không ảnh hưởng runtime Production; lỗi ở thư viện xử lý request/auth/XML/PDF cần vá ngay).",
        "Nâng cấp phiên bản hoặc dùng overrides/resolutions có kiểm soát và chạy lại toàn bộ bộ test trước khi merge; không chạy npm audit fix --force một cách mù quáng."
      ]
    },
    {
      "stepTitle": "Phòng chống mã độc trong lúc cài đặt gói (Install Scripts)",
      "actions": [
        "Kiểm tra kỹ tên gói trước khi cài đặt để tránh Typosquatting; cân nhắc dùng --ignore-scripts khi cài đặt ở môi trường nhạy cảm nếu không cần biên dịch native.",
        "Xuất tệp SBOM (Software Bill of Materials) dạng CycloneDX/SPDX bằng Trivy cho các phiên bản phát hành lớn nếu khách hàng yêu cầu."
      ]
    }
  ],
  "rules": [
    "Quy tắc CI Build: Luôn dùng npm ci / --frozen-lockfile trong CI và Dockerfile; nghiêm cấm npm install không khóa phiên bản.",
    "Quy tắc Vá lỗi: Không bao giờ chạy npm audit fix --force trên nhánh chính vì nó có thể nâng cấp đột ngột (Breaking Major Version) làm hỏng ứng dụng.",
    "Tách bạch rủi ro: Ưu tiên vá 100% lỗ hổng Critical/High nằm trong dependencies runtime (dependencies), xử lý theo đợt đối với devDependencies."
  ],
  "pitfalls": [
    "Không commit package-lock.json lên Git khiến mỗi lần deploy cài ra một phiên bản thư viện khác nhau và dễ dính lỗi bất ngờ.",
    "Dùng base image quá cũ (ví dụ node:18-bullseye không cập nhật) chứa hàng trăm lỗ hổng hệ điều hành đã có bản vá.",
    "Bỏ qua cảnh báo Dependabot suốt nhiều tháng đến khi tích tụ hàng trăm PR không thể gộp nổi."
  ],
  "checklist": [
    "Tệp lockfile đầy đủ và Dockerfile sử dụng lệnh cài đặt frozen-lockfile.",
    "Workflow CI tích hợp Trivy quét mã nguồn và Docker Image (chặn Critical/High có bản vá).",
    "Cấu hình Dependabot/Renovate tự động kiểm tra định kỳ hàng tuần.",
    "Báo cáo rà soát các CVE hiện có và kế hoạch nâng cấp an toàn."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
