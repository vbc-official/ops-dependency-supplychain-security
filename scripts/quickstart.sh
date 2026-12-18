#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="448"
SKILL_SLUG="ops-dependency-supplychain-security"
REPO_URL="https://github.com/vbc-official/ops-dependency-supplychain-security.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Ngôn ngữ & Trình quản lý gói" "package-lock.json / pnpm-lock.yaml, requirements.txt / poetry.lock, go.sum hoặc Dockerfile."
  printf '  - %s: %s\n' "Ngưỡng chặn phát hành" "Chính sách chặn build khi phát hiện lỗ hổng mức Critical/High có bản vá."
  printf '  - %s: %s\n' "Công cụ tự động hóa" "GitHub Dependabot / Renovate và Trivy / OSV-Scanner trong CI."
  printf '  - %s: %s\n' "Danh sách Docker Base Images" "Các image nền đang dùng (node:20-alpine, python:3.12-slim, postgres:16)."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Tệp lockfile đầy đủ và Dockerfile sử dụng lệnh cài đặt frozen-lockfile."
  printf '%s\n' "2. [ ] Workflow CI tích hợp Trivy quét mã nguồn và Docker Image (chặn Critical/High có bản vá)."
  printf '%s\n' "3. [ ] Cấu hình Dependabot/Renovate tự động kiểm tra định kỳ hàng tuần."
  printf '%s\n' "4. [ ] Báo cáo rà soát các CVE hiện có và kế hoạch nâng cấp an toàn."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
