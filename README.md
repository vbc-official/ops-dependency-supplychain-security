# Quét lỗ hổng thư viện mã nguồn mở (npm audit, Trivy) và khóa phiên bản

> **Nhóm chuyên môn:** Hạ tầng Cloud, VPS, DevOps & SecOps | **Kho độc lập:** `vbc-official/ops-dependency-supplychain-security` | **Giấy phép:** MIT

Thiết lập lớp bảo vệ chuỗi cung ứng phần mềm (Software Supply Chain Security): khóa chính xác phiên bản qua lockfile, quét lỗ hổng CVE trong thư viện (npm/pip/go) và Docker base image bằng Trivy/OSV-Scanner, cùng quy trình nâng cấp bản vá an toàn.

---

## 1. Chức năng cốt lõi của Skill

Skill này giúp AI Agent và người dùng thực hiện trọn vẹn nghiệp vụ **Quét lỗ hổng thư viện mã nguồn mở (npm audit, Trivy) và khóa phiên bản** theo quy trình chuẩn hóa:
1. **Kiểm tra & thu thập đủ đầu vào bắt buộc:** Tự động rà soát 4 trường dữ liệu đầu vào trước khi xử lý.
2. **Thực thi theo quy trình 5 bước chuẩn:** Dẫn dắt từng bước từ phân tích điều kiện, áp dụng căn cứ pháp lý đến hoàn thiện hồ sơ/kết quả đầu ra.
3. **Kiểm soát rủi ro & nghiệm thu:** Áp dụng các quy tắc kiểm soát bắt buộc, cảnh báo lỗi thường gặp và xuất checklist nghiệm thu 4 điểm.

## 2. Khi nào kích hoạt & Câu lệnh gọi mẫu

- Dự án sử dụng hàng trăm gói thư viện mã nguồn mở (npm, PyPI, Composer, Go modules) lâu ngày chưa được kiểm tra lỗ hổng CVE.
- Cần ngăn chặn rủi ro tấn công chuỗi cung ứng (gói độc hại mới phát hành, Typosquatting hoặc Dependency Confusion).
- Cần tích hợp cổng kiểm tra bảo mật tự động vào quy trình CI/CD trước khi đóng gói Docker image.

**Ví dụ câu lệnh gọi AI Agent (Prompt mẫu):**
- *"Áp dụng skill `ops-dependency-supplychain-security` để thực hiện: Quét lỗ hổng thư viện mã nguồn mở (npm audit, Trivy) và khóa phiên bản."*
- *"Kiểm tra dữ liệu đầu vào và lập checklist nghiệm thu cho nghiệp vụ Quét lỗ hổng thư viện mã nguồn mở (npm audit, Trivy) và khóa phiên bản."*
- *"Hướng dẫn chi tiết từng bước và cảnh báo lỗi thường gặp khi làm Quét lỗ hổng thư viện mã nguồn mở (npm audit, Trivy) và khóa phiên bản."*

## 3. Căn cứ pháp lý & Chuẩn nghiệp vụ

- OWASP Top 10:2021 - A06:2021 (Vulnerable and Outdated Components) và A08:2021 (Software and Data Integrity Failures).
- NIST SSDF (Secure Software Development Framework - SP 800-218) về quản lý thành phần bên thứ ba.
- CISA Securing the Software Supply Chain Best Practices.

## 4. Dữ liệu đầu vào cần chuẩn bị

| Trường dữ liệu | Mô tả & Yêu cầu cụ thể |
| :--- | :--- |
| **Ngôn ngữ & Trình quản lý gói** | package-lock.json / pnpm-lock.yaml, requirements.txt / poetry.lock, go.sum hoặc Dockerfile. |
| **Ngưỡng chặn phát hành** | Chính sách chặn build khi phát hiện lỗ hổng mức Critical/High có bản vá. |
| **Công cụ tự động hóa** | GitHub Dependabot / Renovate và Trivy / OSV-Scanner trong CI. |
| **Danh sách Docker Base Images** | Các image nền đang dùng (node:20-alpine, python:3.12-slim, postgres:16). |

**Mẫu JSON đầu vào (`input.json`):**
```json
{
  "Ngôn ngữ & Trình quản lý gói": "<package-lock.json / pnpm-lock.yaml, requirements>",
  "Ngưỡng chặn phát hành": "<Chính sách chặn build khi phát hiện lỗ hổng mức >",
  "Công cụ tự động hóa": "<GitHub Dependabot / Renovate và Trivy / OSV-Scan>",
  "Danh sách Docker Base Images": "<Các image nền đang dùng (node:20-alpine, python:>"
}
```

## 5. Quy trình thực hiện chi tiết từng bước

### Bước 1: Khóa phiên bản phụ thuộc bằng Lockfile và lệnh cài đặt chuẩn CI
  - Đảm bảo tệp lockfile (package-lock.json, pnpm-lock.yaml, poetry.lock) luôn được commit vào Git và giữ đồng bộ.
  - Trong Dockerfile và CI, luôn dùng npm ci (hoặc pnpm install --frozen-lockfile) thay cho npm install để đảm bảo bản build tái lập chính xác 100%.

### Bước 2: Quét lỗ hổng thư viện ứng dụng và Docker Image bằng Trivy
  - Chạy npm audit (hoặc pip-audit / govulncheck) và trivy fs . để phát hiện các thư viện có lỗ hổng CVE đã biết.
  - Chạy trivy image <image_name> sau khi build Docker image để phát hiện lỗ hổng ở tầng hệ điều hành (Alpine/Debian packages) và ưu tiên dùng image slim/distroless.

### Bước 3: Kích hoạt Dependabot hoặc Renovate cập nhật định kỳ
  - Cấu hình .github/dependabot.yml (hoặc renovate.json) để tự động tạo PR vá lỗi bảo mật hàng tuần cho cả npm/pip, Dockerfile và GitHub Actions.
  - Gom nhóm các bản cập nhật nhỏ (patch/minor) để giảm tải cho đội ngũ review nhưng ưu tiên xử lý ngay các bản vá bảo mật Critical.

### Bước 4: Phân tích và xử lý lỗ hổng an toàn (Tránh dùng --force mù quáng)
  - Đánh giá ngữ cảnh khai thác thực tế của CVE (lỗi ở devDependencies như eslint/jest thường không ảnh hưởng runtime Production; lỗi ở thư viện xử lý request/auth/XML/PDF cần vá ngay).
  - Nâng cấp phiên bản hoặc dùng overrides/resolutions có kiểm soát và chạy lại toàn bộ bộ test trước khi merge; không chạy npm audit fix --force một cách mù quáng.

### Bước 5: Phòng chống mã độc trong lúc cài đặt gói (Install Scripts)
  - Kiểm tra kỹ tên gói trước khi cài đặt để tránh Typosquatting; cân nhắc dùng --ignore-scripts khi cài đặt ở môi trường nhạy cảm nếu không cần biên dịch native.
  - Xuất tệp SBOM (Software Bill of Materials) dạng CycloneDX/SPDX bằng Trivy cho các phiên bản phát hành lớn nếu khách hàng yêu cầu.

## 6. Công thức, Định mức & Quy tắc kiểm soát

- Quy tắc CI Build: Luôn dùng npm ci / --frozen-lockfile trong CI và Dockerfile; nghiêm cấm npm install không khóa phiên bản.
- Quy tắc Vá lỗi: Không bao giờ chạy npm audit fix --force trên nhánh chính vì nó có thể nâng cấp đột ngột (Breaking Major Version) làm hỏng ứng dụng.
- Tách bạch rủi ro: Ưu tiên vá 100% lỗ hổng Critical/High nằm trong dependencies runtime (dependencies), xử lý theo đợt đối với devDependencies.

## 7. Lỗi thường gặp & Checklist nghiệm thu

### Lỗi thực tế cần tránh
- [!] Không commit package-lock.json lên Git khiến mỗi lần deploy cài ra một phiên bản thư viện khác nhau và dễ dính lỗi bất ngờ.
- [!] Dùng base image quá cũ (ví dụ node:18-bullseye không cập nhật) chứa hàng trăm lỗ hổng hệ điều hành đã có bản vá.
- [!] Bỏ qua cảnh báo Dependabot suốt nhiều tháng đến khi tích tụ hàng trăm PR không thể gộp nổi.

### Checklist đầu ra bắt buộc
- [ ] Tệp lockfile đầy đủ và Dockerfile sử dụng lệnh cài đặt frozen-lockfile.
- [ ] Workflow CI tích hợp Trivy quét mã nguồn và Docker Image (chặn Critical/High có bản vá).
- [ ] Cấu hình Dependabot/Renovate tự động kiểm tra định kỳ hàng tuần.
- [ ] Báo cáo rà soát các CVE hiện có và kế hoạch nâng cấp an toàn.

## 8. Hướng dẫn Cài đặt & Cấu trúc Kho

### Cài đặt trực tiếp vào dự án / công cụ AI
```bash
git clone https://github.com/vbc-official/ops-dependency-supplychain-security.git
```

- **Antigravity Plugin:** chép thư mục này vào `%USERPROFILE%\.gemini\config\plugins\ops-dependency-supplychain-security` (Windows) hoặc `~/.gemini/config/plugins/ops-dependency-supplychain-security` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** chép `skills/ops-dependency-supplychain-security/` vào `.agents/skills/ops-dependency-supplychain-security` hoặc `.claude/skills/ops-dependency-supplychain-security`.

### Cấu trúc tệp trong Repository
```text
ops-dependency-supplychain-security/
├── SKILL.md                              # Hướng dẫn chuẩn cho AI Agent (YAML + 6 mục)
├── skills/ops-dependency-supplychain-security/SKILL.md         # Bản tương thích Plugin/Agents
├── plugin.json                           # Metadata Antigravity Plugin
├── README.md                             # Tài liệu hướng dẫn đầy đủ
└── assets/icon.svg
```

## Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
