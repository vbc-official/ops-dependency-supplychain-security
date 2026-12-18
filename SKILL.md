---
name: ops-dependency-supplychain-security
description: >-
  Kích hoạt khi: Dự án sử dụng hàng trăm gói thư viện mã nguồn mở (npm, PyPI, Composer, Go modules) lâu ngày chưa được kiểm tra lỗ hổng CVE. Thiết lập lớp bảo vệ chuỗi cung ứng phần mềm (Software Supply Chain Security): khóa chính xác phiên bản qua lockfile, quét lỗ hổng CVE trong thư viện (npm/pip/go) và Docker base image bằng Trivy/OSV-Scanner, cùng quy trình nâng cấp bản vá an toàn. Đầu ra: Tệp lockfile đầy đủ và Dockerfile sử dụng lệnh cài đặt frozen-lockfile.
---

# Quét lỗ hổng thư viện mã nguồn mở (npm audit, Trivy) và khóa phiên bản

> **Nhóm chuyên môn:** Hạ tầng Cloud, VPS, DevOps & SecOps | **Repository:** `vbc-official/ops-dependency-supplychain-security`

## 1. Khi nào kích hoạt
- Dự án sử dụng hàng trăm gói thư viện mã nguồn mở (npm, PyPI, Composer, Go modules) lâu ngày chưa được kiểm tra lỗ hổng CVE.
- Cần ngăn chặn rủi ro tấn công chuỗi cung ứng (gói độc hại mới phát hành, Typosquatting hoặc Dependency Confusion).
- Cần tích hợp cổng kiểm tra bảo mật tự động vào quy trình CI/CD trước khi đóng gói Docker image.

## 2. Căn cứ pháp lý & Chuẩn nghiệp vụ
- OWASP Top 10:2021 - A06:2021 (Vulnerable and Outdated Components) và A08:2021 (Software and Data Integrity Failures).
- NIST SSDF (Secure Software Development Framework - SP 800-218) về quản lý thành phần bên thứ ba.
- CISA Securing the Software Supply Chain Best Practices.

## 3. Dữ liệu đầu vào cần thu thập
| Thông tin cần có | Mô tả & Yêu cầu cụ thể |
| :--- | :--- |
| **Ngôn ngữ & Trình quản lý gói** | package-lock.json / pnpm-lock.yaml, requirements.txt / poetry.lock, go.sum hoặc Dockerfile. |
| **Ngưỡng chặn phát hành** | Chính sách chặn build khi phát hiện lỗ hổng mức Critical/High có bản vá. |
| **Công cụ tự động hóa** | GitHub Dependabot / Renovate và Trivy / OSV-Scanner trong CI. |
| **Danh sách Docker Base Images** | Các image nền đang dùng (node:20-alpine, python:3.12-slim, postgres:16). |

## 4. Quy trình thực hiện từng bước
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

## 5. Công thức & Quy tắc kiểm soát
- Quy tắc CI Build: Luôn dùng npm ci / --frozen-lockfile trong CI và Dockerfile; nghiêm cấm npm install không khóa phiên bản.
- Quy tắc Vá lỗi: Không bao giờ chạy npm audit fix --force trên nhánh chính vì nó có thể nâng cấp đột ngột (Breaking Major Version) làm hỏng ứng dụng.
- Tách bạch rủi ro: Ưu tiên vá 100% lỗ hổng Critical/High nằm trong dependencies runtime (dependencies), xử lý theo đợt đối với devDependencies.

## 6. Lỗi thường gặp & Checklist nghiệm thu
### Lỗi thực tế cần tránh
- [!] Không commit package-lock.json lên Git khiến mỗi lần deploy cài ra một phiên bản thư viện khác nhau và dễ dính lỗi bất ngờ.
- [!] Dùng base image quá cũ (ví dụ node:18-bullseye không cập nhật) chứa hàng trăm lỗ hổng hệ điều hành đã có bản vá.
- [!] Bỏ qua cảnh báo Dependabot suốt nhiều tháng đến khi tích tụ hàng trăm PR không thể gộp nổi.

### Checklist đầu ra bắt buộc
- [ ] Tệp lockfile đầy đủ và Dockerfile sử dụng lệnh cài đặt frozen-lockfile.
- [ ] Workflow CI tích hợp Trivy quét mã nguồn và Docker Image (chặn Critical/High có bản vá).
- [ ] Cấu hình Dependabot/Renovate tự động kiểm tra định kỳ hàng tuần.
- [ ] Báo cáo rà soát các CVE hiện có và kế hoạch nâng cấp an toàn.
