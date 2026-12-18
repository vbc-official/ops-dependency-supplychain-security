import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
