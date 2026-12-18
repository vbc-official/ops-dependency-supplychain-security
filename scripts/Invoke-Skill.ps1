<#
.SYNOPSIS
PowerShell runner for standalone skill repository ops-dependency-supplychain-security.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/ops-dependency-supplychain-security'
)

$ErrorActionPreference = 'Stop'
$SkillId = '448'
$SkillSlug = 'ops-dependency-supplychain-security'
$RepoUrl = 'https://github.com/vbc-official/ops-dependency-supplychain-security.git'

$RequiredInputs = @(
    @{ Field = 'Ngôn ngữ & Trình quản lý gói'; Detail = 'package-lock.json / pnpm-lock.yaml, requirements.txt / poetry.lock, go.sum hoặc Dockerfile.' },
    @{ Field = 'Ngưỡng chặn phát hành'; Detail = 'Chính sách chặn build khi phát hiện lỗ hổng mức Critical/High có bản vá.' },
    @{ Field = 'Công cụ tự động hóa'; Detail = 'GitHub Dependabot / Renovate và Trivy / OSV-Scanner trong CI.' },
    @{ Field = 'Danh sách Docker Base Images'; Detail = 'Các image nền đang dùng (node:20-alpine, python:3.12-slim, postgres:16).' }
)
$Checklist = @(
    'Tệp lockfile đầy đủ và Dockerfile sử dụng lệnh cài đặt frozen-lockfile.',
    'Workflow CI tích hợp Trivy quét mã nguồn và Docker Image (chặn Critical/High có bản vá).',
    'Cấu hình Dependabot/Renovate tự động kiểm tra định kỳ hàng tuần.',
    'Báo cáo rà soát các CVE hiện có và kế hoạch nâng cấp an toàn.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Quét lỗ hổng thư viện mã nguồn mở (npm audit, Trivy) và khóa phiên bản'
            Category = 'Hạ tầng Cloud, VPS, DevOps & SecOps'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
