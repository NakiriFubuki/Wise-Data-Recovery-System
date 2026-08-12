Add-Type -AssemblyName System.Drawing

function New-ScreenshotPng {
    param(
        [string]$Path,
        [string]$Title,
        [string]$Subtitle,
        [string[]]$Lines
    )

    $w = 960
    $h = 600
    $bmp = New-Object System.Drawing.Bitmap $w, $h
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit

    $bg = [System.Drawing.Color]::FromArgb(11, 18, 32)
    $panel = [System.Drawing.Color]::FromArgb(15, 23, 42)
    $border = [System.Drawing.Color]::FromArgb(30, 41, 59)
    $accent = [System.Drawing.Color]::FromArgb(59, 130, 246)
    $green = [System.Drawing.Color]::FromArgb(34, 197, 94)
    $text = [System.Drawing.Color]::FromArgb(226, 232, 240)
    $muted = [System.Drawing.Color]::FromArgb(148, 163, 184)

    $g.Clear($bg)
    $brushPanel = New-Object System.Drawing.SolidBrush $panel
    $brushText = New-Object System.Drawing.SolidBrush $text
    $brushMuted = New-Object System.Drawing.SolidBrush $muted
    $brushAccent = New-Object System.Drawing.SolidBrush $accent
    $brushGreen = New-Object System.Drawing.SolidBrush $green
    $penBorder = New-Object System.Drawing.Pen $border, 2
    $penAccent = New-Object System.Drawing.Pen $accent, 2
    $fontTitle = [System.Drawing.Font]::new("Segoe UI", 24, [System.Drawing.FontStyle]::Bold)
    $fontSub = [System.Drawing.Font]::new("Segoe UI", 16, [System.Drawing.FontStyle]::Bold)
    $fontBody = [System.Drawing.Font]::new("Segoe UI", 13)
    $fontSmall = [System.Drawing.Font]::new("Segoe UI", 12)

    $g.FillRectangle($brushPanel, 24, 24, 912, 552)
    $g.DrawRectangle($penBorder, 24, 24, 912, 552)
    $g.DrawString($Title, $fontTitle, $brushText, 48, 48)
    $g.DrawString($Subtitle, $fontSub, $brushAccent, 48, 92)

    $y = 140
    foreach ($line in $Lines) {
        $g.FillRectangle((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(11, 19, 36))), 48, $y, 864, 42)
        $g.DrawRectangle($penBorder, 48, $y, 864, 42)
        $g.DrawString($line, $fontBody, $brushText, 64, ($y + 11))
        $y += 52
    }

    $g.FillRectangle((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(20, 83, 45))), 48, 470, 280, 48)
    $g.DrawRectangle((New-Object System.Drawing.Pen $green, 2), 48, 470, 280, 48)
    $g.DrawString("Wise Data Recovery", $fontSmall, $brushGreen, 110, 486)

    $g.DrawString($Title, $fontSub, $brushMuted, 360, 560)

    $dir = Split-Path $Path -Parent
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)

    $g.Dispose(); $bmp.Dispose()
    $brushPanel.Dispose(); $brushText.Dispose(); $brushMuted.Dispose()
    $brushAccent.Dispose(); $brushGreen.Dispose()
    $penBorder.Dispose(); $penAccent.Dispose()
    $fontTitle.Dispose(); $fontSub.Dispose(); $fontBody.Dispose(); $fontSmall.Dispose()
}

$root = Split-Path -Parent $MyInvocation.MyCommand.Path

New-ScreenshotPng -Path (Join-Path $root "01-home.png") -Title "Home Dashboard" -Subtitle "PC Disk + Mobile Phone recovery hub" -Lines @(
    "Target: PC Disk / Mobile Phone",
    "Scan modes: Quick ù Just Deleted ù Maximum ù Deep",
    "Results table with integrity badges",
    "Hot Vault + Desktop Guard protection buttons"
)

New-ScreenshotPng -Path (Join-Path $root "02-pc-scan.png") -Title "PC Quick Scan" -Subtitle "Drive D: ù Recycle Bin + MFT just-deleted" -Lines @(
    "vacation.jpg ù 3.4 MB ù Excellent ù Recycle Bin",
    "report.pdf ù 512 KB ù Metadata only ù MFT",
    "Progress: scanning deleted media orphansù",
    "Recover Selected Files ? user folder"
)

New-ScreenshotPng -Path (Join-Path $root "03-mobile-scan.png") -Title "Mobile ADB Scan" -Subtitle "vivo Y31A ù Android 5.1.1 ù Non-root" -Lines @(
    "preview_carved_01.jpg ù Partial ù imgcache carve",
    "IMG_20180701.jpg ù Excellent ù Hot Vault",
    "thumb_0042.jpg ù Partial ù .thumbnails",
    "Showing 12 deleted/orphan results"
)

New-ScreenshotPng -Path (Join-Path $root "04-hot-vault.png") -Title "Hot Vault Protection" -Subtitle "Auto pre-delete backup to PC + phone shadow" -Lines @(
    "Vault synced ù watching deletes for 10 minutes",
    "PC: HotVault\serial\ full media copies",
    "Phone: .WiseDataShadow on-device backup",
    "Delete now ? 100% recoverable copy appears"
)

New-ScreenshotPng -Path (Join-Path $root "05-preview-recover.png") -Title "Preview and Recover" -Subtitle "Read-only validated preview + export" -Lines @(
    "Preview panel ù JPEG/PNG magic-byte validated",
    "Recovery folder: D:\RecoveredPhotos\",
    "Browseù choose export destination",
    "Recover Selected Files ù OK: 1 ù Failed: 0"
)

New-ScreenshotPng -Path (Join-Path $root "06-desktop-guard.png") -Title "Desktop Guard" -Subtitle "Shift+Delete protection for Desktop files" -Lines @(
    "Step 1: Desktop Guard ? vault desktop files",
    "Step 2: Shift+Delete target file",
    "Step 3: Green row appears with 100% PC copy",
    "Recover to any folder ù never writes source disk"
)

Write-Host "Generated PNG screenshots in $root"
