# SPDX-License-Identifier: MIT OR Apache-2.0
# Registers distinct Windows Explorer icons for .wimp (purple Slash) and .wsec (teal wire frame)
# in user scope (HKCU:\Software\Classes — NO admin required).
# Usage:
#   .\install-file-icons.ps1             # install
#   .\install-file-icons.ps1 -Uninstall  # remove
param([switch]$Uninstall)

$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$wimpIco = Join-Path $dir "wimp.ico"
$wsecIco = Join-Path $dir "wsec.ico"

if ($Uninstall) {
    foreach ($k in @(
        "HKCU:\Software\Classes\.wimp",
        "HKCU:\Software\Classes\.wsec",
        "HKCU:\Software\Classes\WIMP.Program",
        "HKCU:\Software\Classes\WIMP.WireSpec"
    )) {
        if (Test-Path $k) { Remove-Item -Path $k -Recurse -Force }
    }
    Write-Host "Removed .wimp and .wsec Explorer icon associations."
} else {
    New-Item -Path "HKCU:\Software\Classes\.wimp" -Force | Set-ItemProperty -Name "(default)" -Value "WIMP.Program"
    New-Item -Path "HKCU:\Software\Classes\WIMP.Program" -Force | Set-ItemProperty -Name "(default)" -Value "WIMP Program / Guard"
    New-Item -Path "HKCU:\Software\Classes\WIMP.Program\DefaultIcon" -Force | Set-ItemProperty -Name "(default)" -Value "$wimpIco,0"

    New-Item -Path "HKCU:\Software\Classes\.wsec" -Force | Set-ItemProperty -Name "(default)" -Value "WIMP.WireSpec"
    New-Item -Path "HKCU:\Software\Classes\WIMP.WireSpec" -Force | Set-ItemProperty -Name "(default)" -Value "WIMP Wire Protocol Spec"
    New-Item -Path "HKCU:\Software\Classes\WIMP.WireSpec\DefaultIcon" -Force | Set-ItemProperty -Name "(default)" -Value "$wsecIco,0"

    Write-Host "Installed distinct Explorer icons for .wimp ($wimpIco) and .wsec ($wsecIco)."
    Write-Host "Run 'ie4uinit.exe -show' or restart Explorer to refresh cached icons."
}
