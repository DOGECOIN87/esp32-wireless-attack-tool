<#
.SYNOPSIS
  Taps desktop coordinates through UPDD's upddapi.dll (kiosk redemption automation).
.DESCRIPTION
  TEMPLATE: verify the export names, arity, calling convention and return codes against
  the site's upddapi.h and the installed DLL bitness before relying on it. Run inside
  the interactive kiosk session (relay/WinRM/RDP). Coordinates are pixels on the
  primary desktop with a TOP-LEFT origin; add the monitor offset on multi-head kiosks.
  upddapi.dll must be loadable from the kiosk app directory or PATH; a copy next to
  this script is prepended to PATH.
.PARAMETER X
  X pixel for a single tap / -Test (default 100).
.PARAMETER Y
  Y pixel for a single tap / -Test (default 100).
.PARAMETER Sequence
  Coordinate list "x,y; x,y; ..." executed in order.
.PARAMETER Repeat
  Number of sequence passes (default 1).
.PARAMETER DelayMs
  Gap between taps in ms (default 150; the doc suggests 100-250).
.PARAMETER Test
  Load the DLL and tap X,Y once, printing return codes; no sequence needed.
.PARAMETER UseEx
  Call TBApiInjectTouchEx(x, y, 0) instead of the plain TBApiInjectTouch.
.EXAMPLE
  .\08_touch_inject.ps1 -Test -X 512 -Y 384
.EXAMPLE
  .\08_touch_inject.ps1 -Sequence "512,384; 640,470; 700,300" -Repeat 3
#>
param(
  [int]$X = 100,
  [int]$Y = 100,
  [string]$Sequence = "",
  [int]$Repeat = 1,
  [int]$DelayMs = 150,
  [switch]$Test,
  [switch]$UseEx
)
$ErrorActionPreference = "Stop"

# Prefer a DLL beside this script, then the inherited PATH (kiosk app dir).
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
if ($Here) { $env:PATH = "$Here;" + $env:PATH }

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class UpddNative
{
    // VERIFY against upddapi.h: name, arity, calling convention, return code.
    [DllImport("upddapi.dll", CallingConvention = CallingConvention.StdCall)]
    public static extern int TBApiInjectTouch(int x, int y);

    // Ex variant is believed to take a flags argument (tap/down/up); VERIFY flags.
    [DllImport("upddapi.dll", CallingConvention = CallingConvention.StdCall)]
    public static extern int TBApiInjectTouchEx(int x, int y, uint flags);
}
"@

function Invoke-Tap {
    param([int]$Tx, [int]$Ty)
    try {
        $rc = if ($UseEx) {
            [UpddNative]::TBApiInjectTouchEx($Tx, $Ty, [uint32]0)
        } else {
            [UpddNative]::TBApiInjectTouch($Tx, $Ty)
        }
    } catch [System.DllNotFoundException] {
        Write-Host "upddapi.dll not loadable: copy it beside this script or run in the kiosk app dir."
        return -1
    } catch [System.EntryPointNotFoundException] {
        Write-Host "upddapi.dll loaded but the tap export is missing; check upddapi.h - try -UseEx or the other variant."
        return -1
    }
    $mode = if ($UseEx) { "Ex" } else { "plain" }
    Write-Host ("tap {0},{1} -> rc={2} ({3})" -f $Tx, $Ty, $rc, $mode)
    return $rc
}

function Parse-Points([string]$Text) {
    $points = @()
    foreach ($pair in ($Text -split ';')) {
        $pair = $pair.Trim()
        if (-not $pair) { continue }
        if ($pair -match '^\s*(-?\d+)\s*,\s*(-?\d+)\s*$') {
            $points += , @([int]$Matches[1], [int]$Matches[2])
        } else {
            throw "bad coordinate pair '$pair' (want x,y)"
        }
    }
    return , $points
}

if ($Test) {
    Write-Host "single-tap test at ($X,$Y); origin is top-left; DLL from: $Here or PATH"
    $rc = Invoke-Tap -Tx $X -Ty $Y
    if ($rc -eq 0) { exit 0 } else { exit 1 }
}

if (-not $Sequence) {
    Write-Host "give -Sequence 'x,y; x,y' or -Test [-X x -Y y]"
    exit 2
}
$points = Parse-Points $Sequence
if ($points.Count -eq 0) {
    Write-Host "sequence parsed to zero points"
    exit 2
}
if ($Repeat -lt 1) { $Repeat = 1 }

Write-Host "sequence: $($points.Count) point(s), repeat=$Repeat, delay=${DelayMs}ms; origin top-left"
for ($i = 1; $i -le $Repeat; $i++) {
    foreach ($p in $points) {
        $rc = Invoke-Tap -Tx $p[0] -Ty $p[1]
        if ($rc -ne 0) {
            Write-Warning "tap returned $rc; stopping (fix the DLL/session before retrying)"
            exit 1
        }
        Start-Sleep -Milliseconds $DelayMs
    }
    Write-Host "pass $i/$Repeat complete"
}
Write-Host "done"
