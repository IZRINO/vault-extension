param(
  [Parameter(Mandatory=$true)][int]$BrowserPid,
  [Parameter(Mandatory=$true)][string]$FieldName,
  [Parameter(Mandatory=$true)][string]$ExtensionName,
  [Parameter(Mandatory=$true)][string]$ItemName,
  [Parameter(Mandatory=$true)][string]$Profile
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class VaultMarkMenuFixture {
  [StructLayout(LayoutKind.Sequential)] public struct Point { public int X; public int Y; }
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out int pid);
  [DllImport("user32.dll")] public static extern IntPtr WindowFromPoint(Point point);
  [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr hwnd, uint flags);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint x, uint y, uint data, UIntPtr extra);
}
"@
[void][VaultMarkMenuFixture]::SetProcessDPIAware()
$window = Get-Process -Id $BrowserPid
if ($window.MainWindowHandle -eq [IntPtr]::Zero) { throw 'The fixture has no native window.' }
$processInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $BrowserPid"
$profileName = Split-Path -Leaf $Profile
if ($profileName -notmatch '^vault-login-marks-[a-zA-Z0-9]{6}$' -or
    (Split-Path -Parent $Profile) -ne [System.IO.Path]::GetTempPath().TrimEnd('\') -or
    -not $processInfo.CommandLine.Contains("--user-data-dir=$Profile") -and
    -not $processInfo.CommandLine.Contains("--user-data-dir=`"$Profile`"")) {
  throw 'Native inputs are only allowed in this test run''s temporary browser profile.'
}
$root = [System.Windows.Automation.AutomationElement]::FromHandle($window.MainWindowHandle)
$shell = New-Object -ComObject WScript.Shell
if (-not $shell.AppActivate($BrowserPid)) { throw 'Cannot activate the fixture window.' }

function Get-Owner([IntPtr]$handle) {
  $owner = 0
  [void][VaultMarkMenuFixture]::GetWindowThreadProcessId($handle, [ref]$owner)
  return $owner
}

function Assert-Foreground {
  $foreground = Get-Owner ([VaultMarkMenuFixture]::GetForegroundWindow())
  if ($foreground -ne $BrowserPid) {
    $process = Get-Process -Id $foreground -ErrorAction SilentlyContinue
    throw "The fixture lost foreground to process $foreground ($($process.ProcessName))."
  }
}

function Move-ToControl([System.Windows.Automation.AutomationElement]$element) {
  Assert-Foreground
  $rect = $element.Current.BoundingRectangle
  if ($rect.IsEmpty -or $rect.Width -le 0 -or $rect.Height -le 0) { throw 'The fixture control is not visible.' }
  $point = New-Object VaultMarkMenuFixture+Point
  $point.X = [int]($rect.Left + $rect.Width / 2)
  $point.Y = [int]($rect.Top + $rect.Height / 2)
  $handle = [VaultMarkMenuFixture]::WindowFromPoint($point)
  if ((Get-Owner $handle) -ne $BrowserPid -and
      (Get-Owner ([VaultMarkMenuFixture]::GetAncestor($handle, 2))) -ne $BrowserPid) {
    throw 'The fixture input is covered by another application.'
  }
  if (-not [VaultMarkMenuFixture]::SetCursorPos($point.X, $point.Y)) { throw 'Cannot move to the fixture control.' }
  [Console]::Error.WriteLine("Moved to '$($element.Current.Name)' at $($point.X),$($point.Y)")
}

function Find-Control($scope, $kind, [string]$name, [bool]$readingMenu = $false) {
  $matches = [System.Windows.Automation.Condition[]]@(
    [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ControlTypeProperty, $kind),
    [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::NameProperty, $name),
    [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $BrowserPid)
  )
  $condition = [System.Windows.Automation.AndCondition]::new($matches)
  $deadline = [DateTime]::UtcNow.AddSeconds(3)
  do {
    if (-not $readingMenu) { Assert-Foreground }
    try {
      foreach ($element in $scope.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)) {
        if ($element.Current.BoundingRectangle.Width -gt 0) { return $element }
      }
    } catch {
      if ($_.Exception.InnerException -isnot [System.Windows.Automation.ElementNotAvailableException]) { throw }
    }
    Start-Sleep -Milliseconds 100
  } while ([DateTime]::UtcNow -lt $deadline)
  throw "The fixture control was not visible: $name"
}

Start-Sleep -Milliseconds 250
$field = Find-Control $root ([System.Windows.Automation.ControlType]::Edit) $FieldName
Move-ToControl $field
Start-Sleep -Milliseconds 120
Assert-Foreground
[VaultMarkMenuFixture]::mouse_event(8, 0, 0, 0, [UIntPtr]::Zero)
[VaultMarkMenuFixture]::mouse_event(16, 0, 0, 0, [UIntPtr]::Zero)
Start-Sleep -Milliseconds 350
$desktop = [System.Windows.Automation.AutomationElement]::RootElement
$extension = Find-Control $desktop ([System.Windows.Automation.ControlType]::MenuItem) $ExtensionName $true
Move-ToControl $extension
$item = Find-Control $desktop ([System.Windows.Automation.ControlType]::MenuItem) $ItemName $true
Assert-Foreground
if (-not $item.Current.IsEnabled) { throw "The native menu item is disabled: $ItemName" }
$invoke = $null
if ($item.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$invoke)) {
  $invoke.Invoke()
  $activation = 'uia-invoke'
} else {
  Move-ToControl $item
  Start-Sleep -Milliseconds 150
  $item = Find-Control $desktop ([System.Windows.Automation.ControlType]::MenuItem) $ItemName $true
  Move-ToControl $item
  [VaultMarkMenuFixture]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero)
  [VaultMarkMenuFixture]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)
  $activation = 'mouse'
}
[pscustomobject]@{ item = $ItemName; activation = $activation } | ConvertTo-Json -Compress
