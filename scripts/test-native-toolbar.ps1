param(
  [Parameter(Mandatory=$true)][ValidateSet('edge','helium')][string]$Browser,
  [Parameter(Mandatory=$true)][int]$BrowserPid,
  [Parameter(Mandatory=$true)][string]$Profile,
  [Parameter(Mandatory=$true)][ValidateSet('Pin','Capture','OpenPopup')][string]$Operation,
  [string]$PinName,
  [string]$WarningName,
  [string]$CloseName,
  [string]$Title,
  [string]$BadgeColor,
  [switch]$ConflictBadge,
  [string]$ImagePath
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,System.Drawing
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class VaultToolbarFixture {
  [StructLayout(LayoutKind.Sequential)] public struct Point { public int X; public int Y; }
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out int pid);
  [DllImport("user32.dll")] public static extern IntPtr WindowFromPoint(Point point);
  [DllImport("user32.dll")] public static extern bool GetCursorPos(out Point point);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint x, uint y, uint data, UIntPtr extra);
}
"@
[void][VaultToolbarFixture]::SetProcessDPIAware()
$processInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $BrowserPid"
$expectedName = if ($Browser -eq 'edge') { 'msedge.exe' } else { 'chrome.exe' }
$profileArgument = [regex]::Escape($Profile)
if ($processInfo.Name -ne $expectedName -or
    (Split-Path -Leaf $Profile) -notmatch '^vault-native-toolbar-[a-zA-Z0-9]{6}$' -or
    (Split-Path -Parent $Profile) -ne [IO.Path]::GetTempPath().TrimEnd('\') -or
    $processInfo.CommandLine -notmatch "(?:^|\s)--user-data-dir=(?:`"$profileArgument`"|$profileArgument)(?:\s|$)") {
  throw 'Native toolbar inputs require this run''s temporary browser profile.'
}
$handle = (Get-Process -Id $BrowserPid).MainWindowHandle
if ($handle -eq [IntPtr]::Zero) { throw 'The fixture has no native window.' }
$root = [System.Windows.Automation.AutomationElement]::FromHandle($handle)
$owned = [System.Windows.Automation.PropertyCondition]::new(
  [System.Windows.Automation.AutomationElement]::ProcessIdProperty, $BrowserPid)

function Get-Owner([IntPtr]$WindowHandle) {
  $owner = 0
  [void][VaultToolbarFixture]::GetWindowThreadProcessId($WindowHandle, [ref]$owner)
  return $owner
}

function Assert-Foreground {
  if ((Get-Owner ([VaultToolbarFixture]::GetForegroundWindow())) -ne $BrowserPid) {
    throw 'The fixture has lost foreground.'
  }
}

function New-OwnedPoint([int]$X, [int]$Y) {
  $point = New-Object VaultToolbarFixture+Point
  $point.X = $X
  $point.Y = $Y
  if ((Get-Owner ([VaultToolbarFixture]::WindowFromPoint($point))) -ne $BrowserPid) {
    throw "Another process covers $X,$Y in the toolbar fixture."
  }
  return $point
}

function Move-Pointer([int]$X, [int]$Y) {
  Assert-Foreground
  $point = New-OwnedPoint $X $Y
  if (-not [VaultToolbarFixture]::SetCursorPos($point.X, $point.Y)) { throw 'Cannot position the fixture pointer.' }
}

function Move-To($Control) {
  $rect = $Control.Current.BoundingRectangle
  Move-Pointer ([int]($rect.Left + $rect.Width / 2)) ([int]($rect.Top + $rect.Height / 2))
}

function Click-Control($Control) {
  Move-To $Control
  Assert-Foreground
  [VaultToolbarFixture]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero)
  [VaultToolbarFixture]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)
}

function Find-Control($Scope, [string]$Class, [string]$Name = '', [switch]$TitlePrefix) {
  $classCondition = [System.Windows.Automation.PropertyCondition]::new(
    [System.Windows.Automation.AutomationElement]::ClassNameProperty, $Class)
  $condition = [System.Windows.Automation.AndCondition]::new($classCondition, $owned)
  try {
    foreach ($element in $Scope.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition)) {
      $current = $element.Current
      if ($current.BoundingRectangle.Width -le 0 -or $current.BoundingRectangle.Height -le 0) { continue }
      if (!$Name -or $current.Name -ceq $Name -or ($TitlePrefix -and
          $current.Name.StartsWith($Name, [StringComparison]::Ordinal))) { return $element }
    }
  } catch {
    if ($_.Exception.InnerException -isnot [System.Windows.Automation.ElementNotAvailableException]) { throw }
  }
  return $null
}

function Wait-ForControl([scriptblock]$Read, [string]$Label, [int]$Timeout = 4000) {
  $deadline = [DateTime]::UtcNow.AddMilliseconds($Timeout)
  do {
    Assert-Foreground
    $element = & $Read
    if ($null -ne $element) { return $element }
    Start-Sleep -Milliseconds 100
  } while ([DateTime]::UtcNow -lt $deadline)
  throw "Native toolbar control not observed: $Label"
}

$shell = New-Object -ComObject WScript.Shell
if ((Get-Owner ([VaultToolbarFixture]::GetForegroundWindow())) -ne $BrowserPid) {
  if (-not $shell.AppActivate($BrowserPid)) { throw 'Cannot activate the fixture window.' }
  Start-Sleep -Milliseconds 200
}
Assert-Foreground
$desktop = [System.Windows.Automation.AutomationElement]::RootElement
$hubClass = if ($Browser -eq 'edge') { 'EdgeExtensionsHubButton' } else { 'ExtensionsToolbarButton' }
$hub = Wait-ForControl { Find-Control $root $hubClass } 'Extensions'

if ($Operation -eq 'Pin') {
  $pinClass = if ($Browser -eq 'edge') { 'ImageButton' } else { 'HoverButton' }
  Click-Control $hub
  $dialogOrPin = Wait-ForControl {
    $pin = Find-Control $root $pinClass $PinName
    if ($pin) { return $pin }
    if ($WarningName) { Find-Control $root 'Chrome_WidgetWin_2' $WarningName }
  } $PinName
  if ($WarningName -and $dialogOrPin.Current.Name -eq $WarningName) {
    $close = Wait-ForControl { Find-Control $dialogOrPin 'ImageButton' $CloseName } 'Close the Edge announcement'
    Click-Control $close
    Start-Sleep -Milliseconds 250
    $pin = Find-Control $root $pinClass $PinName
    if ($null -eq $pin) { Click-Control $hub }
    $dialogOrPin = Wait-ForControl { Find-Control $root $pinClass $PinName } $PinName
  }
  Click-Control $dialogOrPin
  Start-Sleep -Milliseconds 250
  Assert-Foreground
  $shell.SendKeys('{ESC}')
  [pscustomobject]@{ pinControl = $PinName } | ConvertTo-Json -Compress
  return
}

if (!$Title) { throw 'The expected toolbar title is required.' }
try { $action = Wait-ForControl { Find-Control $root 'ToolbarActionView' $Title -TitlePrefix } $Title } catch {
  $toolbarClass = [System.Windows.Automation.PropertyCondition]::new(
    [System.Windows.Automation.AutomationElement]::ClassNameProperty, 'ToolbarActionView')
  $visibleNames = @($root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $toolbarClass) |
    ForEach-Object { $_.Current.Name }) -join '; '
  throw "$($_.Exception.Message). Observed actions: $visibleNames"
}
if ($Operation -eq 'OpenPopup') {
  $actionName = $action.Current.Name
  Click-Control $action
  [pscustomobject]@{ clicked = $actionName } | ConvertTo-Json -Compress
  return
}
if (!$ImagePath) { throw 'Capture requires an image path.' }
$actionRect = $action.Current.BoundingRectangle
function Hover-ForTooltip($Other) {
  Move-To $Other
  Start-Sleep -Milliseconds 260
  Move-To $action
  Wait-ForControl { Find-Control $desktop 'TooltipViewAura' $Title -TitlePrefix } "hover tooltip for $Title" 1600
}
try {
  $tooltip = Hover-ForTooltip $hub
} catch {
  $reload = Wait-ForControl { Find-Control $root 'ReloadButton' } 'Reload'
  try {
    $tooltip = Hover-ForTooltip $reload
  } catch {
    $pointer = New-Object VaultToolbarFixture+Point
    [void][VaultToolbarFixture]::GetCursorPos([ref]$pointer)
    $visible = Find-Control $desktop 'TooltipViewAura'
    throw "$($_.Exception.Message). Pointer $($pointer.X),$($pointer.Y); visible tooltip '$($visible.Current.Name)'."
  }
}
$tipRect = $tooltip.Current.BoundingRectangle
$tooltipText = $tooltip.Current.Name
$left = [int][Math]::Min($actionRect.Left, $tipRect.Left)
$top = [int][Math]::Min($actionRect.Top, $tipRect.Top)
$right = [int][Math]::Max($actionRect.Right, $tipRect.Right)
$bottom = [int][Math]::Max($actionRect.Bottom, $tipRect.Bottom)
for ($x = $left; $x -lt $right; $x += 8) {
  for ($y = $top; $y -lt $bottom; $y += 8) { [void](New-OwnedPoint $x $y) }
}
[void](New-OwnedPoint ($right - 1) ($bottom - 1))
Assert-Foreground
$bitmap = [Drawing.Bitmap]::new(($right - $left), ($bottom - $top))
$graphics = [Drawing.Graphics]::FromImage($bitmap)
try {
  $graphics.CopyFromScreen($left, $top, 0, 0, $bitmap.Size)
  $bitmap.Save($ImagePath, [Drawing.Imaging.ImageFormat]::Png)
  $badgePixels = 0
  $upperBadgePixels = 0
  $lowerBadgePixels = 0
  if ($BadgeColor) {
    $expected = [Drawing.ColorTranslator]::FromHtml($BadgeColor)
    $middle = $actionRect.Top + $actionRect.Height / 2
    for ($x = [int]$actionRect.Left; $x -lt $actionRect.Right; $x++) {
      for ($y = [int]$actionRect.Top; $y -lt $actionRect.Bottom; $y++) {
        $pixel = $bitmap.GetPixel(($x - $left), ($y - $top))
        if ([Math]::Abs($pixel.R - $expected.R) -le 16 -and [Math]::Abs($pixel.G - $expected.G) -le 16 -and
            [Math]::Abs($pixel.B - $expected.B) -le 16) {
          $badgePixels++
          if ($y -lt $middle) { $upperBadgePixels++ }
          else { $lowerBadgePixels++ }
        }
      }
    }
    if (!$badgePixels) { throw "The native action image has no pixels matching $BadgeColor." }
    if ($ConflictBadge -and ($upperBadgePixels -lt 4 -or $lowerBadgePixels -lt 4)) {
      throw "Conflict icon and native count do not occupy distinct regions ($upperBadgePixels upper, $lowerBadgePixels lower)."
    }
  }
  [pscustomobject]@{ action = $action.Current.Name; tooltip = $tooltipText; badgePixels = $badgePixels
    upperBadgePixels = $upperBadgePixels; lowerBadgePixels = $lowerBadgePixels
    width = $bitmap.Width; height = $bitmap.Height } | ConvertTo-Json -Compress
} finally { $graphics.Dispose(); $bitmap.Dispose() }
