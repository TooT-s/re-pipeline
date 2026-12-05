# Shared UI helpers for the IDA/JEB automation scripts.
# Answers the modal dialogs IDA throws at startup and on exit, so the stack can
# be brought up / torn down without a human clicking anything.
#
# Handled:
#   "Please confirm"  (unpacked database after an improper close) -> Proceed with unpacked base
#   "Save database"   (packing choice on exit)                    -> Save (default: Pack database (Store))
#   anything else with OK / Yes

function Invoke-UiaButton {
  param($Dialog, [string[]]$Labels)
  foreach ($label in $Labels) {
    $cond = New-Object System.Windows.Automation.PropertyCondition(
      [System.Windows.Automation.AutomationElement]::NameProperty, $label)
    $btn = $Dialog.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $cond)
    if ($btn) {
      try {
        $btn.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
        return $label
      }
      catch { }
    }
  }
  return $null
}

function Find-UiaWindow {
  param([string]$Title)
  $root = [System.Windows.Automation.AutomationElement]::RootElement
  $cond = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::NameProperty, $Title)
  foreach ($scope in @([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.TreeScope]::Descendants)) {
    $w = $root.FindFirst($scope, $cond)
    if ($w) { return $w }
  }
  return $null
}

function Dismiss-IdaModal {
  param([switch]$Quiet)

  try {
    Add-Type -AssemblyName UIAutomationClient -ErrorAction Stop
    Add-Type -AssemblyName UIAutomationTypes -ErrorAction Stop
  }
  catch { return $false }

  # 1) database was not closed properly -> keep the data, let the next clean exit pack it
  $dlg = Find-UiaWindow 'Please confirm'
  if ($dlg) {
    $hit = Invoke-UiaButton $dlg @('Proceed with unpacked base', 'Restore packed base (DISCARD unpacked)')
    if (-not $hit) {
      # follow-up prompt: "Database for file 'x.id0' is not closed. Do you want IDA to repair it?"
      # answer No -> fall back to the packed .i64 instead of a risky auto-repair/upgrade
      $hit = Invoke-UiaButton $dlg @('No', '&No', '否')
    }
    if ($hit) {
      if (-not $Quiet) { Write-Host ("  [auto] answered 'Please confirm' with '{0}'" -f $hit) }
      return $true
    }
    # last resort for any other confirm box
    $hit = Invoke-UiaButton $dlg @('OK', 'Yes', '&Yes')
    if ($hit) {
      if (-not $Quiet) { Write-Host ("  [auto] answered 'Please confirm' with '{0}'" -f $hit) }
      return $true
    }
  }

  # 2) packing choice on exit -> Save with the default "Pack database (Store)"
  $dlg = Find-UiaWindow 'Save database'
  if ($dlg) {
    $hit = Invoke-UiaButton $dlg @('Save', '保存')
    if ($hit) {
      if (-not $Quiet) { Write-Host ("  [auto] answered 'Save database' with '{0}' (Pack database (Store))" -f $hit) }
      return $true
    }
  }

  # 3) generic plugin/init warnings
  foreach ($title in @('Warning', 'Information', 'Question', 'IDA')) {
    $dlg = Find-UiaWindow $title
    if (-not $dlg) { continue }
    $hit = Invoke-UiaButton $dlg @('OK', '&OK', 'Yes', '&Yes', '确定')
    if ($hit) {
      if (-not $Quiet) { Write-Host ("  [auto] dismissed modal '{0}' via '{1}'" -f $title, $hit) }
      return $true
    }
  }

  return $false
}
