$ErrorActionPreference = 'Stop'
$exe = $env:TB_GUI_EXE
$autoStart = $env:TB_GUI_START -eq '1'
Remove-Item Env:TB_GUI_SCRIPT, Env:TB_GUI_EXE, Env:TB_GUI_START
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()

$form = [Windows.Forms.Form]::new()
$iconData = [IO.MemoryStream]::new()
[Console]::OpenStandardInput().CopyTo($iconData)
$iconData.Position = 0
$form.Icon = [Drawing.Icon]::new($iconData)
$form.Text = 'TetherBypass'
$form.StartPosition = 'CenterScreen'
$form.ClientSize = [Drawing.Size]::new(640, 390)
$form.MinimumSize = [Drawing.Size]::new(480, 320)
$form.Font = [Drawing.Font]::new('Segoe UI', 10)

$layout = [Windows.Forms.TableLayoutPanel]::new()
$layout.Dock = 'Fill'
$layout.Padding = [Windows.Forms.Padding]::new(16)
$layout.ColumnCount = 1
$layout.RowCount = 3
$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 40))
$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 44))
$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
$form.Controls.Add($layout)

$status = [Windows.Forms.Label]::new()
$status.Dock = 'Fill'
$status.TextAlign = 'MiddleLeft'
$status.Text = '꺼짐'
$layout.Controls.Add($status, 0, 0)

$actions = [Windows.Forms.FlowLayoutPanel]::new()
$actions.Dock = 'Fill'
$layout.Controls.Add($actions, 0, 1)
$start = [Windows.Forms.Button]::new()
$start.Text = '핫스팟 대기 시작'
$start.AutoSize = $true
$actions.Controls.Add($start)
$stop = [Windows.Forms.Button]::new()
$stop.Text = '종료 및 복구'
$stop.AutoSize = $true
$stop.Enabled = $false
$actions.Controls.Add($stop)

$log = [Windows.Forms.TextBox]::new()
$log.Multiline = $true
$log.ReadOnly = $true
$log.ScrollBars = 'Vertical'
$log.Dock = 'Fill'
$layout.Controls.Add($log, 0, 2)

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$script:worker = $null
$script:stopping = $false
$script:closeAfterStop = $false
$timer = [Windows.Forms.Timer]::new()
$timer.Interval = 100

function Start-Tunnel {
    try {
        if (!$admin) {
            Start-Process -FilePath $exe -ArgumentList 'gui-start' -Verb RunAs
            $form.Close()
            return
        }
        $info = [Diagnostics.ProcessStartInfo]::new($exe, 'gui-worker')
        $info.WorkingDirectory = [IO.Path]::GetDirectoryName($exe)
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $info.StandardOutputEncoding = [Text.Encoding]::UTF8
        $info.StandardErrorEncoding = [Text.Encoding]::UTF8
        $script:worker = [Diagnostics.Process]::Start($info)
        $script:outputLine = $worker.StandardOutput.ReadLineAsync()
        $script:errorLine = $worker.StandardError.ReadLineAsync()
        $script:stopping = $false
        $log.Clear()
        $status.Text = '시작 중…'
        $start.Enabled = $false
        $stop.Enabled = $true
        $timer.Start()
    } catch {
        $status.Text = '시작 실패'
        $log.AppendText($_.Exception.Message + [Environment]::NewLine)
        if ($worker) {
            $worker.StandardInput.Close()
            $timer.Start()
        }
    }
}

function Request-TunnelStop {
    if (!$worker -or $stopping) { return }
    $script:stopping = $true
    $status.Text = '네트워크 복구 중…'
    $stop.Enabled = $false
    $worker.StandardInput.Close()
}

function Write-TunnelLine($line) {
    if ($log.TextLength -gt 32000) { $log.Clear() }
    $log.AppendText($line + [Environment]::NewLine)
    if ($stopping) { return }
    switch -Wildcard ($line) {
        'Wi-Fi 외부 통신 차단 중*' { $status.Text = '핫스팟 연결 대기 중' }
        '*SOCKS5 프록시*'         { $status.Text = '폰 프록시 확인 중' }
        '터널 동작 중*'           { $status.Text = '터널 연결됨' }
        '*연결이 끊겨 대기를 종료*' { $status.Text = '네트워크 복구 중…' }
        '*3회 연속 실패*'         { $status.Text = '네트워크 복구 중…' }
    }
}

$timer.Add_Tick({
    for ($i = 0; $i -lt 100 -and $outputLine -and $outputLine.IsCompleted; $i++) {
        $line = $outputLine.GetAwaiter().GetResult()
        if ($null -eq $line) { $script:outputLine = $null; break }
        Write-TunnelLine $line
        $script:outputLine = $worker.StandardOutput.ReadLineAsync()
    }
    for ($i = 0; $i -lt 100 -and $errorLine -and $errorLine.IsCompleted; $i++) {
        $line = $errorLine.GetAwaiter().GetResult()
        if ($null -eq $line) { $script:errorLine = $null; break }
        Write-TunnelLine $line
        $script:errorLine = $worker.StandardError.ReadLineAsync()
    }
    if ($worker.HasExited -and !$outputLine -and !$errorLine) {
        $timer.Stop()
        $success = $worker.ExitCode -eq 0
        $worker.Dispose()
        $script:worker = $null
        $start.Enabled = $true
        $stop.Enabled = $false
        if ($success) {
            $status.Text = '종료 · 네트워크 복구 완료'
            if ($closeAfterStop) { $form.Close() }
        } else {
            $status.Text = '종료 · 오류 로그 확인'
            $script:closeAfterStop = $false
        }
    }
})

$start.Add_Click({ Start-Tunnel })
$stop.Add_Click({ Request-TunnelStop })
$form.Add_FormClosing({
    param($sender, $eventArgs)
    if ($worker) {
        $eventArgs.Cancel = $true
        $script:closeAfterStop = $true
        Request-TunnelStop
    }
})
if ($autoStart) {
    $form.Add_Shown({
        if ($admin) { Start-Tunnel }
        else { $status.Text = '관리자 권한이 필요합니다.' }
    })
}
try {
    [void]$form.ShowDialog()
} finally {
    Request-TunnelStop
    $timer.Dispose()
    $form.Dispose()
}
