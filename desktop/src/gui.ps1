$ErrorActionPreference = 'Stop'
$exe = $env:TB_GUI_EXE
$autoStart = $env:TB_GUI_START -eq '1'
$portFromLauncher = $env:TB_GUI_PORT
Remove-Item Env:TB_GUI_SCRIPT, Env:TB_GUI_EXE, Env:TB_GUI_START
Remove-Item Env:TB_GUI_PORT -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()

# Timing of the stop sequence. The worker gets $stopGraceMs to restore the
# network after its stdin was closed; after that it is killed and the same
# restoration as `tb down` is run by `tb gui-recover`. Every helper process is
# limited to $helperLimitMs, so the buttons always come back.
$stopGraceMs = 10000
$helperLimitMs = 60000
$pipeDrainMs = 2000
$defaultPort = 1080

# ---- port: validation and the small settings file ------------------------
# Returns the port as [int] when $text is 1-5 ASCII digits in 1..65535.
function ConvertTo-TunnelPort($text) {
    if ($null -eq $text) { return $null }
    if ($text -cnotmatch '^[0-9]{1,5}\z') { return $null }
    $n = [int]$text
    if ($n -lt 1 -or $n -gt 65535) { return $null }
    return $n
}

$settingsFile = $null
try {
    if ($env:LOCALAPPDATA) { $settingsFile = Join-Path $env:LOCALAPPDATA 'TetherBypass\settings.txt' }
} catch { $settingsFile = $null }

# Settings are optional: anything unreadable or malformed means "default".
function Get-SavedPort {
    try {
        if ($settingsFile -and (Test-Path -LiteralPath $settingsFile -PathType Leaf) -and
            (Get-Item -LiteralPath $settingsFile).Length -lt 4096) {
            foreach ($line in [IO.File]::ReadAllLines($settingsFile)) {
                if ($line -cmatch '^port=([0-9]{1,5})\s*\z') {
                    $p = ConvertTo-TunnelPort $Matches[1]
                    if ($null -ne $p) { return $p }
                }
            }
        }
    } catch { }
    return $defaultPort
}

function Save-Port($value) {
    if (!$settingsFile) { return }
    try {
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($settingsFile))
        [IO.File]::WriteAllText($settingsFile, ('port=' + $value + [Environment]::NewLine))
    } catch { }
}

$initialPort = ConvertTo-TunnelPort $portFromLauncher
if ($null -eq $initialPort) { $initialPort = Get-SavedPort }

# ---- window ----------------------------------------------------------------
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
$portLabel = [Windows.Forms.Label]::new()
$portLabel.Text = '프록시 포트'
$portLabel.AutoSize = $true
$portLabel.Margin = [Windows.Forms.Padding]::new(0, 8, 4, 0)
$actions.Controls.Add($portLabel)
$port = [Windows.Forms.TextBox]::new()
$port.Width = 64
$port.MaxLength = 5
$port.Text = [string]$initialPort
$actions.Controls.Add($port)
$start = [Windows.Forms.Button]::new()
$start.Text = '핫스팟 대기 시작'
$start.AutoSize = $true
$actions.Controls.Add($start)
$stop = [Windows.Forms.Button]::new()
$stop.Text = '종료 및 복구'
$stop.AutoSize = $true
$stop.Enabled = $false
$actions.Controls.Add($stop)
$recover = [Windows.Forms.Button]::new()
$recover.Text = '복구'
$recover.AutoSize = $true
$actions.Controls.Add($recover)

$log = [Windows.Forms.TextBox]::new()
$log.Multiline = $true
$log.ReadOnly = $true
$log.ScrollBars = 'Vertical'
$log.Dock = 'Fill'
$layout.Controls.Add($log, 0, 2)

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# ---- state -----------------------------------------------------------------
# phase: idle -> running -> stopping -> checking -> idle
#   running   worker (`tb gui-worker`) is waiting for the hotspot or tunnelling
#   stopping  its stdin was closed; waiting at most $stopGraceMs for it to exit
#   checking  a helper process runs: `gui-verify` (is anything left?) and, if
#             so or after a kill/crash, `gui-recover` (= `tb down`) + verify
# Only 'idle' enables the port field and the start/recover buttons, so the
# port can be changed only while everything is stopped. The start path is
# reachable from the start button only (never from the stop button or timer).
$script:phase = 'idle'
$script:worker = $null
$script:outputLine = $null
$script:errorLine = $null
$script:stopWatch = [Diagnostics.Stopwatch]::new()
$script:workerExitWatch = $null
$script:escalated = $false
$script:helper = $null
$script:helperKind = ''
$script:helperOut = $null
$script:helperErr = $null
$script:helperWatch = $null
$script:helperExitWatch = $null
$script:helperTimedOut = $false
$script:triedRecover = $false
$script:closeAfter = $false
$script:unrecovered = $false
$timer = [Windows.Forms.Timer]::new()
$timer.Interval = 100

function Add-Log($text) {
    if ($log.TextLength -gt 32000) { $log.Clear() }
    $log.AppendText($text + [Environment]::NewLine)
}

function Set-Phase($name) {
    $script:phase = $name
    $idle = $name -eq 'idle'
    $start.Enabled = $idle
    $port.Enabled = $idle
    $recover.Enabled = $idle
    $stop.Enabled = $name -eq 'running'
}

function New-TunnelProcess($arguments, $redirectStdin) {
    $info = [Diagnostics.ProcessStartInfo]::new($exe, $arguments)
    $info.WorkingDirectory = [IO.Path]::GetDirectoryName($exe)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $redirectStdin
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $info.StandardErrorEncoding = [Text.Encoding]::UTF8
    return [Diagnostics.Process]::Start($info)
}

function Start-Tunnel {
    if ($script:phase -ne 'idle') { return }
    $portNumber = ConvertTo-TunnelPort $port.Text.Trim()
    if ($null -eq $portNumber) {
        $status.Text = '포트는 1~65535 사이의 숫자만 입력할 수 있습니다.'
        [void]$port.Focus()
        $port.SelectAll()
        return
    }
    $portText = $portNumber.ToString([Globalization.CultureInfo]::InvariantCulture)
    $port.Text = $portText
    Save-Port $portText
    try {
        if (!$admin) {
            Start-Process -FilePath $exe -ArgumentList @('gui-start', '--port', $portText) -Verb RunAs
            $form.Close()
            return
        }
        # The port is a validated integer, so it is safe in the argument string.
        $script:worker = New-TunnelProcess ('gui-worker --port ' + $portText) $true
        $script:outputLine = $script:worker.StandardOutput.ReadLineAsync()
        $script:errorLine = $script:worker.StandardError.ReadLineAsync()
        $script:workerExitWatch = $null
        $script:escalated = $false
        $script:unrecovered = $false
        $log.Clear()
        $status.Text = '시작 중…'
        Set-Phase 'running'
        $timer.Start()
    } catch {
        $status.Text = '시작 실패'
        Add-Log $_.Exception.Message
        if ($script:worker) {
            # Started but not usable: make sure it ends and the network is restored.
            Set-Phase 'running'
            $timer.Start()
            Request-TunnelStop
        }
    }
}

# Asks the worker to stop by closing its stdin (the worker also stops by itself
# when this window dies, because the pipe then breaks). The timer escalates if
# the worker does not exit within $stopGraceMs. This never starts anything.
function Request-TunnelStop {
    if ($script:phase -ne 'running') { return }
    Set-Phase 'stopping'
    $script:stopWatch.Restart()
    $status.Text = '네트워크 복구 중… (최대 10초)'
    try { $script:worker.StandardInput.Close() } catch { Add-Log ('중지 신호 전달 실패: ' + $_.Exception.Message) }
}

function Write-TunnelLine($line) {
    Add-Log $line
    if ($script:phase -ne 'running') { return }
    switch -Wildcard ($line) {
        'Wi-Fi 외부 통신 차단 중*' { $status.Text = '핫스팟 연결 대기 중' }
        '*SOCKS5 프록시*'         { $status.Text = '폰 프록시 확인 중' }
        '핫스팟에는 연결됐지만*'   { $status.Text = $line }
        '터널 동작 중*'           { $status.Text = '터널 연결됨' }
        '*연결이 끊겨 대기를 종료*' { $status.Text = '네트워크 복구 중…' }
        '*3회 연속 실패*'         { $status.Text = '네트워크 복구 중…' }
    }
}

function Read-WorkerPipes {
    for ($i = 0; $i -lt 100 -and $script:outputLine -and $script:outputLine.IsCompleted; $i++) {
        $line = $script:outputLine.GetAwaiter().GetResult()
        if ($null -eq $line) { $script:outputLine = $null; break }
        Write-TunnelLine $line
        $script:outputLine = $script:worker.StandardOutput.ReadLineAsync()
    }
    for ($i = 0; $i -lt 100 -and $script:errorLine -and $script:errorLine.IsCompleted; $i++) {
        $line = $script:errorLine.GetAwaiter().GetResult()
        if ($null -eq $line) { $script:errorLine = $null; break }
        Write-TunnelLine $line
        $script:errorLine = $script:worker.StandardError.ReadLineAsync()
    }
}

function Complete-Idle($text) {
    Set-Phase 'idle'
    $status.Text = $text
    if ($script:closeAfter) { $form.Close() }
}

# Helper processes (`tb gui-verify`, `tb gui-recover`) run one after another;
# each is limited to $helperLimitMs.
function Start-Helper($arguments, $kind, $message) {
    Set-Phase 'checking'
    $status.Text = $message
    $script:helperKind = $kind
    $script:helperTimedOut = $false
    $script:helperExitWatch = $null
    try {
        $script:helper = New-TunnelProcess $arguments $true
        $script:helper.StandardInput.Close()
        $script:helperOut = $script:helper.StandardOutput.ReadToEndAsync()
        $script:helperErr = $script:helper.StandardError.ReadToEndAsync()
        $script:helperWatch = [Diagnostics.Stopwatch]::StartNew()
        $timer.Start()
    } catch {
        Add-Log ('도우미 프로세스를 시작하지 못했습니다: ' + $_.Exception.Message)
        $script:helper = $null
        Complete-Helper $false
    }
}

function Start-Verify { Start-Helper 'gui-verify' 'verify' '정리 결과 확인 중…' }
function Start-Recover($message) { Start-Helper 'gui-recover' 'recover' $message }

# verify ok  -> done. verify failed -> recover once, then verify again.
# recover    -> always verify afterwards (its output lists what is left).
function Complete-Helper($ok) {
    if ($script:helper) {
        try { $script:helper.Dispose() } catch { }
    }
    $script:helper = $null
    $script:helperOut = $null
    $script:helperErr = $null
    $kind = $script:helperKind
    if ($kind -eq 'recover') {
        $script:triedRecover = $true
        Start-Verify
    } elseif ($ok) {
        $script:unrecovered = $false
        Complete-Idle '종료 · 정리 확인 완료 (남은 설정 없음)'
    } elseif (!$script:triedRecover) {
        Add-Log '남은 설정이 있어 자동 복구를 실행합니다.'
        Start-Recover '남은 설정 복구 중…'
    } else {
        $script:unrecovered = $true
        $script:closeAfter = $false
        Add-Log ('자동 복구 후에도 남은 항목이 있습니다. 관리자 권한 PowerShell에서 다음을 실행하세요: "' + $exe + '" down --force')
        Complete-Idle '복구 실패 · 남은 항목은 아래 로그 확인'
    }
}

function Step-Helper {
    $p = $script:helper
    if (!$p.HasExited) {
        if ($script:helperWatch.ElapsedMilliseconds -ge $helperLimitMs) {
            $script:helperTimedOut = $true
            Add-Log '확인/복구가 제한 시간 안에 끝나지 않아 중단합니다.'
            try { $p.Kill() } catch { }
        }
        return
    }
    if ($null -eq $script:helperExitWatch) { $script:helperExitWatch = [Diagnostics.Stopwatch]::StartNew() }
    $done = $script:helperOut.IsCompleted -and $script:helperErr.IsCompleted
    if (!$done -and $script:helperExitWatch.ElapsedMilliseconds -lt $pipeDrainMs) { return }
    foreach ($task in @($script:helperOut, $script:helperErr)) {
        if ($task.IsCompleted -and !$task.IsFaulted -and !$task.IsCanceled -and $task.Result) {
            foreach ($line in ($task.Result -split "\r?\n")) {
                if ($line) { Add-Log $line }
            }
        }
    }
    $ok = ($p.ExitCode -eq 0) -and !$script:helperTimedOut
    Complete-Helper $ok
}

function Step-Worker {
    Read-WorkerPipes
    $w = $script:worker
    if (!$w.HasExited) {
        if ($script:phase -eq 'stopping' -and $script:stopWatch.ElapsedMilliseconds -ge $stopGraceMs) {
            # The GUI owns this process handle, so there is no PID-reuse risk.
            $script:escalated = $true
            Add-Log '10초 안에 종료하지 않아 터널 프로세스를 강제 종료합니다.'
            try { $w.Kill() } catch { Add-Log ('강제 종료 실패: ' + $_.Exception.Message) }
        }
        return
    }
    # Exited. Give the pipes a moment to drain, but never wait for them forever
    # (a stray child process could keep a pipe open).
    if ($null -eq $script:workerExitWatch) { $script:workerExitWatch = [Diagnostics.Stopwatch]::StartNew() }
    $drained = !$script:outputLine -and !$script:errorLine
    if (!$drained -and $script:workerExitWatch.ElapsedMilliseconds -lt $pipeDrainMs) { return }
    $code = $w.ExitCode
    $killed = $script:escalated
    try { $w.Dispose() } catch { }
    $script:worker = $null
    $script:outputLine = $null
    $script:errorLine = $null
    $script:escalated = $false
    $script:triedRecover = $false
    if ($code -eq 0 -and !$killed) {
        # Even a clean exit is verified: the user sees that nothing is left.
        Start-Verify
    } elseif ($killed) {
        Start-Recover '강제 종료 후 네트워크 복구 중…'
    } else {
        Start-Recover ('터널 프로세스가 오류로 끝났습니다 (코드 ' + $code + ') · 네트워크 복구 중…')
    }
}

$timer.Add_Tick({
    try {
        if ($script:worker) { Step-Worker }
        elseif ($script:helper) { Step-Helper }
        else { $timer.Stop() }
    } catch {
        # A tick must never die silently: that would freeze the stop sequence.
        try { Add-Log ('내부 오류: ' + $_.Exception.Message) } catch { }
        if ($script:phase -eq 'running') { Request-TunnelStop }
    }
})

# Reports a tunnel left behind by an earlier run (crash, killed window).
function Show-ExistingState {
    try {
        $p = New-TunnelProcess 'status --brief' $false
        if (!$p.WaitForExit(5000)) { try { $p.Kill() } catch { }; return }
        $state = $p.StandardOutput.ReadToEnd().Trim()
        switch ($state) {
            'stale' {
                $script:unrecovered = $true
                $status.Text = '이전 실행이 비정상 종료됨 · 복구 버튼으로 네트워크를 되돌리세요'
            }
            { $_ -in 'waiting', 'active' } {
                $status.Text = '이미 실행 중인 터널이 있습니다 · 복구 버튼으로 종료할 수 있습니다'
            }
        }
    } catch { }
}

$start.Add_Click({ Start-Tunnel })
$stop.Add_Click({ Request-TunnelStop })
$recover.Add_Click({
    if ($script:phase -eq 'idle') {
        $script:triedRecover = $false
        Start-Recover '네트워크 복구 중…'
    }
})
$form.Add_FormClosing({
    param($sender, $eventArgs)
    if ($eventArgs.CloseReason -eq [Windows.Forms.CloseReason]::WindowsShutDown) {
        # A shutdown cannot be vetoed; closing the pipe makes the worker restore.
        Request-TunnelStop
        return
    }
    switch ($script:phase) {
        'idle' {
            if ($script:unrecovered) {
                $answer = [Windows.Forms.MessageBox]::Show(
                    "네트워크 복구가 끝나지 않았습니다. 이대로 닫으면 인터넷이 막힌 채로 남을 수 있습니다.`n" +
                    "닫은 뒤 관리자 권한 PowerShell에서 tb.exe down 을 실행해야 합니다.`n`n그래도 닫을까요?",
                    'TetherBypass',
                    [Windows.Forms.MessageBoxButtons]::YesNo,
                    [Windows.Forms.MessageBoxIcon]::Warning)
                if ($answer -ne [Windows.Forms.DialogResult]::Yes) { $eventArgs.Cancel = $true }
            }
        }
        'running' {
            $eventArgs.Cancel = $true
            $script:closeAfter = $true
            Request-TunnelStop
        }
        default {
            $eventArgs.Cancel = $true
            $script:closeAfter = $true
            $status.Text = '복구가 끝나면 창이 닫힙니다…'
        }
    }
})
$form.Add_Shown({
    if ($autoStart) {
        if ($admin) { Start-Tunnel }
        else { $status.Text = '관리자 권한이 필요합니다.' }
    } elseif ($admin) {
        Show-ExistingState
    }
})
try {
    [void]$form.ShowDialog()
} finally {
    # Last resort if the window is gone while a worker is still alive.
    try {
        $needRecovery = $false
        if ($script:worker) {
            try { $script:worker.StandardInput.Close() } catch { }
            if (!$script:worker.WaitForExit($stopGraceMs)) {
                try { $script:worker.Kill() } catch { }
                [void]$script:worker.WaitForExit(3000)
                $needRecovery = $true
            } elseif ($script:worker.ExitCode -ne 0) {
                $needRecovery = $true
            }
        }
        if ($needRecovery -and $admin) {
            $p = New-TunnelProcess 'gui-recover' $true
            $p.StandardInput.Close()
            if (!$p.WaitForExit($helperLimitMs)) { try { $p.Kill() } catch { } }
        }
    } catch { }
    $timer.Dispose()
    $form.Dispose()
}
