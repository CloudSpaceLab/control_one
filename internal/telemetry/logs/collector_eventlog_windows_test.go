//go:build windows

package logs

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

func TestEventLogCollectorDrainsBurstInRecordOrder(t *testing.T) {
	mock := `$ErrorActionPreference = 'Stop'
function Get-WinEvent {
 [CmdletBinding()] param([string]$LogName,[int]$MaxEvents,[string]$FilterXPath,[switch]$Oldest)
 if (-not $FilterXPath) { if ($Oldest -or -not $script:readAny) { $start=1; $end=1 } else { $start=601; $end=601 } } else { $script:readAny=$true; $start=[int]([regex]::Match($FilterXPath, '> (\d+)').Groups[1].Value)+1; $end=[Math]::Min(601,$start+$MaxEvents-1) }
 if ($start -gt $end) { throw [System.Management.Automation.ItemNotFoundException]::new('NoMatchingEventsFound') }
 foreach($i in $start..$end) { $e=[pscustomobject]@{ RecordId=$i; TimeCreated=[datetime]::UtcNow; ProviderName='test'; LogName=$LogName; LevelDisplayName='Information'; Id=5156; MachineName='lab'; KeywordsDisplayNames=@(); TaskDisplayName='test' }; $e | Add-Member -MemberType ScriptMethod -Name FormatDescription -Value { return 'fixture' }; $e }
}
function Start-Sleep { param([int]$Seconds) exit 0 }
`
	output, err := exec.Command("powershell.exe", "-NoProfile", "-Command", mock+buildPowerShellScript([]string{"Fixture"})).CombinedOutput()
	if err != nil {
		t.Fatalf("fixture execution: %v: %s", err, output)
	}
	clean := strings.ReplaceAll(string(output), eventLogReadyMarker+"\r\n", "")
	clean = strings.ReplaceAll(clean, eventLogReadyMarker+"\n", "")
	lines := strings.Split(strings.TrimSpace(clean), "\n")
	if len(lines) != 601 {
		t.Fatalf("received %d records, want 601: %s", len(lines), output)
	}
	for i, line := range lines {
		var record struct{ RecordId int }
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		if record.RecordId != i+1 {
			t.Fatal(fmt.Sprintf("record %d = %d", i, record.RecordId))
		}
	}
}

func TestEventLogCollectorResumesFromCheckpoint(t *testing.T) {
	mock := `$ErrorActionPreference = 'Stop'
function Get-WinEvent {
 [CmdletBinding()] param([string]$LogName,[int]$MaxEvents,[string]$FilterXPath,[switch]$Oldest)
 if ($FilterXPath -and $FilterXPath -notmatch '> 600\]') { throw 'incorrect resume cursor' }
 if ($FilterXPath -and $script:done) { throw [System.Management.Automation.ItemNotFoundException]::new('NoMatchingEventsFound') }
 if ($FilterXPath) { $script:done=$true }
 $e=[pscustomobject]@{RecordId=601;TimeCreated=[datetime]::UtcNow;ProviderName='test';LogName=$LogName;LevelDisplayName='Information';Id=5156;MachineName='lab';KeywordsDisplayNames=@();TaskDisplayName='test'}
 $e | Add-Member -MemberType ScriptMethod -Name FormatDescription -Value { return 'fixture' }; $e
}
function Start-Sleep { param([int]$Seconds) exit 0 }
`
	output, err := exec.Command("powershell.exe", "-NoProfile", "-Command", mock+buildPowerShellScriptWithCursors([]string{"Fixture"}, map[string]int64{"Fixture": 600})).CombinedOutput()
	if err != nil {
		t.Fatalf("resume fixture: %v: %s", err, output)
	}
	var record struct{ RecordId int }
	clean := strings.ReplaceAll(string(output), eventLogReadyMarker+"\r\n", "")
	clean = strings.ReplaceAll(clean, eventLogReadyMarker+"\n", "")
	if err = json.Unmarshal([]byte(clean), &record); err != nil || record.RecordId != 601 {
		t.Fatalf("resume output %q: %v", output, err)
	}
}

func TestEventLogCollectorFlagsPossibleRetentionGap(t *testing.T) {
	mock := `$ErrorActionPreference = 'Stop'
function Get-WinEvent {
 [CmdletBinding()] param([string]$LogName,[int]$MaxEvents,[string]$FilterXPath,[switch]$Oldest)
 if ($Oldest) { return [pscustomobject]@{RecordId=110} }
 return [pscustomobject]@{RecordId=120}
}
`
	output, err := exec.Command("powershell.exe", "-NoProfile", "-Command", mock+buildPowerShellScriptWithCursors([]string{"Fixture"}, map[string]int64{"Fixture": 100})).CombinedOutput()
	if err == nil || !strings.Contains(string(output), "possible evidence gap") {
		t.Fatalf("expected a visible possible retention gap and stopped collector; err=%v output=%s", err, output)
	}
}

func TestEventLogCollectorFlagsGapDuringPolling(t *testing.T) {
	mock := `$ErrorActionPreference = 'Stop'
function Get-WinEvent {
 [CmdletBinding()] param([string]$LogName,[int]$MaxEvents,[string]$FilterXPath,[switch]$Oldest)
 if ($Oldest -and -not $FilterXPath) { return [pscustomobject]@{RecordId=10} }
 $e=[pscustomobject]@{RecordId=1;TimeCreated=[datetime]::UtcNow;ProviderName='test';LogName=$LogName;LevelDisplayName='Information';Id=5156;MachineName='lab';KeywordsDisplayNames=@();TaskDisplayName='test'}
 $e | Add-Member -MemberType ScriptMethod -Name FormatDescription -Value { return 'fixture' }; return $e
}
function Start-Sleep { param([int]$Seconds) }
`
	output, err := exec.Command("powershell.exe", "-NoProfile", "-Command", mock+buildPowerShellScript([]string{"Fixture"})).CombinedOutput()
	if err == nil || !strings.Contains(string(output), "possible evidence gap") {
		t.Fatalf("expected possible gap while polling; err=%v output=%s", err, output)
	}
}

func TestEventLogCollectorFlagsResetDuringPolling(t *testing.T) {
	mock := `$ErrorActionPreference = 'Stop'
function Get-WinEvent {
 [CmdletBinding()] param([string]$LogName,[int]$MaxEvents,[string]$FilterXPath,[switch]$Oldest)
 if ($FilterXPath) {
  $script:seen=$true
  $e=[pscustomobject]@{RecordId=100;TimeCreated=[datetime]::UtcNow;ProviderName='test';LogName=$LogName;LevelDisplayName='Information';Id=5156;MachineName='lab';KeywordsDisplayNames=@();TaskDisplayName='test'}
  $e | Add-Member -MemberType ScriptMethod -Name FormatDescription -Value { return 'fixture' }; return $e
 }
 if ($Oldest) { return [pscustomobject]@{RecordId=1} }
 if ($script:seen) { return [pscustomobject]@{RecordId=1} }
 return [pscustomobject]@{RecordId=100}
}
function Start-Sleep { param([int]$Seconds) }
`
	output, err := exec.Command("powershell.exe", "-NoProfile", "-Command", mock+buildPowerShellScript([]string{"Fixture"})).CombinedOutput()
	if err == nil || !strings.Contains(string(output), "checkpoint requires review") {
		t.Fatalf("expected reset warning while polling; err=%v output=%s", err, output)
	}
}
