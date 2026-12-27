// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"strings"
	"testing"
)

const sample4104 = `<?xml version="1.0" encoding="UTF-8"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-PowerShell"/>
    <EventID>4104</EventID>
    <TimeCreated SystemTime="2026-12-25T22:00:00.0000000Z"/>
    <EventRecordID>101</EventRecordID>
    <Execution ProcessID="4242" ThreadID="12"/>
    <Channel>Microsoft-Windows-PowerShell/Operational</Channel>
  </System>
  <EventData>
    <Data Name="MessageNumber">1</Data>
    <Data Name="MessageTotal">1</Data>
    <Data Name="ScriptBlockText">$k='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; New-ItemProperty -Path $k -Name 'Test' -Value 'cmd.exe'</Data>
    <Data Name="ScriptBlockId">abc-123</Data>
    <Data Name="Path"></Data>
  </EventData>
</Event>`

func TestParsePowerShellScriptBlockEvent(t *testing.T) {
	ev, recID, err := parsePowerShellScriptBlockEvent([]byte(sample4104))
	if err != nil {
		t.Fatalf("valid 4104 rejected: %v", err)
	}
	if recID != 101 || ev.PID != 4242 || ev.ScriptBlockID != "abc-123" || len(ev.TextSHA256) != 64 {
		t.Fatalf("unexpected parsed fields: %+v recID=%d", ev, recID)
	}
	badChannel := strings.Replace(sample4104, "Microsoft-Windows-PowerShell/Operational", "Security", 1)
	if _, _, err := parsePowerShellScriptBlockEvent([]byte(badChannel)); err == nil {
		t.Fatal("non-PowerShell channel accepted")
	}
	badPID := strings.Replace(sample4104, `ProcessID="4242"`, `ProcessID="1"`, 1)
	if _, _, err := parsePowerShellScriptBlockEvent([]byte(badPID)); err == nil {
		t.Fatal("reserved PID accepted")
	}
}

func TestKillerdomSig07AndScriptBlockSafety(t *testing.T) {
	positives := []string{
		`schtasks.exe /Create /TN 'HardRedTestTask' /TR 'cmd.exe /c echo ok' /SC ONCE /ST 23:59 /F`,
		`$k='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; New-ItemProperty -Path $k -Name 'X' -Value 'cmd.exe'`,
		`reg add HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce /v X /d cmd.exe`,
		`$k='HKCU:\Software\Classes\CLSID\{F0000000-0000-0000-0000-00000000BEEF}\InprocServer32'; New-Item -Path $k -Force`,
		`certutil.exe -decode C:\ProgramData\HardRed\sandbox\b64.txt C:\ProgramData\HardRed\sandbox\out.txt`,
		`$t='AmsiUtils'; [Ref].Assembly.GetType("System.Management.Automation.$t")`,
	}
	for _, cmd := range positives {
		matched, id, _ := EvaluateKillerdomCLI(cmd, nil)
		if !matched {
			t.Fatalf("expected Killerdom match for %q", cmd)
		}
		if id == "" {
			t.Fatalf("empty sigID for %q", cmd)
		}
	}
	benign := []string{
		`Set-Content -LiteralPath 'C:\ProgramData\HardRed\sandbox\benign.txt' -Value 'ok'`,
		`Get-ComputerInfo OsName | Out-Null`,
		`Get-Process | Select-Object -First 10 Name,Id | Out-Null`,
		`[IO.File]::WriteAllText('C:\ProgramData\HardRed\sandbox\doc.txt', 'hello world')`,
		`Get-MpComputerStatus`,
		`New-Item -ItemType Directory -Force -Path 'C:\ProgramData\HardRed\sandbox\build-ctrl'`,
	}
	for _, cmd := range benign {
		if matched, id, name := EvaluateKillerdomCLI(cmd, nil); matched {
			t.Fatalf("FALSE POSITIVE on benign %q -> %s (%s)", cmd, id, name)
		}
	}
	if !isAllowedPowerShellHostImage(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`) {
		t.Fatal("expected powershell.exe to be allowed host image")
	}
	if isAllowedPowerShellHostImage(`C:\Windows\System32\svchost.exe`) || isAllowedPowerShellHostImage(`C:\Program Files\OpenSSH\sshd.exe`) {
		t.Fatal("non-PowerShell host MUST be rejected by scriptblock terminator")
	}
}
