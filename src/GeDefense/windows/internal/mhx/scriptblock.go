// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"path/filepath"
	"strings"
	"time"
)

const (
	powerShellOperationalChannel = "Microsoft-Windows-PowerShell/Operational"
	powerShellScriptBlockEventID = 4104

	maximumScriptBlockXMLBytes  = 1 << 20
	maximumScriptBlockTextBytes = 64 << 10
	maximumScriptBlockIDBytes   = 128
	maximumScriptBlockPathBytes = 4096
)

var (
	errScriptBlockRejected = errors.New("scriptblock event rejected")
	errScriptBlockBoundary = errors.New("scriptblock event boundary rejected")
)

type scriptBlockEvent struct {
	TimestampUTC  time.Time
	RecordID      int64
	PID           uint32
	ScriptBlockID string
	ScriptPath    string
	ScriptText    string
	TextSHA256    string
}

type scriptBlockXML struct {
	XMLName xml.Name `xml:"Event"`
	System  struct {
		EventID       uint32 `xml:"EventID"`
		Channel       string `xml:"Channel"`
		EventRecordID int64  `xml:"EventRecordID"`
		TimeCreated   struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Execution struct {
			ProcessID uint32 `xml:"ProcessID,attr"`
		} `xml:"Execution"`
	} `xml:"System"`
	EventData struct {
		Fields []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

// parsePowerShellScriptBlockEvent validates and extracts one rendered
// Microsoft-Windows-PowerShell/Operational EventID 4104 record. Raw script text
// is retained only in-memory for immediate classification and is never written
// to the evidence ledger (only its SHA-256 digest and matched signal IDs).
func parsePowerShellScriptBlockEvent(raw []byte) (scriptBlockEvent, int64, error) {
	if len(raw) == 0 || len(raw) > maximumScriptBlockXMLBytes {
		return scriptBlockEvent{}, 0, errScriptBlockBoundary
	}
	var doc scriptBlockXML
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return scriptBlockEvent{}, 0, errScriptBlockRejected
	}
	if doc.System.EventID != powerShellScriptBlockEventID {
		return scriptBlockEvent{}, 0, errScriptBlockRejected
	}
	if ch := strings.TrimSpace(doc.System.Channel); ch != "" && !strings.EqualFold(ch, powerShellOperationalChannel) {
		return scriptBlockEvent{}, 0, errScriptBlockRejected
	}
	if doc.System.EventRecordID <= 0 || doc.System.Execution.ProcessID < 4 {
		return scriptBlockEvent{}, 0, errScriptBlockRejected
	}
	ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(doc.System.TimeCreated.SystemTime))
	if err != nil || ts.IsZero() {
		return scriptBlockEvent{}, 0, errScriptBlockRejected
	}
	ts = ts.UTC()
	if ts.Year() < 2000 || ts.Year() > 2100 {
		return scriptBlockEvent{}, 0, errScriptBlockRejected
	}
	if len(doc.EventData.Fields) > 32 {
		return scriptBlockEvent{}, 0, errScriptBlockBoundary
	}
	var text, path, blockID string
	for _, field := range doc.EventData.Fields {
		switch strings.TrimSpace(field.Name) {
		case "ScriptBlockText":
			text = field.Value
		case "Path":
			path = strings.TrimSpace(field.Value)
		case "ScriptBlockId":
			blockID = strings.TrimSpace(field.Value)
		}
	}
	if strings.TrimSpace(text) == "" {
		return scriptBlockEvent{}, 0, errScriptBlockRejected
	}
	if len(text) > maximumScriptBlockTextBytes {
		text = text[:maximumScriptBlockTextBytes]
	}
	if len(path) > maximumScriptBlockPathBytes {
		path = path[:maximumScriptBlockPathBytes]
	}
	if len(blockID) > maximumScriptBlockIDBytes {
		blockID = blockID[:maximumScriptBlockIDBytes]
	}
	digest := sha256.Sum256([]byte(text))
	return scriptBlockEvent{
		TimestampUTC:  ts,
		RecordID:      doc.System.EventRecordID,
		PID:           doc.System.Execution.ProcessID,
		ScriptBlockID: blockID,
		ScriptPath:    path,
		ScriptText:    text,
		TextSHA256:    hex.EncodeToString(digest[:]),
	}, doc.System.EventRecordID, nil
}

// isAllowedPowerShellHostImage restricts ScriptBlock-triggered termination
// strictly to PowerShell host executables so PID reuse or forged events can
// never terminate unrelated services or system binaries.
func isAllowedPowerShellHostImage(imagePath string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(imagePath)))
	switch base {
	case "powershell.exe", "pwsh.exe", "powershell_ise.exe":
		return true
	default:
		return false
	}
}
