// STATUS: DIAMANT VGT SUPREME
//go:build windows

package app

import (
	"context"
	"path/filepath"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence/secretfs"
	"github.com/visiongaiatechnology/gedefense/windows/internal/lockdown"
	"github.com/visiongaiatechnology/gedefense/windows/internal/parsercells"
)

// IsolationStatus is the honest snapshot of the lockdown latch and parser-cells
// AppContainer containment subsystems wired into V6 Sovereign.
type IsolationStatus struct {
	Lockdown    lockdown.Status    `json:"lockdown"`
	ParserCells parsercells.Status `json:"parserCells"`
	Error       string             `json:"error,omitempty"`
}

func (r *v6Runtime) initIsolation() {
	if r == nil || r.dataRoot == "" {
		return
	}
	var initErrors []string

	keyPath := filepath.Join(r.dataRoot, "lockdown.key")
	key, keyErr := secretfs.LoadOrCreateRawKey(keyPath, 32)
	if keyErr != nil {
		initErrors = append(initErrors, "lockdown key: "+boundedV6Reason(keyErr))
	} else {
		settings := lockdown.DefaultSettings()
		store, storeErr := lockdown.NewStateStore(filepath.Join(r.dataRoot, lockdown.StateFileName), lockdown.StaticKeyProvider(key))
		if storeErr != nil {
			initErrors = append(initErrors, "lockdown store: "+boundedV6Reason(storeErr))
		} else {
			phases := lockdown.NewStandardPhases(lockdown.Dependencies{
				Clock:     lockdown.SystemClock{},
				Devices:   lockdown.NewWindowsDeviceController(),
				Sessions:  lockdown.NewWindowsSessionController(),
				Processes: lockdown.NewWindowsProcessController(),
			}, settings)
			eng, err := lockdown.New(settings, store, phases, lockdown.SystemClock{})
			if err != nil {
				initErrors = append(initErrors, "lockdown engine: "+boundedV6Reason(err))
			} else {
				r.lockdownEngine = eng
			}
		}
	}

	stagingRoot := filepath.Join(r.dataRoot, "parsercells")
	cellEng, cellErr := parsercells.NewEngine(context.Background(), parsercells.EngineOptions{
		Root:     stagingRoot,
		Profiles: []parsercells.Profile{parsercells.DefaultProfile("document")},
		Ledger:   r.ledger,
	})
	if cellErr != nil {
		initErrors = append(initErrors, "parsercells: "+boundedV6Reason(cellErr))
	} else {
		r.parserCells = cellEng
	}

	if len(initErrors) > 0 {
		msg := initErrors[0]
		if len(initErrors) > 1 {
			msg += " · " + initErrors[1]
		}
		r.isolationErr = msg
		r.noteSensorProblem("isolation", &isolationInitError{msg: msg})
	}
}

type isolationInitError struct{ msg string }

func (e *isolationInitError) Error() string { return e.msg }

func (r *v6Runtime) startIsolation(ctx context.Context) {
	if r == nil {
		return
	}
	r.mu.Lock()
	eng := r.lockdownEngine
	r.mu.Unlock()
	if eng != nil {
		if err := eng.Start(ctx); err != nil {
			r.noteSensorProblem("lockdown", err)
		}
	}
}

func (r *v6Runtime) closeIsolation() {
	if r == nil {
		return
	}
	r.mu.Lock()
	lockEng := r.lockdownEngine
	cellEng := r.parserCells
	r.mu.Unlock()
	if lockEng != nil {
		_ = lockEng.Close()
	}
	if cellEng != nil {
		_ = cellEng.Close(context.Background())
	}
}

// IsolationStatus returns the current lockdown latch + parsercells isolation state.
func (r *v6Runtime) IsolationStatus() IsolationStatus {
	if r == nil {
		return IsolationStatus{
			Lockdown: lockdown.Status{State: lockdown.StateDisabled},
		}
	}
	r.mu.Lock()
	lockEng := r.lockdownEngine
	cellEng := r.parserCells
	isoErr := r.isolationErr
	r.mu.Unlock()

	out := IsolationStatus{
		Lockdown: lockdown.Status{State: lockdown.StateDisabled},
		Error:    isoErr,
	}
	if lockEng != nil {
		out.Lockdown = lockEng.Status()
	}
	if cellEng != nil {
		out.ParserCells = cellEng.Status()
	}
	return out
}

// IsolationStatusAny exposes IsolationStatus without creating package import cycles.
func (r *v6Runtime) IsolationStatusAny() any {
	return r.IsolationStatus()
}

// Compile-time interface assertion against *evidence.Ledger used by parsercells.
var _ parsercells.Ledger = (*evidence.Ledger)(nil)
