package daemon

import (
	"context"
	"daed-next/internal/model"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestCancelledCoreInstallReleasesLockAndRetainsError(t *testing.T) {
	m := NewManager(filepath.Join(t.TempDir(), "missing-dae"), filepath.Join(t.TempDir(), "config.dae"), false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.InstallCore(ctx, "latest"); err == nil {
		t.Fatal("cancelled installation succeeded")
	}
	if m.coreInstalling {
		t.Fatal("installation flag stuck")
	}
	if !strings.Contains(m.CoreInstallStep(), "安装失败") {
		t.Fatal("failure detail discarded")
	}
	if !m.coreMu.TryLock() {
		t.Fatal("installation lock stuck")
	}
	m.coreMu.Unlock()
}

func TestBusyGeoUpdatePreservesRunningState(t *testing.T) {
	m := NewManager("dae", filepath.Join(t.TempDir(), "config.dae"), true)
	m.geoMu.Lock()
	defer m.geoMu.Unlock()
	m.geoUpdating = true
	_, err := m.UpdateGeoData(context.Background(), model.DefaultGeoDataConfig(), "all")
	if !errors.Is(err, ErrGeoDataBusy) {
		t.Fatalf("wrong error: %v", err)
	}
	if !m.geoUpdating {
		t.Fatal("concurrent request cleared active state")
	}
}
