package api

import (
	"context"
	"daed-next/internal/compiler"
	"daed-next/internal/model"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func readPolicy() (*compiler.UCIPolicy, error) {
	if _, err := os.Stat("/etc/config/daestudio"); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "ubus", "call", "uci", "get", `{"config":"daestudio"}`).Output()
	if err != nil {
		return nil, fmt.Errorf("读取 UCI 配置失败：%w", err)
	}
	p, warnings, err := compiler.ParseUCIPolicy(data)
	for _, w := range warnings {
		_ = exec.CommandContext(ctx, "logger", "-t", "daestudio", "--", w).Run()
	}
	return p, err
}
func (s *Server) renderConfig(st model.AppState) string {
	p := s.uciPolicy.Load()
	if st.IPv6Mode == "" {
		return p.Render(st)
	}
	var effective compiler.UCIPolicy
	if p != nil {
		effective = *p
	}
	effective.Proxy = st.IPv6Proxy
	effective.Mode = st.IPv6Mode
	return effective.Render(st)
}
func (s *Server) validateOutbounds(st model.AppState) error {
	if p := s.uciPolicy.Load(); p != nil && p.Native {
		return nil
	} // UCI references were checked when the policy was loaded.
	return compiler.ValidateOutbounds(st)
}
func (s *Server) ReloadUCI() error {
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	if s.initErr != nil {
		return s.initErr
	}
	p, err := readPolicy()
	if err != nil {
		return err
	}
	s.mu.RLock()
	st := s.state.Clone()
	s.mu.RUnlock()
	if p != nil {
		st.IPv6Mode, st.IPv6Proxy = p.Mode, p.Proxy
		if p.LogLevel != "" {
			st.Global.LogLevel = p.LogLevel
		}
	}
	oldConfig, readErr := os.ReadFile(s.mgr.ConfigPath())
	if readErr != nil && !os.IsNotExist(readErr) {
		return fmt.Errorf("无法备份当前配置：%w", readErr)
	}
	wasRunning := s.mgr.Stats().Running
	cfg := p.Render(st)
	if err = s.mgr.ApplyConfig(cfg, wasRunning, false); err != nil {
		return err
	}
	s.mu.Lock()
	prevMode, prevProxy, prevLog := s.state.IPv6Mode, s.state.IPv6Proxy, s.state.Global.LogLevel
	s.state.IPv6Mode, s.state.IPv6Proxy, s.state.Global.LogLevel = st.IPv6Mode, st.IPv6Proxy, st.Global.LogLevel
	err = s.persistStateUnlocked()
	if err != nil {
		s.state.IPv6Mode, s.state.IPv6Proxy, s.state.Global.LogLevel = prevMode, prevProxy, prevLog
	}
	s.mu.Unlock()
	if err != nil {
		if len(oldConfig) > 0 {
			_ = s.mgr.ApplyConfig(string(oldConfig), wasRunning, false)
		}
		return err
	}
	s.uciPolicy.Store(p)
	log.Print("UCI 策略已应用")
	return nil
}

func (s *Server) writeInitialConfig(cfg string) error {
	if s.mockMode {
		return s.mgr.ApplyConfig(cfg, false, false)
	}
	if !s.mgr.IsCoreInstalled() {
		return nil
	} // The first explicit apply follows installation.
	return s.mgr.ApplyConfig(cfg, false, false)
}

const reloadSocket = "/var/run/daestudio/reload.sock"

// This local control endpoint lets procd report validation failures to its caller.
func (s *Server) ServeUCIReload() error {
	if _, err := os.Stat("/etc/config/daestudio"); os.IsNotExist(err) {
		return nil
	}
	dir := filepath.Dir(reloadSocket)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}
	if c, err := net.DialTimeout("unix", reloadSocket, time.Second); err == nil {
		c.Close()
		return fmt.Errorf("面板控制服务已运行")
	}
	if err := os.Remove(reloadSocket); err != nil && !os.IsNotExist(err) {
		return err
	}
	ln, err := net.Listen("unix", reloadSocket)
	if err != nil {
		return err
	}
	go func() {
		defer ln.Close()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(145 * time.Second))
			var command [1]byte
			if _, err := io.ReadFull(c, command[:]); err == nil && command[0] == 'R' {
				if err := s.ReloadUCI(); err != nil {
					log.Printf("UCI 策略应用失败：%v", err)
					fmt.Fprint(c, err.Error())
				} else {
					fmt.Fprint(c, "OK")
				}
			}
			c.Close()
		}
	}()
	return nil
}
func RequestUCIReload() error {
	c, err := net.DialTimeout("unix", reloadSocket, 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(145 * time.Second))
	if _, err = c.Write([]byte("R")); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(c, 65536))
	if err != nil {
		return err
	}
	if string(b) != "OK" {
		return fmt.Errorf("应用失败：%s", b)
	}
	return nil
}

// Stage edits against a private copy so unrelated pending LuCI changes are preserved.
func writePanelUCI(st model.AppState) (func() error, error) {
	const path = "/etc/config/daestudio"
	original, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(path), ".daestudio-uci-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	candidate := filepath.Join(tmp, "daestudio")
	savedir := filepath.Join(tmp, "delta")
	if err = os.Mkdir(savedir, 0700); err != nil {
		return nil, err
	}
	if err = os.WriteFile(candidate, original, 0600); err != nil {
		return nil, err
	}
	flag := "0"
	if st.IPv6Proxy {
		flag = "1"
	}
	ipv6Mode := st.IPv6Mode
	switch ipv6Mode {
	case "", "cn_direct_block_foreign_aaaa", "direct_all", "ipv4_only":
	default:
		return nil, fmt.Errorf("无效 ipv6_mode: %s", ipv6Mode)
	}
	logLevel := st.Global.LogLevel
	switch logLevel {
	case "", "error", "warn", "info", "debug", "trace":
	default:
		return nil, fmt.Errorf("无效 log_level: %s", logLevel)
	}
	for _, args := range [][]string{{"set", "daestudio.config.ipv6_proxy=" + flag}, {"set", "daestudio.config.ipv6_mode=" + ipv6Mode}, {"set", "daestudio.config.log_level=" + logLevel}, {"commit", "daestudio"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, e := exec.CommandContext(ctx, "uci", append([]string{"-c", tmp, "-P", savedir}, args...)...).CombinedOutput()
		cancel()
		if e != nil {
			return nil, fmt.Errorf("写入 UCI: %w %s", e, out)
		}
	}
	if err = os.Chmod(candidate, 0600); err != nil {
		return nil, err
	}
	if err = os.Rename(candidate, path); err != nil {
		return nil, err
	}
	return func() error {
		f, e := os.CreateTemp(filepath.Dir(path), ".daestudio-rollback-")
		if e != nil {
			return e
		}
		defer os.Remove(f.Name())
		_, e = f.Write(original)
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		return os.Rename(f.Name(), path)
	}, nil
}
