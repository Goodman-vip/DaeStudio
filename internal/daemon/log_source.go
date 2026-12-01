package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// A separately installed dae service may send output to procd instead of our logfile.
func activeCoreLog() (path string, system bool, err error) {
	pid := detectDaePID()
	if pid == 0 || !isOpenWrtHost() && !hasSystemdDaeUnit() {
		return coreLogPath, false, nil
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return "", false, err
	}
	args := strings.Split(string(data), "\x00")
	for i, arg := range args {
		if arg == "--logfile" && i+1 < len(args) {
			path = args[i+1]
			break
		}
		if strings.HasPrefix(arg, "--logfile=") {
			path = strings.TrimPrefix(arg, "--logfile=")
			break
		}
	}
	if path == "" {
		return "", true, nil
	}
	// Restrict both reads and truncation to the daemon's designated log directory.
	if filepath.Clean(path) != coreLogPath {
		return "", false, fmt.Errorf("dae 正在写入 %s，请将服务日志路径配置为 %s", path, coreLogPath)
	}
	return path, false, nil
}
func CoreLogTail() []LogEntry {
	path, system, err := activeCoreLog()
	if err == nil && !system {
		return readDaeLogFile(path, 300, 0)
	}
	if err == nil {
		var b []byte
		if isOpenWrtHost() {
			b, err = runCommand(3*time.Second, "logread", "-e", `dae\[[0-9]+\]`, "-l", "300")
		} else {
			b, err = runCommand(3*time.Second, "journalctl", "--no-pager", "-u", "dae.service", "-n", "300", "-o", "cat")
		}
		if err == nil {
			var entries []LogEntry
			for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				if line != "" {
					if _, body, ok := strings.Cut(line, "]: "); ok && isOpenWrtHost() {
						line = body
					}
					entries = append(entries, parseCoreLogLine(line))
				}
			}
			return entries
		}
	}
	return []LogEntry{{Source: "core", Time: "dae", Level: "error", Message: "无法读取活动日志：" + err.Error()}}
}
func truncateCoreLog() error {
	path, system, err := activeCoreLog()
	if err != nil {
		return err
	}
	if system {
		return errors.New("当前服务写入系统日志，请通过系统日志管理清理")
	}
	if err = os.Truncate(path, 0); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
func readDaeLogFile(path string, count int, offset int64) []LogEntry {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	b, err := runCommand(3*time.Second, "tail", "-n", strconv.Itoa(count), path)
	if err != nil {
		return []LogEntry{{Source: "core", Time: "dae", Level: "error", Message: "读取日志失败：" + err.Error()}}
	}
	if offset > 0 {
		if st, e := os.Stat(path); e == nil && st.Size() >= offset && st.Size()-offset < int64(len(b)) {
			b = b[int64(len(b))-(st.Size()-offset):]
		}
	}
	var entries []LogEntry
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			entries = append(entries, parseCoreLogLine(line))
		}
	}
	return entries
}
