package prober

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"daed-next/internal/model"
)

const workerName = "daestudio-probe"

type entryRequest struct {
	Node    model.Node
	Timeout time.Duration
	Mark    int
}

func RunEntryWorker(in io.Reader, out io.Writer) error {
	name, err := os.ReadFile("/proc/self/comm")
	if err != nil || strings.TrimSpace(string(name)) != workerName {
		return errors.New("入口测速子进程名称不匹配")
	}
	var req entryRequest
	if err := json.NewDecoder(io.LimitReader(in, 1<<20)).Decode(&req); err != nil {
		return err
	}
	if req.Timeout <= 0 || req.Timeout > 5*time.Second {
		return errors.New("无效测速超时")
	}
	return json.NewEncoder(out).Encode(probeEntry(context.Background(), req.Node, req.Timeout, req.Mark))
}

func runEntry(ctx context.Context, n model.Node, timeout time.Duration, mark int) Result {
	if runtime.GOOS != "linux" {
		return probeEntry(ctx, n, timeout, mark)
	}
	failed := Result{ID: n.ID, Status: "error", CheckedAt: time.Now().Format(time.RFC3339)}
	if mark < 0 {
		failed.Error = "请先保存并应用配置，启用入口测速直连规则"
		return failed
	}
	// exec by this basename gives all threads the pname matched by dae, including
	// Go's DNS and network workers. The symlink points at this exact executable.
	dir, err := os.MkdirTemp("", "daestudio-probe-*")
	if err != nil {
		failed.Error = err.Error()
		return failed
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, workerName)
	if err = os.Symlink("/proc/self/exe", path); err != nil {
		failed.Error = err.Error()
		return failed
	}
	child, cancel := context.WithTimeout(ctx, timeout+time.Second)
	defer cancel()
	cmd := exec.CommandContext(child, path, "-entry-probe")
	data, err := json.Marshal(entryRequest{n, timeout, mark})
	if err != nil {
		failed.Error = err.Error()
		return failed
	}
	cmd.Stdin = bytes.NewReader(data)
	var r Result
	data, err = cmd.Output()
	if err == nil {
		err = json.Unmarshal(data, &r)
	}
	if err != nil || r.ID != n.ID {
		failed.Error = fmt.Sprintf("测速子进程未返回有效结果：%v", err)
		return failed
	}
	return r
}
