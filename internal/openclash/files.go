// Package openclash serves the two read-only rpcd methods. YAML stays opaque.
package openclash

import (
	"daed-next/internal/daemon"
	"daed-next/internal/subfetch"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"
)

const Directory = "/etc/openclash/config"
const Limit = 4 << 20

var filename = regexp.MustCompile(`^[\pL\pN_][\pL\pN_ .()-]*\.(?i:ya?ml)$`)

func valid(s string) bool {
	return len(s) <= 255 && !strings.Contains(s, "..") && filename.MatchString(s)
}

type File struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Modified int64  `json:"mtime"`
}

func Call(dir, method, name string) (any, error) {
	if method != "list_openclash_configs" && method != "read_openclash_config" {
		return nil, errors.New("未知方法")
	}
	if method == "read_openclash_config" && !valid(name) {
		return nil, errors.New("无效的 YAML 文件名")
	}
	// Pin the permitted directory and reject symlink components.
	canonical, err := filepath.EvalSymlinks(dir)
	if errors.Is(err, os.ErrNotExist) && method == "list_openclash_configs" {
		return map[string]any{"files": []File{}}, nil
	}
	if err != nil || canonical != dir {
		return nil, errors.New("配置目录不可用")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if method == "list_openclash_configs" {
		files := []File{}
		list, err := fs.ReadDir(root.FS(), ".")
		if err != nil {
			return nil, err
		}
		for _, d := range list {
			if valid(d.Name()) && d.Type().IsRegular() {
				if st, e := root.Lstat(d.Name()); e == nil && st.Mode().IsRegular() {
					files = append(files, File{d.Name(), st.Size(), st.ModTime().Unix()})
				}
			}
		}
		return map[string]any{"files": files}, nil
	}
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("只允许读取普通 YAML 文件")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) || !opened.Mode().IsRegular() {
		return nil, errors.New("文件已变更，请重试")
	}
	data, err := io.ReadAll(io.LimitReader(f, Limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > Limit || !utf8.Valid(data) {
		return nil, errors.New("文件必须是 4 MiB 以内的 UTF-8 文本")
	}
	return map[string]string{"content": string(data)}, nil
}

func RPC(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 1 && args[0] == "list" {
		return json.NewEncoder(out).Encode(map[string]any{subfetch.Method: map[string]string{"job": "string"}, "core_logs": map[string]string{}, "list_openclash_configs": map[string]string{}, "read_openclash_config": map[string]string{"filename": "string"}})
	}
	if len(args) != 2 || args[0] != "call" {
		return fmt.Errorf("无效的 rpcd 调用")
	}
	var p struct {
		Job      string `json:"job"`
		Filename string `json:"filename"`
	}
	if err := json.NewDecoder(io.LimitReader(in, 4096)).Decode(&p); err != nil && err != io.EOF {
		return err
	}
	if args[1] == subfetch.Method {
		return json.NewEncoder(out).Encode(subfetch.RunJob(p.Job))
	}
	if args[1] == "core_logs" {
		return json.NewEncoder(out).Encode(map[string]any{"logs": daemon.CoreLogTail()})
	}
	result, err := Call(Directory, args[1], p.Filename)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}
