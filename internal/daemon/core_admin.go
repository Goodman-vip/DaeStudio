package daemon

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	app "daed-next"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const UploadPath = "/tmp/daestudio_upload"

type routeOptions struct {
	mirror string
	proxy  *url.URL
}
type coreRouteKey struct{}

func CoreDownloadContext(ctx context.Context, mirror, proxy string) (context.Context, error) {
	opts := routeOptions{}
	if mirror != "" {
		u, err := url.Parse(mirror)
		if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || validateSafeHTTPSURL(mirror) != nil {
			return ctx, errors.New("镜像须为公网 HTTPS 地址")
		}
		opts.mirror = strings.TrimRight(mirror, "/") + "/"
	}
	if proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil {
			return ctx, errors.New("无效临时代理")
		}
		ip, e := netip.ParseAddr(u.Hostname())
		port, pe := strconv.Atoi(u.Port())
		if e != nil || !ip.IsPrivate() || pe != nil || port < 1 || port > 65535 || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
			return ctx, errors.New("代理须为局域网 HTTP(S) IP 地址与端口")
		}
		opts.proxy = u
	}
	return context.WithValue(ctx, coreRouteKey{}, opts), nil
}

func configureCoreTransport(ctx context.Context, t *http.Transport) {
	opts, _ := ctx.Value(coreRouteKey{}).(routeOptions)
	if opts.proxy != nil {
		t.Proxy = http.ProxyURL(opts.proxy)
		t.DialContext = (&net.Dialer{Timeout: 8 * time.Second}).DialContext
	}
}
func checkDownloadSpace() error {
	out, e := runCommand(3*time.Second, "df", "-Pk", "/tmp")
	if e != nil {
		return e
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	cols := strings.Fields(lines[len(lines)-1])
	if len(cols) < 4 {
		return errors.New("无法读取 /tmp 空闲空间")
	}
	kb, e := strconv.ParseInt(cols[3], 10, 64)
	if e != nil || kb < 35840 {
		return errors.New("/tmp 至少需要 35 MiB 空闲空间")
	}
	return nil
}
func coreURLs(ctx context.Context, release CoreRelease) []string {
	opts, _ := ctx.Value(coreRouteKey{}).(routeOptions)
	var urls []string
	if opts.mirror != "" {
		urls = append(urls, opts.mirror+release.assetURL)
	}
	if base := os.Getenv("DAESTUDIO_CORE_BASE_URL"); base != "" && validateSafeHTTPSURL(base) == nil {
		urls = append(urls, strings.TrimRight(base, "/")+"/"+release.Latest+"/"+coreAssetName())
	}
	return append(urls, buildGitHubAssetCandidates(release.assetURL, true)...)
}
func (m *Manager) InstallUploadedCore(ctx context.Context, digest string) error {
	expected, e := hex.DecodeString(digest)
	if e != nil || len(expected) != sha256.Size {
		return errors.New("缺少上传文件 SHA-256")
	}
	if !m.coreMu.TryLock() {
		return errors.New("内核任务正在执行")
	}
	defer m.coreMu.Unlock()
	if e = m.requireBTF(); e != nil {
		return e
	}
	target, previous := m.targetInstallDaeBin()
	if m.mockMode || (target != "/usr/bin/dae" && target != "/usr/local/bin/dae") || isPackagedCore() {
		return errors.New("当前安装方式不支持手动替换")
	}
	f, e := os.OpenFile(UploadPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Size() > coreMaxSize || st.Size() < 4 {
		return errors.New("上传文件类型或大小不符")
	}
	dir, e := os.MkdirTemp(filepath.Dir(target), ".daestudio-core-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	staged := filepath.Join(dir, "upload")
	h := sha256.New()
	if e = writeCoreFile(staged, io.TeeReader(f, h), 0600); e != nil {
		return e
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("上传文件已变化，请重新选择文件")
	}
	if cur, err := os.Lstat(UploadPath); err == nil && os.SameFile(st, cur) {
		if err = os.Remove(UploadPath); err != nil {
			return err
		}
	}
	candidate := filepath.Join(dir, "dae")
	var magic [4]byte
	stagedFile, e := os.Open(staged)
	if e != nil {
		return e
	}
	_, e = io.ReadFull(stagedFile, magic[:])
	stagedFile.Close()
	if e != nil {
		return e
	}
	switch string(magic[:]) {
	case "\x7fELF":
		if e = os.Rename(staged, candidate); e != nil {
			return e
		}
		if e = os.Chmod(candidate, 0755); e != nil {
			return e
		}
	case "PK\x03\x04":
		if e = extractCore(staged, candidate); e != nil {
			return e
		}
	default:
		return errors.New("仅支持 Linux ELF 或 dae 内核 ZIP")
	}
	return m.publishCore(ctx, CoreRelease{}, target, previous, dir, candidate, false)
}
func extractCore(archive, candidate string) error {
	z, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer z.Close()
	for _, entry := range z.File {
		name := filepath.Base(entry.Name)
		if !entry.Mode().IsRegular() || (name != "dae" && name != strings.TrimSuffix(coreAssetName(), ".zip")) {
			continue
		}
		if entry.UncompressedSize64 > coreMaxSize {
			return errors.New("内核过大")
		}
		r, e := entry.Open()
		if e != nil {
			return e
		}
		defer r.Close()
		return writeCoreFile(candidate, r, 0755)
	}
	return errors.New("压缩包中未找到当前架构的 dae")
}
func (m *Manager) UninstallCore() error {
	if !m.coreMu.TryLock() {
		return errors.New("内核任务正在执行")
	}
	defer m.coreMu.Unlock()
	if !m.geoMu.TryLock() {
		return ErrGeoDataBusy
	}
	defer m.geoMu.Unlock()
	target, _ := m.targetInstallDaeBin()
	if m.mockMode || (target != "/usr/bin/dae" && target != "/usr/local/bin/dae") || isPackagedCore() {
		return errors.New("请使用系统包管理器卸载")
	}
	if err := m.Stop(); err != nil {
		return err
	}
	if detectDaePID() > 0 {
		return errors.New("dae 尚未退出")
	}
	if err := os.WriteFile("/etc/dae/.skip-core-bootstrap", nil, 0600); err != nil {
		return err
	}
	geo := m.GeoDataDir()
	for _, path := range []string{target, target + ".daestudio-previous", filepath.Join(geo, "geoip.dat"), filepath.Join(geo, "geosite.dat")} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func bundledCoreRelease() (CoreRelease, bool) {
	var manifest struct {
		Version string
		Assets  map[string]struct {
			URL    string
			SHA256 string
		}
	}
	data, e := app.WebFS.ReadFile("deploy/runtime/dae-core.json")
	if e != nil || json.Unmarshal(data, &manifest) != nil {
		return CoreRelease{}, false
	}
	a, ok := manifest.Assets[coreAssetName()]
	return CoreRelease{Latest: manifest.Version, Available: true, Installable: true, assetURL: a.URL, digest: a.SHA256}, ok
}
