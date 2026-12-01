package daednext

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// InstallOpenWrtFiles installs exactly the same assets as the package builders.
func InstallOpenWrtFiles() error {
	data, err := WebFS.ReadFile("deploy/openwrt/files.json")
	if err != nil {
		return err
	}
	var paths map[string]string
	if err = json.Unmarshal(data, &paths); err != nil {
		return err
	}
	for source, dest := range paths {
		contents, err := WebFS.ReadFile(source)
		if err != nil {
			return err
		}
		mode := os.FileMode(0644)
		if strings.HasPrefix(dest, "/etc/config/") {
			if _, err := os.Stat(dest); err == nil {
				continue
			} else if !os.IsNotExist(err) {
				return err
			}
			mode = 0600
		}
		if strings.Contains(dest, "/init.d/") || strings.Contains(dest, "/libexec/") {
			mode = 0755
		}
		if err = os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
			return err
		}
		if err = os.WriteFile(dest, contents, mode); err != nil {
			return err
		}
		if err = os.Chmod(dest, mode); err != nil {
			return err
		}
	}
	for _, obsolete := range []string{"/usr/share/luci/menu.d/luci-app-daed-next.json", "/www/luci-static/resources/view/daed-next/overview.js", "/www/luci-static/resources/view/daed-next/rules.js", "/www/luci-static/resources/view/daed-next/rules-82032a90.js"} {
		if err := os.Remove(obsolete); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
