package subfetch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A local curl double supplies the HTTP transcript. No provider URL is contacted.
func TestRedirectAndTransferContract(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
input=$(cat)
case " $* " in *" --noproxy * "*) ;; *) exit 6;; esac
case " $* " in *" --user-agent Shadowrocket "*) ;; *) exit 2;; esac
case "$input" in
 */first*) printf 'HTTP/1.1 302 Found\r\nLocation: /second\r\n\r\n'; exit 47;;
 */second*) printf 'HTTP/2 200\r\nSubscription-Userinfo: total=1000\r\n\r\ntrojan://x@edge.example:443#test';;
 */html*) printf 'HTTP/2 200\r\nContent-Type: text/html\r\n\r\n<html>login</html>';;
 */deny*) printf 'HTTP/2 403\r\n\r\n';;
 */tls*) echo 'certificate verification failed' >&2; exit 60;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	get := func(path string) (string, Reply, error) {
		return download(context.Background(), Request{"https://1.1.1.1/" + path, "Shadowrocket"})
	}
	body, meta, e := get("first")
	if e != nil || !strings.HasPrefix(body, "trojan://") || meta.UserInfo != "total=1000" {
		t.Fatal(body, meta, e)
	}
	for path, want := range map[string]string{"html": "HTTP 200 返回 HTML", "deny": "HTTP 403", "tls": "certificate verification failed"} {
		if _, _, e := get(path); e == nil || !strings.Contains(e.Error(), want) {
			t.Fatal(path, e)
		}
	}
}
