package subparser

import (
	"net/url"
	"testing"
)

func TestClashWSHostCaseInsensitive(t *testing.T) {
	for _, proto := range []string{"vless", "trojan"} {
		for _, key := range []string{"Host", "host", "HOST"} {
			p := map[string]string{"type": proto, "server": "192.0.2.1", "port": "443", "uuid": "test-id", "password": "test-password", "network": "ws", key: "worker.example.com"}
			u, err := url.Parse(clashProxyToURI(p))
			if err != nil || u.Query().Get("host") != "worker.example.com" {
				t.Fatalf("%s %s: %v %v", proto, key, u, err)
			}
		}
	}
}
