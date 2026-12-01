package subparser

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestSubscriptionLinkAndShadowrocketBody(t *testing.T) {
	bad := "https://sub.example/subscribe/xyz?app=shadowrocket-trojan"
	for _, s := range []string{bad, "https://sub.example/?token=test", "https://example.org", "https://proxy.example:443?", "unknown://foo:123"} {
		if _, ok := ParseNodeURI(s, "source", "sub_main", 1); ok {
			t.Fatal("accepted", s)
		}
	}
	for _, s := range []string{"https://proxy.example:443", "http://user:pass@proxy.example:8080/"} {
		if _, ok := ParseNodeURI(s, "source", "sub_main", 1); !ok {
			t.Fatal("lost HTTP proxy")
		}
	}
	raw := "STATUS=ok\r\nREMARKS=test\r\n" + bad + "\r\ntrojan://password@edge.example:443#台北🌍"
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		text := enc.EncodeToString([]byte(raw))
		nodes, format, e := ParseSubscriptionContent(text[:13]+"\r\n"+text[13:], "id", "sub_main", "")
		if e != nil || format != "base64" || len(nodes) != 1 || nodes[0].Address != "edge.example" {
			t.Fatal(nodes, format, e)
		}
	}
	for _, v := range []string{bad, base64.StdEncoding.EncodeToString([]byte(bad)), "<html>error</html>"} {
		if _, _, e := ParseSubscriptionContent(v, "id", "tag", ""); e == nil {
			t.Fatal("accepted empty result")
		}
	}
	ssr := "ssr://" + base64.RawURLEncoding.EncodeToString([]byte("edge.example:1234:origin:aes-256-cfb:plain:cHc/?remarks=dGVzdA"))
	if n, ok := ParseNodeURI(ssr, "id", "tag", 1); !ok || n.Port != 1234 || !strings.EqualFold(n.Name, "test") {
		t.Fatal(n)
	}
}
