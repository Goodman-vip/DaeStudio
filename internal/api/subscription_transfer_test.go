package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRemoteSubscriptionRefreshPreservesNodes(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl is unavailable")
	}
	const origin = "http://192.0.2.1"
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "Shadowrocket" {
			http.Error(w, "wrong UA", 400)
			return
		}
		switch r.URL.Path {
		case "/subscribe":
			http.Redirect(w, r, "/nodes", 302)
		case "/nodes":
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte("trojan://example@edge.example:443#worker"))
		case "/deny":
			http.Error(w, "denied", 403)
		case "/html":
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<html>login</html>"))
		case "/echo":
			w.Write([]byte(origin + "/echo"))
		case "/empty":
			w.WriteHeader(200)
		default:
			http.NotFound(w, r)
		}
	}))
	defer fixture.Close()
	dir := t.TempDir()
	// Route the documented test address to the fixture using curl's first matching mapping.
	wrapper := "#!/bin/sh\nexec \"$FIXTURE_CURL\" -q --connect-to \"192.0.2.1:80:$FIXTURE_ADDR\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(wrapper), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIXTURE_CURL", curl)
	t.Setenv("FIXTURE_ADDR", strings.TrimPrefix(fixture.URL, "http://"))
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	srv, h, _, _ := newTestServer(t)
	post := func(path string) (bool, string) {
		t.Helper()
		rec := doJSON(t, h, "POST", "/api/v1/subscriptions/parse", map[string]string{"id": "airport", "tag": "sub_main", "url": origin + path, "userAgent": "Shadowrocket"}, nil)
		var reply struct {
			OK    bool
			Error string
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		return reply.OK, reply.Error
	}
	initialCount := len(srv.state.Nodes)
	if ok, msg := post("/subscribe?app=shadowrocket-trojan"); !ok {
		t.Fatal(msg)
	}
	saved := srv.state.Clone()
	if len(saved.Nodes) != initialCount+1 || saved.Nodes[initialCount].Address != "edge.example" {
		t.Fatal("wrong nodes", saved.Nodes)
	}
	for path, want := range map[string]string{"/deny": "403", "/html": "HTML", "/empty": "空", "/echo": "订阅地址本身"} {
		ok, msg := post(path)
		if ok || !strings.Contains(msg, want) {
			t.Fatal(path, msg)
		}
		if !reflect.DeepEqual(saved.Nodes, srv.state.Nodes) || !reflect.DeepEqual(saved.Subscriptions, srv.state.Subscriptions) {
			t.Fatal("failed refresh changed state", path)
		}
	}
}
