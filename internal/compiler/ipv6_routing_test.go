package compiler

import (
	"strings"
	"testing"

	"daed-next/internal/model"
)

func TestIPv6BypassChecksAddressFamily(t *testing.T) {
	st := model.DefaultState()
	st.DirectWithoutNodes = false
	for _, mode := range []string{"cn_direct_block_foreign_aaaa", "ipv4_only", "direct_all"} {
		p := &UCIPolicy{Mode: mode}
		got := p.Render(st)
		if !strings.Contains(got, "\nrouting {\n    "+ProbeDirectRule+"\n    ipversion(6) -> direct\n") || strings.Contains(got, "dip('::/0')") {
			t.Fatal("incorrect IPv6 bypass in", mode)
		}
		old := strings.Replace(strings.Replace(got, "    "+ProbeDirectRule+"\n", "", 1), "ipversion(6) -> direct", "dip('::/0') -> direct", 1)
		if fixed, ok := p.IPv6Upgrade(st, old); !ok || fixed != got {
			t.Fatal("previous generated configuration was not upgraded")
		}
		for _, file := range []string{old + "# custom\n", got} {
			if _, ok := p.IPv6Upgrade(st, file); ok {
				t.Fatal("unexpected migration")
			}
		}
		p.Proxy = true
		if strings.Contains(p.Render(st), "ipversion(6) -> direct") {
			t.Fatal("enabled IPv6 proxy was bypassed")
		}
	}
}
