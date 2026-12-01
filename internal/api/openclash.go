package api

import (
	"daed-next/internal/openclash"
	"net/http"
)

func (s *Server) openClashRPC(w http.ResponseWriter, r *http.Request) {
	// A local Clash profile can contain credentials, so require panel authentication.
	s.mu.RLock()
	enabled := s.state.Auth.Enabled
	s.mu.RUnlock()
	if !enabled {
		writeJSON(w, 403, map[string]string{"error": "读取路由器配置前请启用面板登录，或选择上传 / 粘贴 YAML"})
		return
	}
	method := r.PathValue("method")
	if method != "list_openclash_configs" && method != "read_openclash_config" {
		http.NotFound(w, r)
		return
	}
	var p struct {
		Filename string `json:"filename,omitempty"`
	}
	if err := decodeJSONBody(w, r, 2048, &p); err != nil {
		writeJSON(w, 400, map[string]string{"error": "参数无效"})
		return
	}
	result, err := openclash.Call(openclash.Directory, method, p.Filename)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, result)
}
