package subparser

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"daed-next/internal/model"
)

var nodeIDCounter atomic.Uint64

// SubMeta holds traffic quota metadata parsed from Subscription-Userinfo headers.
type SubMeta struct {
	Upload   int64
	Download int64
	Total    int64
	Expire   int64
}

// ParseUserInfoHeader parses standard airport Subscription-Userinfo HTTP headers.
func ParseUserInfoHeader(hdr string) SubMeta {
	var m SubMeta
	for _, part := range strings.Split(hdr, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		val, err := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(kv[0])) {
		case "upload":
			m.Upload = val
		case "download":
			m.Download = val
		case "total":
			m.Total = val
		case "expire":
			m.Expire = val
		}
	}
	return m
}

// ParseSubscriptionContent parses raw subscription text (URI list, Base64, Clash YAML, or Sing-box JSON) into standard dae Node objects.
func ParseSubscriptionContent(raw string, subID, subTag, excludeRegex string) ([]model.Node, string, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\ufeff"))
	if trimmed == "" {
		return nil, "empty", fmt.Errorf("订阅内容为空")
	}

	excludeRe, err := compileExcludeRegex(excludeRegex)
	if err != nil {
		return nil, "invalid_regex", err
	}

	if strings.HasPrefix(trimmed, "<") {
		return nil, "html", fmt.Errorf("订阅返回 HTML 或标记页面")
	}
	if clashHeader.MatchString(trimmed) {
		nodes := parseClashYAML(trimmed, subID, subTag)
		if len(nodes) == 0 {
			return nil, "clash", fmt.Errorf("Clash proxies 中没有可识别节点")
		}
		return finalizeFilteredNodes(nodes, excludeRe, "clash")
	}
	if strings.HasPrefix(trimmed, "{") {
		nodes, e := parseSingboxJSON(trimmed, subID, subTag)
		if e != nil {
			return nil, "singbox", fmt.Errorf("订阅 JSON 无效：%w", e)
		}
		if len(nodes) == 0 {
			return nil, "singbox", fmt.Errorf("JSON outbounds 中没有可识别节点")
		}
		return finalizeFilteredNodes(nodes, excludeRe, "singbox")
	}
	parseLines := func(body string) []model.Node {
		var nodes []model.Node
		for i, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "STATUS=") || strings.HasPrefix(line, "REMARKS=") {
				continue
			}
			if n, ok := ParseNodeURI(line, subID, subTag, i+1); ok {
				nodes = append(nodes, n)
			}
		}
		return nodes
	}
	if nodes := parseLines(trimmed); len(nodes) > 0 {
		return finalizeFilteredNodes(nodes, excludeRe, "uri")
	}
	var encoded []string
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "STATUS=") && !strings.HasPrefix(line, "REMARKS=") {
			encoded = append(encoded, strings.Fields(line)...)
		}
	}
	if decoded, e := decodeBase64Flexible(strings.Join(encoded, "")); e == nil {
		if nodes := parseLines(decoded); len(nodes) > 0 {
			return finalizeFilteredNodes(nodes, excludeRe, "base64")
		}
	}
	return nil, "uri", fmt.Errorf("未识别到有效代理节点")
}

var clashHeader = regexp.MustCompile(`(?m)^proxies\s*:`)

func WebLink(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && (u.RawQuery != "" || u.ForceQuery || (u.EscapedPath() != "" && u.EscapedPath() != "/") || (u.User == nil && u.Port() == ""))
}

func compileExcludeRegex(expr string) (*regexp.Regexp, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, nil
	}
	// Strip empty alternation branches (e.g. "剩余流量|到期|" -> "剩余流量|到期") so a trailing '|' never matches everything.
	rawParts := strings.Split(expr, "|")
	cleaned := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if s := strings.TrimSpace(p); s != "" {
			cleaned = append(cleaned, s)
		}
	}
	if len(cleaned) == 0 {
		return nil, nil
	}
	re, err := regexp.Compile(strings.Join(cleaned, "|"))
	if err != nil {
		return nil, fmt.Errorf("排除节点名称正则语法无效: %w", err)
	}
	return re, nil
}

func finalizeFilteredNodes(nodes []model.Node, excludeRe *regexp.Regexp, format string) ([]model.Node, string, error) {
	filtered := filterNodes(nodes, excludeRe)
	if len(nodes) > 0 && len(filtered) == 0 {
		return nil, format, fmt.Errorf("识别到 %d 个节点，但已全部被排除规则过滤，请检查排除关键词设置", len(nodes))
	}
	return filtered, format, nil
}

func filterNodes(nodes []model.Node, excludeRe *regexp.Regexp) []model.Node {
	if excludeRe == nil {
		return nodes
	}
	var out []model.Node
	for _, n := range nodes {
		if !excludeRe.MatchString(n.Name) {
			out = append(out, n)
		}
	}
	return out
}

// ParseNodeURI parses a single vless/vmess/trojan/ss/hysteria2/tuic/socks5 URI into a Node model.
func ParseNodeURI(uriStr, subID, subTag string, seq int) (model.Node, bool) {
	uriStr = strings.TrimSpace(uriStr)
	idx := strings.Index(uriStr, "://")
	if idx <= 0 {
		return model.Node{}, false
	}
	scheme := strings.ToLower(uriStr[:idx])
	if scheme == "hy2" {
		scheme = "hysteria2"
	}

	switch scheme {
	case "http", "https":
		if WebLink(uriStr) {
			return model.Node{}, false
		}
	case "vless", "vmess", "trojan", "ss", "ssr", "hysteria", "hysteria2", "tuic", "socks", "socks5", "socks5h", "anytls", "juicity", "naive", "naive+https":
	default:
		return model.Node{}, false
	}
	now := time.Now().UnixMilli()
	node := model.Node{
		ID:        fmt.Sprintf("node-%d-%d-%d", now, nodeIDCounter.Add(1), seq),
		Protocol:  scheme,
		URI:       uriStr,
		SubID:     subID,
		SubTag:    subTag,
		Enabled:   true,
		LatencyMs: -1,
	}

	if scheme == "ssr" {
		decoded, e := decodeBase64Flexible(uriStr[idx+3:])
		if e != nil {
			return model.Node{}, false
		}
		main, query, _ := strings.Cut(decoded, "/?")
		pieces := strings.Split(main, ":")
		if len(pieces) < 6 {
			return model.Node{}, false
		}
		at := len(pieces) - 5
		port, e := strconv.Atoi(pieces[at])
		host := strings.Trim(strings.Join(pieces[:at], ":"), "[]")
		if e != nil || port < 1 || port > 65535 || host == "" {
			return model.Node{}, false
		}
		params, _ := url.ParseQuery(query)
		name, _ := decodeBase64Flexible(params.Get("remarks"))
		if name == "" {
			name = fmt.Sprintf("SSR-%s:%d", host, port)
		}
		node.Name, node.Address, node.Port, node.Tag, node.Region = name, host, port, buildTag(name, seq), DetectRegion(name)
		return node, true
	}
	if scheme == "vmess" {
		payload := strings.TrimPrefix(uriStr, uriStr[:idx+3])
		if rawJSON, err := decodeBase64Flexible(payload); err == nil {
			var vm map[string]any
			if json.Unmarshal([]byte(rawJSON), &vm) == nil {
				node.Name = strVal(vm["ps"], fmt.Sprintf("VMess-%d", seq))
				node.Address = strings.Trim(strings.TrimSpace(strVal(vm["add"], "")), "[]")
				node.Port = intVal(vm["port"], 443)
				if node.Port < 1 || node.Port > 65535 {
					return model.Node{}, false
				}
				node.Tag = buildTag(node.Name, seq)
				node.Region = DetectRegion(node.Name)
				return node, node.Address != ""
			}
		}
	}

	u, err := url.Parse(uriStr)
	if err != nil {
		return model.Node{}, false
	}
	name := u.Fragment
	if decodedName, err := url.QueryUnescape(name); err == nil && decodedName != "" {
		name = decodedName
	}
	if name == "" {
		if rm := u.Query().Get("remarks"); rm != "" {
			name = rm
		}
	}
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())

	// Handle Shadowrocket / legacy base64-encoded authority (e.g. ss://BASE64#name or vless://BASE64?remarks=...)
	if port == 0 && u.User == nil && host != "" {
		if dec, err := decodeBase64Flexible(host); err == nil {
			hp := dec
			userPart := ""
			if atIdx := strings.LastIndex(dec, "@"); atIdx > 0 {
				userPart = dec[:atIdx]
				hp = dec[atIdx+1:]
			}
			if h, pStr, splitErr := splitHostPortFlexible(hp); splitErr == nil {
				host = h
				port, _ = strconv.Atoi(pStr)
				// Normalize Shadowrocket vless://BASE64?tls=1&pbk=... into standard dae Reality/TLS vless:// URI
				if scheme == "vless" && userPart != "" {
					uuid := userPart
					if colonIdx := strings.LastIndex(userPart, ":"); colonIdx >= 0 {
						uuid = userPart[colonIdx+1:]
					}
					node.URI = normalizeShadowrocketVLESS(uuid, host, pStr, u.Query(), name)
				} else if scheme == "ss" && userPart != "" {
					cred := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte(userPart))
					u.User = url.User(cred)
				}
			}
		}
	}
	if port == 0 {
		port = 443
		if scheme == "http" {
			port = 80
		}
	}
	if port < 1 || port > 65535 {
		return model.Node{}, false
	}
	if name == "" {
		name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(scheme), host, port)
	}
	// Normalize Shadowrocket query params (peer -> sni, obfs=grpc -> type=grpc&serviceName=..., obfs=websocket -> type=ws)
	if node.URI == uriStr && (scheme == "trojan" || scheme == "vless" || scheme == "ss" || scheme == "hysteria2") {
		node.URI = normalizeShadowrocketQueryURI(u, scheme, host, port, name)
	}
	node.Name = name
	node.Address = host
	node.Port = port
	node.Tag = buildTag(name, seq)
	node.Region = DetectRegion(name)
	return node, host != ""
}

// DetectRegion classifies node region from its display name.
func DetectRegion(name string) string {
	u := strings.ToUpper(name)
	switch {
	case strings.Contains(u, "HK") || strings.Contains(name, "香港") || strings.Contains(name, "港"):
		return "HK"
	case strings.Contains(u, "TW") || strings.Contains(name, "台湾") || strings.Contains(name, "台北") || strings.Contains(name, "新北"):
		return "TW"
	case strings.Contains(u, "JP") || strings.Contains(name, "日本") || strings.Contains(name, "东京") || strings.Contains(name, "大阪"):
		return "JP"
	case strings.Contains(u, "SG") || strings.Contains(name, "新加坡") || strings.Contains(name, "狮城"):
		return "SG"
	case strings.Contains(u, "US") || strings.Contains(name, "美国") || strings.Contains(name, "硅谷") || strings.Contains(name, "洛杉矶") || strings.Contains(name, "西雅图"):
		return "US"
	case strings.Contains(u, "KR") || strings.Contains(name, "韩国") || strings.Contains(name, "首尔"):
		return "KR"
	case strings.Contains(u, "DE") || strings.Contains(name, "德国") || strings.Contains(name, "法兰克福"):
		return "DE"
	case strings.Contains(u, "UK") || strings.Contains(u, "GB") || strings.Contains(name, "英国") || strings.Contains(name, "伦敦"):
		return "UK"
	default:
		return "OTHER"
	}
}

// parseSingboxJSON converts Sing-box outbounds JSON into standard dae Node items.
func parseSingboxJSON(raw, subID, subTag string) ([]model.Node, error) {
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, err
	}
	var out []model.Node
	for i, ob := range doc.Outbounds {
		tp := strings.ToLower(strVal(ob["type"], ""))
		server := strVal(ob["server"], "")
		port := intVal(ob["server_port"], 443)
		tag := strVal(ob["tag"], fmt.Sprintf("sb-%d", i+1))
		if server == "" {
			continue
		}
		host := server
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			host = "[" + host + "]"
		}
		var uri string
		switch tp {
		case "shadowsocks":
			method := strVal(ob["method"], "aes-256-gcm")
			pass := strVal(ob["password"], "")
			cred := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte(method + ":" + pass))
			uri = fmt.Sprintf("ss://%s@%s:%d#%s", cred, host, port, url.PathEscape(tag))
		case "trojan":
			pass := strVal(ob["password"], "")
			q := url.Values{}
			if sni := nestedStr(ob, "tls", "server_name"); sni != "" {
				q.Set("sni", sni)
			}
			if nestedBool(ob, "tls", "insecure") {
				q.Set("allowInsecure", "1")
			}
			applySingboxTransport(ob, q)
			uri = fmt.Sprintf("trojan://%s@%s:%d?%s#%s", url.User(pass).String(), host, port, q.Encode(), url.PathEscape(tag))
		case "vless":
			uuid := strVal(ob["uuid"], "")
			q := url.Values{}
			q.Set("encryption", "none")
			if tlsMap, ok := ob["tls"].(map[string]any); ok {
				if enabled, _ := tlsMap["enabled"].(bool); enabled {
					if reality, ok := tlsMap["reality"].(map[string]any); ok && boolVal(reality["enabled"]) {
						q.Set("security", "reality")
						if pbk := strVal(reality["public_key"], ""); pbk != "" {
							q.Set("pbk", pbk)
						}
						if sid := strVal(reality["short_id"], ""); sid != "" {
							q.Set("sid", sid)
						}
					} else {
						q.Set("security", "tls")
					}
					if sni := strVal(tlsMap["server_name"], ""); sni != "" {
						q.Set("sni", sni)
					}
					if boolVal(tlsMap["insecure"]) {
						q.Set("allowInsecure", "1")
					}
					if fp := nestedStr(tlsMap, "utls", "fingerprint"); fp != "" {
						q.Set("fp", fp)
					}
				}
			}
			if flow := strVal(ob["flow"], ""); flow != "" {
				q.Set("flow", flow)
			}
			applySingboxTransport(ob, q)
			uri = fmt.Sprintf("vless://%s@%s:%d?%s#%s", url.User(uuid).String(), host, port, q.Encode(), url.PathEscape(tag))
		case "vmess":
			netType := defaultStr(nestedStr(ob, "transport", "type"), "tcp")
			vmPath := nestedStr(ob, "transport", "path")
			vmHost := ""
			if tr, ok := ob["transport"].(map[string]any); ok {
				if hdrs, ok := tr["headers"].(map[string]any); ok {
					vmHost = strVal(hdrs["Host"], "")
				}
				if netType == "grpc" && vmPath == "" {
					vmPath = strVal(tr["service_name"], "")
				}
			}
			sni := nestedStr(ob, "tls", "server_name")
			if vmHost == "" {
				vmHost = sni
			}
			tlsStr := ""
			if nestedBool(ob, "tls", "enabled") {
				tlsStr = "tls"
			}
			vm := map[string]any{
				"v":    "2",
				"ps":   tag,
				"add":  server,
				"port": port,
				"id":   strVal(ob["uuid"], ""),
				"aid":  strconv.Itoa(intVal(ob["alter_id"], 0)),
				"net":  netType,
				"type": "none",
				"host": vmHost,
				"path": vmPath,
				"tls":  tlsStr,
				"sni":  sni,
			}
			b, _ := json.Marshal(vm)
			uri = "vmess://" + base64.StdEncoding.EncodeToString(b)
		case "hysteria2":
			pass := strVal(ob["password"], "")
			q := url.Values{}
			if sni := nestedStr(ob, "tls", "server_name"); sni != "" {
				q.Set("sni", sni)
			}
			if nestedBool(ob, "tls", "insecure") {
				q.Set("insecure", "1")
			}
			if obfsType := nestedStr(ob, "obfs", "type"); obfsType != "" {
				q.Set("obfs", obfsType)
				if obfsPass := nestedStr(ob, "obfs", "password"); obfsPass != "" {
					q.Set("obfs-password", obfsPass)
				}
			}
			uri = fmt.Sprintf("hysteria2://%s@%s:%d?%s#%s", url.User(pass).String(), host, port, q.Encode(), url.PathEscape(tag))
		case "tuic":
			uuid := strVal(ob["uuid"], "")
			pass := strVal(ob["password"], "")
			q := url.Values{}
			if sni := nestedStr(ob, "tls", "server_name"); sni != "" {
				q.Set("sni", sni)
			}
			if nestedBool(ob, "tls", "insecure") {
				q.Set("allow_insecure", "1")
			}
			q.Set("congestion_control", defaultStr(strVal(ob["congestion_control"], ""), "bbr"))
			uri = fmt.Sprintf("tuic://%s@%s:%d?%s#%s", url.UserPassword(uuid, pass).String(), host, port, q.Encode(), url.PathEscape(tag))
		}
		if uri != "" {
			if n, ok := ParseNodeURI(uri, subID, subTag, i+1); ok {
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// parseClashYAML extracts flow-style `{name: ..., type: ..., server: ...}` or block-style proxies from Clash/Mihomo YAML without external deps.
func parseClashYAML(raw, subID, subTag string) []model.Node {
	var items []map[string]string
	lines := strings.Split(raw, "\n")
	inProxies := false
	proxyIndent := -1
	var cur map[string]string

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent == 0 && !strings.HasPrefix(trimmed, "-") {
			if strings.HasPrefix(trimmed, "proxies:") {
				inProxies = true
				proxyIndent = -1
				continue
			}
			if inProxies {
				break
			}
		}
		if !inProxies {
			continue
		}
		if strings.HasPrefix(trimmed, "-") {
			if proxyIndent < 0 {
				proxyIndent = indent
			}
			if indent > proxyIndent {
				// Nested YAML sequence item (e.g. alpn:\n  - h2), ignore without starting a new proxy
				continue
			}
			if len(cur) > 0 {
				items = append(items, cur)
				cur = nil
			}
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if strings.HasPrefix(rest, "{") && strings.HasSuffix(rest, "}") {
				items = append(items, parseFlowMap(rest[1:len(rest)-1]))
				continue
			}
			cur = map[string]string{}
			if idx := strings.Index(rest, ":"); idx > 0 {
				cur[strings.TrimSpace(rest[:idx])] = unquoteYAML(rest[idx+1:])
			}
		} else if cur != nil {
			if idx := strings.Index(trimmed, ":"); idx > 0 {
				k := strings.TrimSpace(trimmed[:idx])
				v := unquoteYAML(trimmed[idx+1:])
				if v != "" {
					cur[k] = v
				}
			}
		}
	}
	if len(cur) > 0 {
		items = append(items, cur)
	}

	var out []model.Node
	for i, p := range items {
		uri := clashProxyToURI(p)
		if uri != "" {
			if n, ok := ParseNodeURI(uri, subID, subTag, i+1); ok {
				out = append(out, n)
			}
		}
	}
	return out
}

func clashProxyToURI(p map[string]string) string {
	wsHost := p["Host"]
	if wsHost == "" {
		wsHost = p["host"]
	}
	if wsHost == "" {
		for key, value := range p {
			if strings.EqualFold(key, "host") {
				wsHost = value
				break
			}
		}
	}
	tp := strings.ToLower(p["type"])
	name := p["name"]
	server := p["server"]
	port := p["port"]
	if server == "" || port == "" {
		return ""
	}
	if name == "" {
		name = tp + "-" + server
	}
	host := server
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	sni := p["servername"]
	if sni == "" {
		sni = p["sni"]
	}
	switch tp {
	case "ss":
		cipher := p["cipher"]
		pass := p["password"]
		cred := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte(cipher + ":" + pass))
		return fmt.Sprintf("ss://%s@%s:%s#%s", cred, host, port, url.PathEscape(name))
	case "trojan":
		q := url.Values{}
		if sni != "" {
			q.Set("sni", sni)
		}
		if p["skip-cert-verify"] == "true" {
			q.Set("allowInsecure", "1")
		}
		if p["network"] != "" {
			q.Set("type", p["network"])
		}
		if p["path"] != "" {
			q.Set("path", p["path"])
		}
		if wsHost != "" {
			q.Set("host", wsHost)
		}
		if p["grpc-service-name"] != "" {
			q.Set("serviceName", p["grpc-service-name"])
		}
		return fmt.Sprintf("trojan://%s@%s:%s?%s#%s", url.User(p["password"]).String(), host, port, q.Encode(), url.PathEscape(name))
	case "vless":
		q := url.Values{}
		q.Set("encryption", "none")
		if p["pbk"] != "" || p["public-key"] != "" {
			q.Set("security", "reality")
			pbk := p["pbk"]
			if pbk == "" {
				pbk = p["public-key"]
			}
			q.Set("pbk", pbk)
			if p["short-id"] != "" {
				q.Set("sid", p["short-id"])
			}
		} else if p["tls"] == "true" {
			q.Set("security", "tls")
		}
		if sni != "" {
			q.Set("sni", sni)
		}
		if p["skip-cert-verify"] == "true" {
			q.Set("allowInsecure", "1")
		}
		if p["flow"] != "" {
			q.Set("flow", p["flow"])
		}
		if p["client-fingerprint"] != "" {
			q.Set("fp", p["client-fingerprint"])
		}
		if p["network"] != "" {
			q.Set("type", p["network"])
		}
		if p["path"] != "" {
			q.Set("path", p["path"])
		}
		if wsHost != "" {
			q.Set("host", wsHost)
		}
		if p["grpc-service-name"] != "" {
			q.Set("serviceName", p["grpc-service-name"])
		}
		return fmt.Sprintf("vless://%s@%s:%s?%s#%s", url.User(p["uuid"]).String(), host, port, q.Encode(), url.PathEscape(name))
	case "hysteria2":
		q := url.Values{}
		if sni != "" {
			q.Set("sni", sni)
		}
		if p["skip-cert-verify"] == "true" {
			q.Set("insecure", "1")
		}
		if p["obfs"] != "" {
			q.Set("obfs", p["obfs"])
			if p["obfs-password"] != "" {
				q.Set("obfs-password", p["obfs-password"])
			}
		}
		return fmt.Sprintf("hysteria2://%s@%s:%s?%s#%s", url.User(p["password"]).String(), host, port, q.Encode(), url.PathEscape(name))
	case "vmess":
		netType := defaultStr(p["network"], "tcp")
		vmHost := wsHost
		if vmHost == "" {
			vmHost = sni
		}
		vmPath := p["path"]
		vmHeaderType := "none"
		if netType == "grpc" {
			vmHeaderType = "gun"
			if vmPath == "" {
				vmPath = p["grpc-service-name"]
			}
		}
		vm := map[string]any{
			"v":    "2",
			"ps":   name,
			"add":  server,
			"port": port,
			"id":   p["uuid"],
			"aid":  "0",
			"net":  netType,
			"type": vmHeaderType,
			"host": vmHost,
			"path": vmPath,
			"tls":  mapBoolTLS(p["tls"]),
			"sni":  sni,
		}
		b, _ := json.Marshal(vm)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)
	case "tuic":
		q := url.Values{}
		if sni != "" {
			q.Set("sni", sni)
		}
		if p["skip-cert-verify"] == "true" {
			q.Set("allow_insecure", "1")
		}
		q.Set("congestion_control", defaultStr(p["congestion-controller"], "bbr"))
		return fmt.Sprintf("tuic://%s@%s:%s?%s#%s", url.UserPassword(p["uuid"], p["password"]).String(), host, port, q.Encode(), url.PathEscape(name))
	}
	return ""
}

func parseFlowMap(inner string) map[string]string {
	res := map[string]string{}
	depth := 0
	inQuote := byte(0)
	last := 0
	var parts []string
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			inQuote = c
		} else if c == '{' || c == '[' {
			depth++
		} else if c == '}' || c == ']' {
			if depth > 0 {
				depth--
			}
		} else if c == ',' && depth == 0 {
			parts = append(parts, inner[last:i])
			last = i + 1
		}
	}
	parts = append(parts, inner[last:])
	for _, seg := range parts {
		idx := strings.Index(seg, ":")
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(seg[:idx])
		v := strings.TrimSpace(seg[idx+1:])
		if strings.HasPrefix(v, "{") && strings.HasSuffix(v, "}") {
			for nk, nv := range parseFlowMap(v[1 : len(v)-1]) {
				res[nk] = nv
			}
		} else {
			res[k] = unquoteYAML(v)
		}
	}
	return res
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	return strings.Trim(s, "'\"")
}

func decodeBase64Flexible(s string) (string, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(clean); err == nil {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("invalid base64")
}

func buildTag(name string, seq int) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") {
			b.WriteRune('_')
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return fmt.Sprintf("node_%d", seq)
	}
	if res[0] >= '0' && res[0] <= '9' {
		res = "n_" + res
	}
	return fmt.Sprintf("%s_%d", res, seq)
}

func strVal(v any, def string) string {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return def
}

func intVal(v any, def int) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		if n, err := strconv.Atoi(x); err == nil {
			return n
		}
	}
	return def
}

func nestedStr(m map[string]any, k1, k2 string) string {
	if sub, ok := m[k1].(map[string]any); ok {
		return strVal(sub[k2], "")
	}
	return ""
}

func boolVal(v any) bool {
	b, _ := v.(bool)
	return b
}

func nestedBool(m map[string]any, k1, k2 string) bool {
	if sub, ok := m[k1].(map[string]any); ok {
		return boolVal(sub[k2])
	}
	return false
}

func applySingboxTransport(ob map[string]any, q url.Values) {
	tr, ok := ob["transport"].(map[string]any)
	if !ok {
		return
	}
	tt := strings.ToLower(strVal(tr["type"], ""))
	if tt == "" {
		return
	}
	q.Set("type", tt)
	if p := strVal(tr["path"], ""); p != "" {
		q.Set("path", p)
	}
	if svc := strVal(tr["service_name"], ""); svc != "" {
		q.Set("serviceName", svc)
	}
	if hdrs, ok := tr["headers"].(map[string]any); ok {
		if h := strVal(hdrs["Host"], ""); h != "" {
			q.Set("host", h)
		}
	}
}

func defaultStr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func mapBoolTLS(s string) string {
	if s == "true" {
		return "tls"
	}
	return ""
}

func splitHostPortFlexible(hp string) (string, string, error) {
	hp = strings.TrimSpace(hp)
	if h, p, err := net.SplitHostPort(hp); err == nil {
		return strings.Trim(h, "[]"), p, nil
	}
	if colon := strings.LastIndex(hp, ":"); colon > 0 {
		return strings.Trim(hp[:colon], "[]"), hp[colon+1:], nil
	}
	return "", "", fmt.Errorf("invalid host:port")
}

func normalizeShadowrocketVLESS(uuid, host, port string, origQ url.Values, name string) string {
	q := url.Values{}
	q.Set("encryption", "none")
	q.Set("type", "tcp")
	if origQ.Get("pbk") != "" {
		q.Set("security", "reality")
		q.Set("pbk", origQ.Get("pbk"))
		if origQ.Get("sid") != "" {
			q.Set("sid", origQ.Get("sid"))
		}
	} else if origQ.Get("tls") == "1" {
		q.Set("security", "tls")
	}
	sni := origQ.Get("peer")
	if sni == "" {
		sni = origQ.Get("sni")
	}
	if sni != "" {
		q.Set("sni", sni)
	}
	if origQ.Get("xtls") == "2" {
		q.Set("flow", "xtls-rprx-vision")
	} else if origQ.Get("flow") != "" {
		q.Set("flow", origQ.Get("flow"))
	}
	if origQ.Get("fp") != "" {
		q.Set("fp", origQ.Get("fp"))
	}
	hostBracketed := host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		hostBracketed = "[" + host + "]"
	}
	frag := ""
	if name != "" {
		frag = "#" + url.PathEscape(name)
	}
	return fmt.Sprintf("vless://%s@%s:%s?%s%s", uuid, hostBracketed, port, q.Encode(), frag)
}

func normalizeShadowrocketQueryURI(u *url.URL, scheme, host string, port int, name string) string {
	origQ := u.Query()
	obfs := strings.ToLower(origQ.Get("obfs"))
	isSRObfs := scheme != "hysteria2" && (obfs == "grpc" || obfs == "websocket" || obfs == "ws")
	hasSRParams := origQ.Get("peer") != "" || isSRObfs || origQ.Get("obfsParam") != "" || origQ.Get("tfo") != ""
	if !hasSRParams {
		return u.String()
	}

	q := url.Values{}
	for k, vals := range origQ {
		switch k {
		case "peer", "obfsParam", "tfo", "remarks":
			continue
		case "obfs", "path":
			if isSRObfs {
				continue
			}
			for _, v := range vals {
				q.Add(k, v)
			}
		default:
			for _, v := range vals {
				q.Add(k, v)
			}
		}
	}

	sni := origQ.Get("sni")
	if sni == "" {
		sni = origQ.Get("peer")
	}
	if sni != "" {
		q.Set("sni", sni)
	}

	if isSRObfs {
		switch obfs {
		case "grpc":
			q.Set("type", "grpc")
			if svc := origQ.Get("path"); svc != "" {
				q.Set("serviceName", svc)
			}
			if auth := origQ.Get("obfsParam"); auth != "" {
				q.Set("authority", auth)
			}
		case "websocket", "ws":
			q.Set("type", "ws")
			if p := origQ.Get("path"); p != "" {
				q.Set("path", p)
			}
			if h := origQ.Get("obfsParam"); h != "" {
				q.Set("host", h)
			}
		}
	}

	hostBracketed := host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		hostBracketed = "[" + host + "]"
	}
	userInfo := ""
	if u.User != nil {
		userInfo = u.User.String() + "@"
	}
	frag := ""
	if name != "" {
		frag = "#" + url.PathEscape(name)
	}
	qStr := q.Encode()
	if qStr != "" {
		return fmt.Sprintf("%s://%s%s:%d?%s%s", scheme, userInfo, hostBracketed, port, qStr, frag)
	}
	return fmt.Sprintf("%s://%s%s:%d%s", scheme, userInfo, hostBracketed, port, frag)
}
