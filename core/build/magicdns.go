package build

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/muhammadmuzzammil1998/jsonc"
)

// MagicDNS: resolves a fixed list of service domains through a user-editable
// DNS server (default https://dns.magicdns.ru/dns-query). The list ships with
// the launcher; only the server URL is configurable in the UI.

//go:embed assets/magicdns_domains.txt
var magicDNSDomainsRaw string

const (
	MagicDNSTag        = "magicdns"
	DefaultMagicDNSURL = "https://dns.magicdns.ru/dns-query"
)

var magicDNSDomains = parseMagicDNSDomains(magicDNSDomainsRaw)

func parseMagicDNSDomains(raw string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 400)
	for _, line := range strings.Split(raw, "\n") {
		d := strings.ToLower(strings.TrimSpace(line))
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

// MagicDNSDomains returns the shipped domain list.
func MagicDNSDomains() []string {
	out := make([]string, len(magicDNSDomains))
	copy(out, magicDNSDomains)
	return out
}

// MagicDNSServerForURL builds a sing-box DNS server object for rawURL.
// Supported schemes: https (default, DoH), tls (DoT), quic (DoQ), udp, tcp.
func MagicDNSServerForURL(rawURL string) (map[string]any, error) {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		raw = DefaultMagicDNSURL
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("magicdns: invalid DNS URL %q", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	port := 0
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("magicdns: invalid port in %q", rawURL)
		}
	}
	server := map[string]any{"tag": MagicDNSTag, "server": host}
	tls := map[string]any{"enabled": true, "server_name": host}
	switch scheme {
	case "https":
		if port == 0 {
			port = 443
		}
		path := u.Path
		if path == "" {
			path = "/dns-query"
		}
		server["type"] = "https"
		server["server_port"] = port
		server["path"] = path
		server["tls"] = tls
	case "tls":
		if port == 0 {
			port = 853
		}
		server["type"] = "tls"
		server["server_port"] = port
		server["tls"] = tls
	case "quic":
		if port == 0 {
			port = 853
		}
		server["type"] = "quic"
		server["server_port"] = port
		server["tls"] = tls
	case "udp", "tcp":
		if port == 0 {
			port = 53
		}
		server["type"] = scheme
		server["server_port"] = port
	default:
		return nil, fmt.Errorf("magicdns: unsupported scheme %q (use https, tls, quic, udp or tcp)", scheme)
	}
	return server, nil
}

// magicDNSApplyConfigInto injects (or replaces) the magicdns DNS server and
// the domain_suffix rule for the shipped domain list. The dns section is
// reformatted with the same section formatter as the rest of the config so
// existing string-based checks and byte layout stay consistent.
func magicDNSApplyConfigInto(configJSON []byte, rawURL string) ([]byte, error) {
	server, err := MagicDNSServerForURL(rawURL)
	if err != nil {
		server, err = MagicDNSServerForURL(DefaultMagicDNSURL)
		if err != nil {
			return configJSON, err
		}
	}

	clean := jsonc.ToJSON(configJSON)
	var top map[string]json.RawMessage
	if err := json.Unmarshal(clean, &top); err != nil {
		return configJSON, fmt.Errorf("magicdns: parse config: %w", err)
	}
	// direct-out check from the outbounds section (raw, without re-marshaling it).
	var outbounds []struct {
		Tag string `json:"tag"`
	}
	if raw, ok := top["outbounds"]; ok {
		_ = json.Unmarshal(raw, &outbounds)
	}
	for _, o := range outbounds {
		if o.Tag == "direct-out" {
			server["detour"] = "direct-out"
			break
		}
	}

	dns := map[string]json.RawMessage{}
	if raw, ok := top["dns"]; ok && len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &dns); err != nil {
			return configJSON, fmt.Errorf("magicdns: parse dns section: %w", err)
		}
	}

	// Filter existing servers by tag.
	var oldServers []json.RawMessage
	if raw, ok := dns["servers"]; ok {
		_ = json.Unmarshal(raw, &oldServers)
	}
	servers := make([]json.RawMessage, 0, len(oldServers)+1)
	for _, item := range oldServers {
		var s struct {
			Tag string `json:"tag"`
		}
		if json.Unmarshal(item, &s) == nil && s.Tag == MagicDNSTag {
			continue
		}
		servers = append(servers, item)
	}
	serverRaw, err := json.Marshal(server)
	if err != nil {
		return configJSON, fmt.Errorf("magicdns: marshal server: %w", err)
	}
	servers = append(servers, serverRaw)
	serversJSON, err := json.Marshal(servers)
	if err != nil {
		return configJSON, fmt.Errorf("magicdns: marshal servers: %w", err)
	}
	dns["servers"] = serversJSON

	// Filter existing rules by server tag and prepend the magicdns rule.
	var oldRules []json.RawMessage
	if raw, ok := dns["rules"]; ok {
		_ = json.Unmarshal(raw, &oldRules)
	}
	rules := make([]json.RawMessage, 0, len(oldRules)+1)
	domains := make([]any, len(magicDNSDomains))
	for i, d := range magicDNSDomains {
		domains[i] = d
	}
	ruleRaw, err := json.Marshal(map[string]any{
		"domain_suffix": domains,
		"server":        MagicDNSTag,
	})
	if err != nil {
		return configJSON, fmt.Errorf("magicdns: marshal rule: %w", err)
	}
	rules = append(rules, ruleRaw)
	for _, item := range oldRules {
		var r struct {
			Server string `json:"server"`
		}
		if json.Unmarshal(item, &r) == nil && r.Server == MagicDNSTag {
			continue
		}
		rules = append(rules, item)
	}
	rulesJSON, err := json.Marshal(rules)
	if err != nil {
		return configJSON, fmt.Errorf("magicdns: marshal rules: %w", err)
	}
	dns["rules"] = rulesJSON

	dnsJSON, err := json.Marshal(dns)
	if err != nil {
		return configJSON, fmt.Errorf("magicdns: marshal dns section: %w", err)
	}
	start, end, ok := findTopLevelSectionJSONC(configJSON, "dns")
	if !ok {
		return configJSON, fmt.Errorf("magicdns: no dns section in config")
	}
	formatted, err := FormatSectionJSON(dnsJSON, 2)
	if err != nil {
		return configJSON, fmt.Errorf("magicdns: format dns section: %w", err)
	}
	out := make([]byte, 0, len(configJSON)-(end-start)+len(formatted))
	out = append(out, configJSON[:start]...)
	out = append(out, formatted...)
	out = append(out, configJSON[end:]...)
	return out, nil
}

// findTopLevelSectionJSONC finds the byte range of the value of a top-level
// key in a JSONC config (comments // and /* */ are allowed anywhere outside
// strings). It lets the MagicDNS post-step replace only the dns section while
// keeping the rest of the config (including comments and formatting) intact.
func findTopLevelSectionJSONC(data []byte, key string) (start, end int, ok bool) {
	i := skipJSONC(data, 0)
	if i >= len(data) || data[i] != '{' {
		return 0, 0, false
	}
	i++
	for {
		i = skipJSONC(data, i)
		if i >= len(data) || data[i] == '}' {
			return 0, 0, false
		}
		if data[i] != '"' {
			return 0, 0, false
		}
		keyEnd, okStr := scanJSONCString(data, i)
		if !okStr {
			return 0, 0, false
		}
		rawKey := string(data[i+1 : keyEnd-1])
		i = skipJSONC(data, keyEnd)
		if i >= len(data) || data[i] != ':' {
			return 0, 0, false
		}
		i = skipJSONC(data, i+1)
		valStart := i
		valEnd := i
		if i < len(data) && (data[i] == '{' || data[i] == '[') {
			depth := 0
			for i < len(data) {
				i = skipJSONC(data, i)
				if i >= len(data) {
					break
				}
				c := data[i]
				if c == '"' {
					e, okStr := scanJSONCString(data, i)
					if !okStr {
						return 0, 0, false
					}
					i = e
					continue
				}
				if c == '{' || c == '[' {
					depth++
					i++
					continue
				}
				if c == '}' || c == ']' {
					depth--
					i++
					if depth == 0 {
						break
					}
					continue
				}
				i++
			}
			valEnd = i
		} else {
			for i < len(data) {
				i = skipJSONC(data, i)
				if i >= len(data) {
					break
				}
				c := data[i]
				if c == '"' {
					e, okStr := scanJSONCString(data, i)
					if !okStr {
						return 0, 0, false
					}
					i = e
					continue
				}
				if c == ',' || c == '}' {
					break
				}
				i++
			}
			valEnd = i
		}
		for valEnd > valStart && isJSONSpace(data[valEnd-1]) {
			valEnd--
		}
		if rawKey == key {
			return valStart, valEnd, true
		}
		i = skipJSONC(data, i)
		if i < len(data) && data[i] == ',' {
			i++
			continue
		}
	}
}

func isJSONSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

// skipJSONC skips whitespace, // line comments and /* */ block comments.
func skipJSONC(data []byte, i int) int {
	for i < len(data) {
		c := data[i]
		if isJSONSpace(c) {
			i++
			continue
		}
		if c == '/' && i+1 < len(data) {
			if data[i+1] == '/' {
				i += 2
				for i < len(data) && data[i] != '\n' {
					i++
				}
				continue
			}
			if data[i+1] == '*' {
				i += 2
				for i+1 < len(data) && !(data[i] == '*' && data[i+1] == '/') {
					i++
				}
				if i+1 < len(data) {
					i += 2
				}
				continue
			}
		}
		break
	}
	return i
}

// scanJSONCString scans a JSON string starting at data[i] == '"' and returns
// the index right after its closing quote.
func scanJSONCString(data []byte, i int) (end int, ok bool) {
	i++
	for i < len(data) {
		switch data[i] {
		case '\\':
			i += 2
			continue
		case '"':
			return i + 1, true
		}
		i++
	}
	return len(data), false
}

// MagicDNSApplyConfig is the exported test/helper entry point.
func MagicDNSApplyConfig(configJSON []byte, rawURL string) ([]byte, error) {
	return magicDNSApplyConfigInto(configJSON, rawURL)
}
