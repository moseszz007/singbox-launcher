package build

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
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
	case "https", "http":
		if scheme == "http" {
			return nil, fmt.Errorf("magicdns: plain http is not supported, use https")
		}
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

func magicDNSHasOutbound(root map[string]any, tag string) bool {
	outbounds, _ := root["outbounds"].([]any)
	for _, item := range outbounds {
		if m, ok := item.(map[string]any); ok && m["tag"] == tag {
			return true
		}
	}
	return false
}

// MagicDNSApplyConfig injects (or replaces) the magicdns DNS server and the
// domain_suffix rule for the shipped domain list. An empty rawURL uses the
// default magicdns URL; an invalid URL falls back to the default and is
// reported in the returned warning.
func MagicDNSApplyConfig(configJSON []byte, rawURL string) ([]byte, error) {
	var root map[string]any
	if err := json.Unmarshal(configJSON, &root); err != nil {
		return configJSON, fmt.Errorf("magicdns: parse config: %w", err)
	}
	server, err := MagicDNSServerForURL(rawURL)
	if err != nil {
		server, err = MagicDNSServerForURL(DefaultMagicDNSURL)
		if err != nil {
			return configJSON, err
		}
	}
	if magicDNSHasOutbound(root, "direct-out") {
		server["detour"] = "direct-out"
	}

	dns, _ := root["dns"].(map[string]any)
	if dns == nil {
		dns = map[string]any{}
	}

	oldServers, _ := dns["servers"].([]any)
	servers := make([]any, 0, len(oldServers)+1)
	for _, item := range oldServers {
		if m, ok := item.(map[string]any); ok && m["tag"] == MagicDNSTag {
			continue
		}
		servers = append(servers, item)
	}
	dns["servers"] = append(servers, server)

	oldRules, _ := dns["rules"].([]any)
	rules := make([]any, 0, len(oldRules)+1)
	domains := make([]any, len(magicDNSDomains))
	for i, d := range magicDNSDomains {
		domains[i] = d
	}
	rules = append(rules, map[string]any{
		"domain_suffix": domains,
		"server":        MagicDNSTag,
	})
	for _, item := range oldRules {
		if m, ok := item.(map[string]any); ok && m["server"] == MagicDNSTag {
			continue
		}
		rules = append(rules, item)
	}
	dns["rules"] = rules
	root["dns"] = dns

	out, err := json.Marshal(root)
	if err != nil {
		return configJSON, fmt.Errorf("magicdns: marshal config: %w", err)
	}
	return out, nil
}
