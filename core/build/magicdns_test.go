package build

import (
	"encoding/json"
	"testing"

	"github.com/muhammadmuzzammil1998/jsonc"
)

func magicDNSTestConfig(t *testing.T) []byte {
	t.Helper()
	cfg := map[string]any{
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct-out"},
			map[string]any{"type": "selector", "tag": "vpn-1"},
		},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"type": "udp", "tag": "local_dns_resolver", "server": "8.8.8.8"},
			},
			"rules": []any{
				map[string]any{"domain_suffix": []any{"example.com"}, "server": "local_dns_resolver"},
			},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMagicDNSApplyDefault(t *testing.T) {
	out, err := MagicDNSApplyConfig(magicDNSTestConfig(t), "")
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(magicDNSDomains) != 354 {
		t.Fatalf("domains = %d, want 354", len(magicDNSDomains))
	}
	var root map[string]any
	if err := json.Unmarshal(out, &root); err != nil {
		t.Fatal(err)
	}
	dns := root["dns"].(map[string]any)
	servers := dns["servers"].([]any)
	var srv map[string]any
	for _, s := range servers {
		m := s.(map[string]any)
		if m["tag"] == MagicDNSTag {
			srv = m
		}
	}
	if srv == nil {
		t.Fatal("magicdns server missing")
	}
	if srv["type"] != "https" || srv["server"] != "dns.magicdns.ru" || srv["server_port"] != float64(443) || srv["path"] != "/dns-query" {
		t.Fatalf("unexpected server: %#v", srv)
	}
	if srv["detour"] != "direct-out" {
		t.Fatalf("detour = %v", srv["detour"])
	}
	if tls, _ := srv["tls"].(map[string]any); tls["server_name"] != "dns.magicdns.ru" {
		t.Fatalf("tls = %#v", srv["tls"])
	}
	rules := dns["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(rules))
	}
	first := rules[0].(map[string]any)
	if first["server"] != MagicDNSTag {
		t.Fatalf("first rule = %#v", first)
	}
	suffixes, _ := first["domain_suffix"].([]any)
	if len(suffixes) != 354 {
		t.Fatalf("domain_suffix = %d", len(suffixes))
	}
	foundOpenAI := false
	for _, d := range suffixes {
		if d == "openai.com" {
			foundOpenAI = true
		}
	}
	if !foundOpenAI {
		t.Fatal("openai.com missing from domain_suffix")
	}
}

func TestMagicDNSApplyCustomAndIdempotent(t *testing.T) {
	once, err := MagicDNSApplyConfig(magicDNSTestConfig(t), "tls://dns.example:8853")
	if err != nil {
		t.Fatalf("apply custom: %v", err)
	}
	twice, err := MagicDNSApplyConfig(once, "tls://dns.example:8853")
	if err != nil {
		t.Fatalf("apply twice: %v", err)
	}
	var root map[string]any
	if err := json.Unmarshal(twice, &root); err != nil {
		t.Fatal(err)
	}
	dns := root["dns"].(map[string]any)
	if got := len(dns["servers"].([]any)); got != 2 {
		t.Fatalf("servers = %d, want 2 (old + magicdns)", got)
	}
	if got := len(dns["rules"].([]any)); got != 2 {
		t.Fatalf("rules = %d, want 2 (magicdns + old)", got)
	}
	var srv map[string]any
	for _, s := range dns["servers"].([]any) {
		m := s.(map[string]any)
		if m["tag"] == MagicDNSTag {
			srv = m
		}
	}
	if srv["type"] != "tls" || srv["server_port"] != float64(8853) || srv["server"] != "dns.example" {
		t.Fatalf("custom server: %#v", srv)
	}
}

func TestMagicDNSApplyWithJSONCComments(t *testing.T) {
	cfg := []byte("{\n  // leading comment\n  \"outbounds\": [\n    {\"type\": \"direct\", \"tag\": \"direct-out\"} // inline comment\n  ],\n  \"dns\": {\n    \"servers\": [],\n    \"rules\": []\n  }\n}\n")
	out, err := MagicDNSApplyConfig(cfg, "")
	if err != nil {
		t.Fatalf("apply with comments: %v", err)
	}
	var root map[string]any
	if err := json.Unmarshal(jsonc.ToJSON(out), &root); err != nil {
		t.Fatalf("result is not valid JSONC: %v", err)
	}
	dns := root["dns"].(map[string]any)
	if len(dns["servers"].([]any)) != 1 || len(dns["rules"].([]any)) != 1 {
		t.Fatalf("unexpected dns section: %#v", dns)
	}
}

func TestMagicDNSInvalidFallsBackToDefault(t *testing.T) {
	out, err := MagicDNSApplyConfig(magicDNSTestConfig(t), "ftp://bad.example")
	if err != nil {
		t.Fatalf("apply invalid: %v", err)
	}
	var root map[string]any
	if err := json.Unmarshal(out, &root); err != nil {
		t.Fatal(err)
	}
	dns := root["dns"].(map[string]any)
	for _, s := range dns["servers"].([]any) {
		m := s.(map[string]any)
		if m["tag"] == MagicDNSTag && (m["type"] != "https" || m["server"] != "dns.magicdns.ru") {
			t.Fatalf("invalid URL must fall back to default magicdns: %#v", m)
		}
	}
}
