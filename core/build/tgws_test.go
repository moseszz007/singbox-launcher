package build

import (
	"encoding/json"
	"testing"
)

func tgwsTestConfig(t *testing.T) []byte {
	t.Helper()
	cfg := map[string]any{
		"inbounds": []any{
			map[string]any{"type": "tun", "tag": "tun-in", "auto_route": true},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct-out"},
			map[string]any{"type": "block", "tag": "block-out"},
			map[string]any{"type": "selector", "tag": "vpn-1"},
		},
		"route": map[string]any{
			"final": "vpn-1",
			"rules": []any{
				map[string]any{"domain_suffix": []any{"example.com"}, "outbound": "vpn-1"},
			},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal test config: %v", err)
	}
	return raw
}

func tgwsDecode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	return root
}

func tgwsFindByTag(t *testing.T, items []any, tag string) map[string]any {
	t.Helper()
	for _, item := range items {
		m, _ := item.(map[string]any)
		if m != nil && m["tag"] == tag {
			return m
		}
	}
	return nil
}

func TestApplyTgWsConfigInjectsAndOrdersRules(t *testing.T) {
	out, err := ApplyTgWsConfig(tgwsTestConfig(t), TgWsOptions{})
	if err != nil {
		t.Fatalf("ApplyTgWsConfig: %v", err)
	}
	root := tgwsDecode(t, out)

	inbounds, _ := root["inbounds"].([]any)
	inb := tgwsFindByTag(t, inbounds, TgWsInboundTag)
	if inb == nil {
		t.Fatalf("inbound %s missing", TgWsInboundTag)
	}
	if inb["type"] != "socks" || inb["listen"] != "127.0.0.1" || inb["listen_port"] != float64(TgWsOutSocksPort) {
		t.Fatalf("unexpected inbound: %#v", inb)
	}

	outbounds, _ := root["outbounds"].([]any)
	outb := tgwsFindByTag(t, outbounds, TgWsOutboundTag)
	if outb == nil {
		t.Fatalf("outbound %s missing", TgWsOutboundTag)
	}
	if outb["server"] != "127.0.0.1" || outb["server_port"] != float64(TgWsSocksPort) || outb["version"] != "5" {
		t.Fatalf("unexpected outbound: %#v", outb)
	}

	route, _ := root["route"].(map[string]any)
	if route["final"] != "vpn-1" {
		t.Fatalf("final changed in normal mode: %v", route["final"])
	}
	rules, _ := route["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("want 3 rules, got %d: %#v", len(rules), rules)
	}
	first, _ := rules[0].(map[string]any)
	if first["outbound"] != "vpn-1" {
		t.Fatalf("rule 0 must send tgws-out to original final: %#v", first)
	}
	second, _ := rules[1].(map[string]any)
	if second["outbound"] != TgWsOutboundTag || second["network"] != "tcp" {
		t.Fatalf("rule 1 must send tun-in tcp to %s: %#v", TgWsOutboundTag, second)
	}
	cidrs, _ := second["ip_cidr"].([]any)
	if len(cidrs) != len(TgWsTelegramCIDRs) || cidrs[0] != TgWsTelegramCIDRs[0] {
		t.Fatalf("telegram cidrs mismatch: %#v", cidrs)
	}
	third, _ := rules[2].(map[string]any)
	if third["outbound"] != "vpn-1" {
		t.Fatalf("user rule must be preserved last: %#v", third)
	}
}

func TestApplyTgWsConfigOnlyMode(t *testing.T) {
	out, err := ApplyTgWsConfig(tgwsTestConfig(t), TgWsOptions{Only: true})
	if err != nil {
		t.Fatalf("ApplyTgWsConfig: %v", err)
	}
	root := tgwsDecode(t, out)
	route, _ := root["route"].(map[string]any)
	if route["final"] != TgWsDirectTag {
		t.Fatalf("WS-only final = %v, want %s", route["final"], TgWsDirectTag)
	}
	rules, _ := route["rules"].([]any)
	first, _ := rules[0].(map[string]any)
	if first["outbound"] != "vpn-1" {
		t.Fatalf("proxy own traffic must still use original final: %#v", first)
	}
}

func TestApplyTgWsConfigNoTunIsNoop(t *testing.T) {
	cfg := []byte(`{"inbounds":[{"type":"mixed","tag":"proxy-in"}],"outbounds":[{"type":"direct","tag":"direct-out"}],"route":{"final":"direct-out"}}`)
	out, err := ApplyTgWsConfig(cfg, TgWsOptions{Only: true})
	if err != nil {
		t.Fatalf("ApplyTgWsConfig: %v", err)
	}
	if string(out) != string(cfg) {
		t.Fatalf("config without tun-in must stay byte-identical")
	}
}

func TestApplyTgWsConfigOnlyWithoutDirectKeepsFinal(t *testing.T) {
	cfg := []byte(`{"inbounds":[{"type":"tun","tag":"tun-in"}],"outbounds":[{"type":"selector","tag":"vpn-1"}],"route":{"final":"vpn-1"}}`)
	out, err := ApplyTgWsConfig(cfg, TgWsOptions{Only: true})
	if err != nil {
		t.Fatalf("ApplyTgWsConfig: %v", err)
	}
	root := tgwsDecode(t, out)
	route, _ := root["route"].(map[string]any)
	if route["final"] != "vpn-1" {
		t.Fatalf("without direct-out final must stay vpn-1, got %v", route["final"])
	}
}

func TestApplyTgWsConfigIdempotent(t *testing.T) {
	once, err := ApplyTgWsConfig(tgwsTestConfig(t), TgWsOptions{})
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	twice, err := ApplyTgWsConfig(once, TgWsOptions{})
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	root := tgwsDecode(t, twice)
	if inbounds, _ := root["inbounds"].([]any); len(inbounds) != 2 {
		t.Fatalf("inbounds duplicated: %d", len(inbounds))
	}
	if outbounds, _ := root["outbounds"].([]any); len(outbounds) != 4 {
		t.Fatalf("outbounds duplicated: %d", len(outbounds))
	}
	route, _ := root["route"].(map[string]any)
	if rules, _ := route["rules"].([]any); len(rules) != 3 {
		t.Fatalf("rules duplicated: %d", len(rules))
	}
}
