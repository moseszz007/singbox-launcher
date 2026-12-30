package build

import (
	"encoding/json"
	"fmt"
)

// Telegram WS Proxy (tg-ws-proxy-rs) transparent mode.
//
// Mirrors the Android Kordon integration (TgWsProxy.kt):
//   - loopback SOCKS inbound "tgws-out" for the proxy's own WSS connections;
//   - local SOCKS outbound "tg-ws-proxy" pointing to the proxy's Telegram-only listener;
//   - a rule that sends the proxy's own traffic to the original route.final;
//   - a rule that sends Telegram TCP traffic from tun-in to "tg-ws-proxy";
//   - in WS-only mode route.final becomes "direct-out".
const (
	TgWsOutboundTag  = "tg-ws-proxy"
	TgWsInboundTag   = "tgws-out"
	TgWsTunInbound   = "tun-in"
	TgWsDirectTag    = "direct-out"
	TgWsSocksPort    = 18808
	TgWsOutSocksPort = 18809
	TgWsMTPort       = 18443
	TgWsOutUser      = "tgws"
	TgWsOutPass      = "tgws-local-7f3a9c2e5b1d"
)

// TgWsTelegramCIDRs - published Telegram ranges / DC map, same as in
// valnesfjord/tg-ws-proxy-rs src/inbound/socks.rs and Android TgWsProxy.kt.
var TgWsTelegramCIDRs = []string{
	"91.108.56.0/22",
	"91.108.4.0/22",
	"91.108.8.0/22",
	"91.108.16.0/22",
	"91.108.12.0/22",
	"149.154.160.0/20",
	"91.105.192.0/23",
	"91.108.20.0/22",
	"185.76.151.0/24",
	"95.161.76.100/32",
	"2001:b28:f23d::/48",
	"2001:b28:f23f::/48",
	"2001:67c:4e8::/48",
	"2001:b28:f23c::/48",
	"2a0a:f280::/32",
}

// TgWsOptions controls ApplyTgWsConfig.
type TgWsOptions struct {
	// Only makes route.final = direct-out (Telegram WS only mode).
	Only bool
}

func tgwsSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func tgwsMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

// ApplyTgWsConfig injects the Telegram WS proxy inbound/outbound/rules into a
// built sing-box config. It is a no-op when the config has no tun-in inbound
// (the transparent mode only works in TUN mode). On any parse error the
// original config is returned together with the error.
func ApplyTgWsConfig(configJSON []byte, opt TgWsOptions) ([]byte, error) {
	var root map[string]any
	if err := json.Unmarshal(configJSON, &root); err != nil {
		return configJSON, fmt.Errorf("tgws: parse config: %w", err)
	}

	inbounds := tgwsSlice(root["inbounds"])
	hasTun := false
	for _, item := range inbounds {
		if inb := tgwsMap(item); inb != nil && inb["tag"] == TgWsTunInbound {
			hasTun = true
			break
		}
	}
	if !hasTun {
		return configJSON, nil
	}

	// Drop a previous copy of the injected entries (idempotence).
	keptInbounds := make([]any, 0, len(inbounds)+1)
	for _, item := range inbounds {
		inb := tgwsMap(item)
		if inb != nil && inb["tag"] == TgWsInboundTag {
			continue
		}
		keptInbounds = append(keptInbounds, item)
	}

	outbounds := tgwsSlice(root["outbounds"])
	keptOutbounds := make([]any, 0, len(outbounds)+1)
	hasDirect := false
	for _, item := range outbounds {
		out := tgwsMap(item)
		if out != nil && out["tag"] == TgWsOutboundTag {
			continue
		}
		if out != nil && out["tag"] == TgWsDirectTag {
			hasDirect = true
		}
		keptOutbounds = append(keptOutbounds, item)
	}

	inbound := map[string]any{
		"type":        "socks",
		"tag":         TgWsInboundTag,
		"listen":      "127.0.0.1",
		"listen_port": float64(TgWsOutSocksPort),
		"users": []any{
			map[string]any{"username": TgWsOutUser, "password": TgWsOutPass},
		},
	}
	outbound := map[string]any{
		"type":        "socks",
		"tag":         TgWsOutboundTag,
		"server":      "127.0.0.1",
		"server_port": float64(TgWsSocksPort),
		"version":     "5",
	}
	root["inbounds"] = append(keptInbounds, inbound)
	root["outbounds"] = append(keptOutbounds, outbound)

	route := tgwsMap(root["route"])
	if route == nil {
		route = map[string]any{}
	}
	originalFinal, _ := route["final"].(string)
	oldRules := tgwsSlice(route["rules"])
	rules := make([]any, 0, len(oldRules)+2)

	// The proxy's own outbound traffic uses the originally selected direction,
	// even in WS-only mode where the rest of traffic is direct.
	if originalFinal != "" {
		rules = append(rules, map[string]any{
			"inbound":  []any{TgWsInboundTag},
			"outbound": originalFinal,
		})
	}

	cidrs := make([]any, len(TgWsTelegramCIDRs))
	for i, c := range TgWsTelegramCIDRs {
		cidrs[i] = c
	}
	rules = append(rules, map[string]any{
		"inbound":  []any{TgWsTunInbound},
		"network":  "tcp",
		"ip_cidr":  cidrs,
		"outbound": TgWsOutboundTag,
	})

	for _, item := range oldRules {
		r := tgwsMap(item)
		if r == nil {
			rules = append(rules, item)
			continue
		}
		if r["outbound"] == TgWsOutboundTag {
			continue
		}
		if ins := tgwsSlice(r["inbound"]); len(ins) > 0 && ins[0] == TgWsInboundTag {
			continue
		}
		rules = append(rules, item)
	}
	route["rules"] = rules

	if opt.Only && hasDirect {
		route["final"] = TgWsDirectTag
	}
	root["route"] = route

	out, err := json.Marshal(root)
	if err != nil {
		return configJSON, fmt.Errorf("tgws: marshal config: %w", err)
	}
	return out, nil
}
