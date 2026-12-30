package core

import (
	"singbox-launcher/core/build"
	"singbox-launcher/internal/debuglog"
	"singbox-launcher/internal/locale"
)

// DefaultMagicDNSURL is shown in the UI when the setting is empty.
const DefaultMagicDNSURL = build.DefaultMagicDNSURL

// magicDNSApplyConfig injects the magicdns DNS server and the rule for the
// built-in domain list into the built config. The server URL comes from the
// MagicDNS setting (empty = default https://dns.magicdns.ru/dns-query).
func (ac *AppController) magicDNSApplyConfig(configJSON []byte, binDir string) []byte {
	if ac == nil || ac.FileService == nil {
		return configJSON
	}
	st := locale.LoadSettings(binDir)
	out, err := build.MagicDNSApplyConfig(configJSON, st.MagicDNSURL)
	if err != nil {
		debuglog.WarnLog("magicdns: config injection failed, using original config: %v", err)
		return configJSON
	}
	return out
}
