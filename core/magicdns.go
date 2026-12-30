package core

import (
	"strings"

	"singbox-launcher/core/build"
	"singbox-launcher/internal/locale"
	"singbox-launcher/internal/paths"
)

// DefaultMagicDNSURL is shown in the UI when the setting is empty.
const DefaultMagicDNSURL = build.DefaultMagicDNSURL

// MagicDNSURLFor returns the effective MagicDNS URL for a data directory:
// the stored setting or the default https://dns.magicdns.ru/dns-query.
// Used by every config build path (state rebuild, wizard preview, edit check)
// so all of them produce the same config.
func MagicDNSURLFor(dataDir paths.DataDir) string {
	url := ""
	if dataDir != "" {
		url = strings.TrimSpace(locale.LoadSettings(dataDir.Bin()).MagicDNSURL)
	}
	if url == "" {
		return DefaultMagicDNSURL
	}
	return url
}
