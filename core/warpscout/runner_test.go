package warpscout

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildScanArgs(t *testing.T) {
	o := ScanOptions{Protocol: "awg31", TimeoutSec: 2, Jobs: 10, TunnelPingCount: 10, MasqueSNI: "www.example.com"}.Normalize()
	args := strings.Join(buildScanArgs("acct.json", o), " ")
	for _, want := range []string{"scan", "-a acct.json", "-p awg31", "-no-report", "-tun-ping-count 10", "-stream-json"} {
		if !strings.Contains(args, want) {
			t.Fatalf("scan args %q do not contain %q", args, want)
		}
	}
	masque := ScanOptions{Protocol: "masque-h2", Jobs: 10, MasqueSNI: "www.example.com", MasqueAttempts: 3}.Normalize()
	margs := strings.Join(buildScanArgs("acct.json", masque), " ")
	for _, want := range []string{"-p masque-h2", "-masque-sni www.example.com", "-masque-attempts 3"} {
		if !strings.Contains(margs, want) {
			t.Fatalf("masque args %q do not contain %q", margs, want)
		}
	}
}

func TestBuildURI(t *testing.T) {
	dir := t.TempDir()
	acct := map[string]any{
		"private_key":     "cHJpdmF0ZQ==",
		"peer_public_key": "cHVibGlj",
		"ipv4":            "172.16.0.2",
		"ipv6":            "2606:4700:110:8a36:df92:102a:9602:fa18",
		"masque": map[string]any{
			"private_key":     "bWFzcXVlLXByaXY=",
			"peer_public_key": "-----BEGIN PUBLIC KEY-----\ncGVlcg==\n-----END PUBLIC KEY-----\n",
			"ipv4":            "172.16.0.3",
			"ipv6":            "2606:4700:110::3",
		},
	}
	raw, _ := json.Marshal(acct)
	if err := os.WriteFile(filepath.Join(dir, "warpscout-account.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewManager(dir)
	ep := Endpoint{Endpoint: "162.159.192.1:2408", IP: "162.159.192.1", Port: 2408}

	uri, err := m.BuildURI(ep, "masque-h2", "www.example.com", ScanOptions{}.Normalize())
	if err != nil {
		t.Fatalf("masque BuildURI: %v", err)
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "masque" || u.Fragment != "WarpScout www.example.com" {
		t.Fatalf("unexpected masque URI %q (err=%v)", uri, err)
	}
	if u.Query().Get("vhttp") != "h2" || u.Query().Get("sni") != "www.example.com" || u.Query().Get("publickey") != "cGVlcg==" {
		t.Fatalf("unexpected masque URI query: %s", u.RawQuery)
	}

	wg, err := m.BuildURI(ep, "wg", "", ScanOptions{}.Normalize())
	if err != nil {
		t.Fatalf("wg BuildURI: %v", err)
	}
	wu, err := url.Parse(wg)
	if err != nil || wu.Scheme != "wireguard" || wu.Host != "162.159.192.1:2408" {
		t.Fatalf("unexpected wireguard URI %q (err=%v)", wg, err)
	}
}
