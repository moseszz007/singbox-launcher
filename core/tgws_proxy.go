package core

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"singbox-launcher/core/build"
	"singbox-launcher/internal/constants"
	"singbox-launcher/internal/debuglog"
	"singbox-launcher/internal/locale"
	"singbox-launcher/internal/platform"
)

// Embedded Telegram WS Proxy (tg-ws-proxy-rs) support.
//
// The proxy binary is downloaded on demand into <Data>/bin and runs only while
// the local classic sing-box core is running with TUN enabled. The config
// injection lives in core/build/tgws.go; this file manages the binary and the
// process lifecycle.

const (
	tgWsProxyVersion = "v2.9.1"
	tgWsProxyRepo    = "valnesfjord/tg-ws-proxy-rs"
)

var (
	tgWsDownloadMu sync.Mutex
	tgWsRunner     tgWsProcess
)

// tgWsProcess is the running tg-ws-proxy-rs child process.
type tgWsProcess struct {
	mu  sync.Mutex
	cmd *exec.Cmd
	log *os.File
}

func (p *tgWsProcess) isRunning() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cmd != nil
}

func (p *tgWsProcess) start(bin, logPath string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd != nil {
		return nil
	}
	args := []string{
		"--socks-enabled",
		"--socks-host", "127.0.0.1",
		"--socks-port", fmt.Sprint(build.TgWsSocksPort),
		"--host", "127.0.0.1",
		"--port", fmt.Sprint(build.TgWsMTPort),
		"--outbound-proxy", fmt.Sprintf("socks5h://%s:%s@127.0.0.1:%d", build.TgWsOutUser, build.TgWsOutPass, build.TgWsOutSocksPort),
		"--default-domains",
		"--cf-balance",
		"--quiet",
	}
	cmd := exec.Command(bin, args...)
	platform.PrepareCommand(cmd)
	if dir := filepath.Dir(logPath); dir != "" {
		_ = os.MkdirAll(dir, platform.DefaultDirMode)
	}
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open tg-ws-proxy log: %w", err)
	}
	cmd.Stdout = lf
	cmd.Stderr = lf
	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		return fmt.Errorf("start tg-ws-proxy: %w", err)
	}
	p.cmd, p.log = cmd, lf
	debuglog.InfoLog("tg-ws-proxy: started PID=%d socks=127.0.0.1:%d outbound=socks5h://127.0.0.1:%d",
		cmd.Process.Pid, build.TgWsSocksPort, build.TgWsOutSocksPort)
	go func(c *exec.Cmd, f *os.File) {
		waitErr := c.Wait()
		p.mu.Lock()
		if p.cmd == c {
			p.cmd = nil
			if p.log == f {
				p.log = nil
			}
		}
		p.mu.Unlock()
		_ = f.Close()
		if waitErr != nil {
			debuglog.WarnLog("tg-ws-proxy: exited: %v", waitErr)
		} else {
			debuglog.InfoLog("tg-ws-proxy: exited")
		}
	}(cmd, lf)
	return nil
}

func (p *tgWsProcess) stop() {
	p.mu.Lock()
	cmd := p.cmd
	p.cmd = nil
	p.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		debuglog.InfoLog("tg-ws-proxy: stopped")
	}
}

// tgWsAsset returns the release asset name and the executable name inside it
// for the current platform.
func tgWsAsset(goos, goarch string) (asset string, exe string, ok bool) {
	switch goos + "/" + goarch {
	case "windows/amd64":
		return "tg-ws-proxy-x86_64-win7-windows-msvc.zip", "tg-ws-proxy.exe", true
	case "windows/386":
		return "tg-ws-proxy-i686-win7-windows-msvc.zip", "tg-ws-proxy.exe", true
	case "darwin/amd64":
		return "tg-ws-proxy-x86_64-apple-darwin.tar.gz", "tg-ws-proxy", true
	case "darwin/arm64":
		return "tg-ws-proxy-aarch64-apple-darwin.tar.gz", "tg-ws-proxy", true
	case "linux/amd64":
		return "tg-ws-proxy-x86_64-unknown-linux-musl.tar.gz", "tg-ws-proxy", true
	case "linux/arm64":
		return "tg-ws-proxy-aarch64-unknown-linux-musl.tar.gz", "tg-ws-proxy", true
	case "linux/arm":
		return "tg-ws-proxy-armv7-unknown-linux-musleabi.tar.gz", "tg-ws-proxy", true
	}
	return "", "", false
}

func tgWsPlatformSupported() bool {
	_, _, ok := tgWsAsset(runtime.GOOS, runtime.GOARCH)
	return ok
}

func (ac *AppController) tgWsBinaryPath() string {
	return filepath.Join(ac.FileService.Layout.Data.Bin(), "tg-ws-proxy"+map[bool]string{true: ".exe", false: ""}[runtime.GOOS == "windows"])
}

func (ac *AppController) tgWsLogPath() string {
	if ac.FileService.ChildLogPath != "" {
		return filepath.Join(filepath.Dir(ac.FileService.ChildLogPath), "tg-ws-proxy.log")
	}
	return filepath.Join(ac.FileService.Layout.Data.Bin(), "tg-ws-proxy.log")
}

// EnsureTgWsBinary downloads tg-ws-proxy-rs into <Data>/bin when missing.
func (ac *AppController) EnsureTgWsBinary() error {
	if ac == nil || ac.FileService == nil {
		return errors.New("tg-ws-proxy: file service is not ready")
	}
	return ac.ensureTgWsBinary(context.Background())
}

func (ac *AppController) ensureTgWsBinary(ctx context.Context) error {
	if ac == nil || ac.FileService == nil {
		return errors.New("tg-ws-proxy: file service is not ready")
	}
	asset, exe, ok := tgWsAsset(runtime.GOOS, runtime.GOARCH)
	if !ok {
		return fmt.Errorf("tg-ws-proxy: no prebuilt binary for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	target := ac.tgWsBinaryPath()
	if st, err := os.Stat(target); err == nil && !st.IsDir() && st.Size() > 0 {
		return nil
	}
	tgWsDownloadMu.Lock()
	defer tgWsDownloadMu.Unlock()
	if st, err := os.Stat(target); err == nil && !st.IsDir() && st.Size() > 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(target), platform.DefaultDirMode); err != nil {
		return fmt.Errorf("tg-ws-proxy: create bin dir: %w", err)
	}
	base := fmt.Sprintf("https://github.com/%s/releases/download/%s/", tgWsProxyRepo, tgWsProxyVersion)
	debuglog.InfoLog("tg-ws-proxy: downloading %s", asset)

	tmpArchive := filepath.Join(os.TempDir(), fmt.Sprintf("tg-ws-proxy-%d%s", time.Now().UnixNano(), filepath.Ext(asset)))
	archiveURL := base + asset
	if err := tgWsDownloadWithMirrors(ctx, archiveURL, tmpArchive); err != nil {
		return fmt.Errorf("tg-ws-proxy: download %s: %w", asset, err)
	}
	defer func() { _ = os.Remove(tmpArchive) }()

	sumsPath := filepath.Join(os.TempDir(), fmt.Sprintf("tg-ws-proxy-sums-%d.txt", time.Now().UnixNano()))
	if err := tgWsDownloadWithMirrors(ctx, base+"SHA256SUMS", sumsPath); err != nil {
		debuglog.WarnLog("tg-ws-proxy: SHA256SUMS not available: %v", err)
	} else {
		defer func() { _ = os.Remove(sumsPath) }()
		if want, ok := tgWsReadSum(sumsPath, asset); ok {
			got, err := tgWsFileSHA256(tmpArchive)
			if err != nil {
				return fmt.Errorf("tg-ws-proxy: hash %s: %w", asset, err)
			}
			if !strings.EqualFold(got, want) {
				return fmt.Errorf("tg-ws-proxy: checksum mismatch for %s", asset)
			}
		}
	}

	tmpOut := target + ".download"
	_ = os.Remove(tmpOut)
	if err := tgWsExtract(tmpArchive, exe, tmpOut); err != nil {
		return fmt.Errorf("tg-ws-proxy: extract: %w", err)
	}
	if err := os.Rename(tmpOut, target); err != nil {
		_ = os.Remove(tmpOut)
		return fmt.Errorf("tg-ws-proxy: install binary: %w", err)
	}
	_ = os.Chmod(target, 0o755)
	debuglog.InfoLog("tg-ws-proxy: installed %s", target)
	return nil
}

func tgWsDownloadWithMirrors(ctx context.Context, url, dst string) error {
	urls := []string{url}
	for _, m := range constants.GitHubDownloadMirrors {
		urls = append(urls, m+url)
	}
	var lastErr error
	for _, u := range urls {
		if err := tgWsDownloadFile(ctx, u, dst); err == nil {
			return nil
		} else {
			lastErr = err
			debuglog.WarnLog("tg-ws-proxy: download failed from %s: %v", u, err)
		}
	}
	return lastErr
}

func tgWsDownloadFile(ctx context.Context, url, dst string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "singbox-launcher")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		_ = f.Close()
		_ = os.Remove(dst)
		return err
	}
	return f.Close()
}

func tgWsReadSum(path, asset string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[len(fields)-1], "*")
		if filepath.Base(name) == asset || name == asset {
			return fields[0], true
		}
	}
	return "", false
}

func tgWsFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func tgWsExtract(archive, exe, dst string) error {
	if strings.HasSuffix(strings.ToLower(archive), ".zip") {
		zr, err := zip.OpenReader(archive)
		if err != nil {
			return err
		}
		defer func() { _ = zr.Close() }()
		for _, f := range zr.File {
			if f.FileInfo().IsDir() || !strings.EqualFold(filepath.Base(f.Name), exe) {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
			if err != nil {
				_ = rc.Close()
				return err
			}
			_, copyErr := io.Copy(out, rc)
			_ = rc.Close()
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			return nil
		}
		return fmt.Errorf("%s not found in archive", exe)
	}
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg || !strings.EqualFold(filepath.Base(hdr.Name), exe) {
			continue
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, tr)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		return nil
	}
	return fmt.Errorf("%s not found in archive", exe)
}

// tgWsApplyConfig injects the Telegram WS proxy into a built config when the
// feature is enabled, the classic backend is active, the platform is supported
// and the proxy binary is already installed. It never fails the build: on any
// error the original config is returned.
func (ac *AppController) tgWsApplyConfig(configJSON []byte, binDir string) []byte {
	if ac == nil || ac.FileService == nil {
		return configJSON
	}
	st := locale.LoadSettings(binDir)
	if !st.TelegramWSProxyEnabled || ac.BackendMode() != BackendClassic || !tgWsPlatformSupported() {
		return configJSON
	}
	if _, err := os.Stat(ac.tgWsBinaryPath()); err != nil {
		return configJSON
	}
	out, err := build.ApplyTgWsConfig(configJSON, build.TgWsOptions{Only: st.TelegramWSOnly})
	if err != nil {
		debuglog.WarnLog("tg-ws-proxy: config injection failed, using original config: %v", err)
		return configJSON
	}
	return out
}

// prepareTgWsBeforeRebuild downloads the proxy binary (when enabled) so the
// rebuild that follows can inject the config with the binary in place.
func (svc *ProcessService) prepareTgWsBeforeRebuild() {
	ac := svc.ac
	if ac == nil || ac.FileService == nil || ac.BackendMode() != BackendClassic {
		return
	}
	st := locale.LoadSettings(ac.FileService.Layout.Data.Bin())
	if !st.TelegramWSProxyEnabled || !tgWsPlatformSupported() {
		return
	}
	if err := ac.ensureTgWsBinary(context.Background()); err != nil {
		debuglog.WarnLog("tg-ws-proxy: binary not ready, Telegram WS proxy disabled: %v", err)
	}
	// The toggle does not change state.json, so make sure the next rebuild
	// injects (or removes) the proxy rules according to settings and binary
	// availability.
	if ac.StateService != nil {
		ac.StateService.MarkConfigStale()
	}
}

// startTgWs starts the proxy process when the feature is enabled and the
// config actually contains the injected outbound (so non-TUN configs leave the
// proxy stopped).
func (svc *ProcessService) startTgWs() {
	ac := svc.ac
	if ac == nil || ac.FileService == nil || ac.BackendMode() != BackendClassic {
		return
	}
	st := locale.LoadSettings(ac.FileService.Layout.Data.Bin())
	if !st.TelegramWSProxyEnabled || !tgWsPlatformSupported() {
		tgWsRunner.stop()
		return
	}
	bin := ac.tgWsBinaryPath()
	if _, err := os.Stat(bin); err != nil {
		debuglog.WarnLog("tg-ws-proxy: binary missing, not starting: %v", err)
		return
	}
	// Only run the proxy when the built config actually routes Telegram to it
	// (the injection is skipped when there is no tun-in inbound, e.g. in
	// proxy-only mode).
	if cfg, err := os.ReadFile(ac.FileService.ConfigPath); err != nil || !strings.Contains(string(cfg), `"`+build.TgWsOutboundTag+`"`) {
		tgWsRunner.stop()
		return
	}
	if err := tgWsRunner.start(bin, ac.tgWsLogPath()); err != nil {
		debuglog.WarnLog("tg-ws-proxy: %v", err)
	}
}

func (svc *ProcessService) stopTgWs() {
	tgWsRunner.stop()
}
