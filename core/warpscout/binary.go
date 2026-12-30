// Package warpscout wraps the vernette/warpscout CLI scanner: downloads its
// binary, registers a WARP account, runs scans with -stream-json and turns
// working endpoints into masque:// / wireguard:// URIs or WG/AWG INI configs
// for the launcher's server list.
package warpscout

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"singbox-launcher/internal/constants"
	"singbox-launcher/internal/debuglog"
)

const (
	// Version - pinned vernette/warpscout release used by the launcher.
	Version = "0.19.0"

	warpscoutRepo = "vernette/warpscout"
)

var downloadMu sync.Mutex

func assetFor(goos, goarch string) (asset, exe string, ok bool) {
	v := Version
	switch goos + "/" + goarch {
	case "windows/amd64":
		return "warpscout_" + v + "_windows_amd64.zip", "warpscout.exe", true
	case "darwin/amd64":
		return "warpscout_" + v + "_darwin_amd64.tar.gz", "warpscout", true
	case "darwin/arm64":
		return "warpscout_" + v + "_darwin_arm64.tar.gz", "warpscout", true
	case "linux/amd64":
		return "warpscout_" + v + "_linux_amd64.tar.gz", "warpscout", true
	case "linux/arm64":
		return "warpscout_" + v + "_linux_arm64.tar.gz", "warpscout", true
	case "linux/mips":
		return "warpscout_" + v + "_linux_mips.tar.gz", "warpscout", true
	case "linux/mipsle":
		return "warpscout_" + v + "_linux_mipsle.tar.gz", "warpscout", true
	}
	return "", "", false
}

// PlatformSupported reports whether a prebuilt warpscout binary exists for
// the current OS/arch.
func PlatformSupported() bool {
	_, _, ok := assetFor(runtime.GOOS, runtime.GOARCH)
	return ok
}

// BinaryPath returns the path of the warpscout executable in binDir.
func BinaryPath(binDir string) string {
	name := "warpscout"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(binDir, name)
}

// AccountPath returns the path of the WARP account JSON used by warpscout.
func AccountPath(binDir string) string {
	return filepath.Join(binDir, "warpscout-account.json")
}

// EnsureBinary downloads the pinned warpscout binary into binDir when missing.
func EnsureBinary(ctx context.Context, binDir string) (string, error) {
	asset, exe, ok := assetFor(runtime.GOOS, runtime.GOARCH)
	if !ok {
		return "", fmt.Errorf("warpscout: no prebuilt binary for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	target := BinaryPath(binDir)
	if st, err := os.Stat(target); err == nil && !st.IsDir() && st.Size() > 0 {
		return target, nil
	}
	downloadMu.Lock()
	defer downloadMu.Unlock()
	if st, err := os.Stat(target); err == nil && !st.IsDir() && st.Size() > 0 {
		return target, nil
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", fmt.Errorf("warpscout: create bin dir: %w", err)
	}
	base := fmt.Sprintf("https://github.com/%s/releases/download/v%s/", warpscoutRepo, Version)
	url := base + asset
	tmpArchive := filepath.Join(os.TempDir(), fmt.Sprintf("warpscout-%d-%s", time.Now().UnixNano(), asset))
	if err := downloadWithMirrors(ctx, url, tmpArchive); err != nil {
		return "", fmt.Errorf("warpscout: download %s: %w", asset, err)
	}
	defer func() { _ = os.Remove(tmpArchive) }()

	tmpOut := target + ".download"
	_ = os.Remove(tmpOut)
	if err := extract(tmpArchive, exe, tmpOut); err != nil {
		_ = os.Remove(tmpOut)
		return "", fmt.Errorf("warpscout: extract %s: %w", asset, err)
	}
	if err := os.Rename(tmpOut, target); err != nil {
		_ = os.Remove(tmpOut)
		return "", fmt.Errorf("warpscout: install binary: %w", err)
	}
	_ = os.Chmod(target, 0o755)
	debuglog.InfoLog("warpscout: installed %s", target)
	return target, nil
}

func downloadWithMirrors(ctx context.Context, url, dst string) error {
	urls := []string{url}
	for _, m := range constants.GitHubDownloadMirrors {
		urls = append(urls, m+url)
	}
	var lastErr error
	for _, u := range urls {
		if err := downloadFile(ctx, u, dst); err == nil {
			return nil
		} else {
			lastErr = err
			debuglog.WarnLog("warpscout: download failed from %s: %v", u, err)
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no download sources")
	}
	return lastErr
}

func downloadFile(ctx context.Context, url, dst string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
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

func extract(archive, exe, dst string) error {
	switch {
	case strings.HasSuffix(strings.ToLower(archive), ".zip"):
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
	default:
		f, err := os.Open(archive)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		gz, err := gzip.NewReader(bufio.NewReader(f))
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
}
