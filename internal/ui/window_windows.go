//go:build windows

package ui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows/registry"

	"synologyfinder/internal/discovery"
)

var (
	dwmapi                     = syscall.NewLazyDLL("dwmapi.dll")
	procDwmSetWindowAttribute  = dwmapi.NewProc("DwmSetWindowAttribute")
)

const dwmwaUseImmersiveDarkMode = 20

// Run launches the Windows 11 WebView2 GUI window and blocks until closed.
func Run(scanTimeout time.Duration) error {
	dataPath := webviewDataPath()

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  "Synology Finder",
			Width:  1120,
			Height: 620,
			Center: true,
		},
	})
	if w == nil {
		return errors.New("failed to initialize Microsoft Edge WebView2 runtime")
	}
	defer w.Destroy()

	// Match Windows 11 native titlebar color to user's Light/Dark theme.
	if isWindowsDarkMode() {
		enableDarkTitleBar(w.Window())
	}

	var scanning atomic.Bool

	if err := w.Bind("startScan", func() error {
		if !scanning.CompareAndSwap(false, true) {
			return nil
		}
		go func() {
			defer scanning.Store(false)
			res := discovery.Scan(context.Background(), discovery.ScanOptions{
				Timeout: scanTimeout,
			})
			payload, err := json.Marshal(res)
			if err != nil {
				return
			}
			w.Dispatch(func() {
				w.Eval(fmt.Sprintf("window.onScanComplete(%s);", string(payload)))
			})
		}()
		return nil
	}); err != nil {
		return fmt.Errorf("bind startScan: %w", err)
	}

	if err := w.Bind("openURL", func(rawURL string) error {
		return openExternalURL(rawURL)
	}); err != nil {
		return fmt.Errorf("bind openURL: %w", err)
	}

	w.SetHtml(IndexHTML)
	w.Run()
	return nil
}

func webviewDataPath() string {
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "SynologyFinder", "WebView2")
}

func openExternalURL(rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("unsupported URL scheme: %s", parsed.Scheme)
	}
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", parsed.String())
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Start()
}

func isWindowsDarkMode() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()

	val, _, err := k.GetIntegerValue("AppsUseLightTheme")
	if err != nil {
		return false
	}
	return val == 0
}

func enableDarkTitleBar(hwnd unsafe.Pointer) {
	if hwnd == nil {
		return
	}
	var dark uint32 = 1
	_, _, _ = procDwmSetWindowAttribute.Call(
		uintptr(hwnd),
		uintptr(dwmwaUseImmersiveDarkMode),
		uintptr(unsafe.Pointer(&dark)),
		unsafe.Sizeof(dark),
	)
}
