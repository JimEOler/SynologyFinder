package discovery

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// Device represents a discovered Synology NAS on the local network.
type Device struct {
	Name       string   `json:"name"`
	Model      string   `json:"model"`
	IP         string   `json:"ip"`
	MAC        string   `json:"mac"`
	Serial     string   `json:"serial"`
	DSMVersion string   `json:"dsmVersion"`
	Status     string   `json:"status"`
	HTTPPort   int      `json:"httpPort"`
	HTTPSPort  int      `json:"httpsPort"`
	URL        string   `json:"url"`
	Sources    []string `json:"sources"`
	LastSeen   string   `json:"lastSeen"`
}

// ScanOptions configures how a network discovery scan runs.
type ScanOptions struct {
	Timeout time.Duration
}

// ScanResult contains the discovered devices and scan metadata.
type ScanResult struct {
	Devices    []Device `json:"devices"`
	Interfaces []string `json:"interfaces"`
	DurationMs int64    `json:"durationMs"`
	ScannedAt  string   `json:"scannedAt"`
	Warnings   []string `json:"warnings,omitempty"`
}

// DefaultScanOptions returns fast, sensible defaults for LAN discovery.
func DefaultScanOptions() ScanOptions {
	return ScanOptions{
		Timeout: 2500 * time.Millisecond,
	}
}

// FormatMAC normalizes a MAC string into uppercase colon-separated form (AA:BB:CC:DD:EE:FF).
func FormatMAC(raw string) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return ""
	}
	// Strip delimiters to check if it's 12 hex digits
	hexOnly := strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(cleaned)
	if len(hexOnly) == 12 {
		valid := true
		for _, ch := range hexOnly {
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
				valid = false
				break
			}
		}
		if valid {
			hexOnly = strings.ToUpper(hexOnly)
			return fmt.Sprintf("%s:%s:%s:%s:%s:%s",
				hexOnly[0:2], hexOnly[2:4], hexOnly[4:6],
				hexOnly[6:8], hexOnly[8:10], hexOnly[10:12])
		}
	}
	return strings.ToUpper(strings.ReplaceAll(cleaned, "-", ":"))
}

// IsSynologyMAC reports whether a MAC address belongs to a known Synology IEEE OUI prefix.
func IsSynologyMAC(mac string) bool {
	norm := FormatMAC(mac)
	return strings.HasPrefix(norm, "00:11:32:") || strings.HasPrefix(norm, "90:09:D0:")
}

// BuildDSMURL constructs the best management URL for a discovered Synology NAS.
func BuildDSMURL(ip string, httpPort, httpsPort int) string {
	if ip == "" {
		return ""
	}
	if httpsPort > 0 && httpsPort != 5000 {
		if httpsPort == 443 {
			return fmt.Sprintf("https://%s", ip)
		}
		return fmt.Sprintf("https://%s:%d", ip, httpsPort)
	}
	if httpPort > 0 {
		if httpPort == 80 {
			return fmt.Sprintf("http://%s", ip)
		}
		return fmt.Sprintf("http://%s:%d", ip, httpPort)
	}
	return fmt.Sprintf("http://%s:5000", ip)
}

// MergeDevices deduplicates and merges device records discovered across protocols.
func MergeDevices(inputs []Device) []Device {
	byKey := make(map[string]*Device)
	macToKey := make(map[string]string)
	ipToKey := make(map[string]string)

	for _, d := range inputs {
		d.MAC = FormatMAC(d.MAC)
		d.IP = strings.TrimSpace(d.IP)
		d.Name = strings.TrimSpace(d.Name)
		d.Model = strings.TrimSpace(d.Model)
		d.Serial = strings.TrimSpace(d.Serial)
		d.DSMVersion = strings.TrimSpace(d.DSMVersion)

		if d.IP == "" && d.MAC == "" {
			continue
		}

		// Find an existing merged entry by MAC or IP.
		var key string
		if d.MAC != "" {
			if existing, ok := macToKey[d.MAC]; ok {
				key = existing
			}
		}
		if key == "" && d.IP != "" {
			if existing, ok := ipToKey[d.IP]; ok {
				key = existing
			}
		}
		if key == "" {
			if d.MAC != "" {
				key = "mac:" + d.MAC
			} else {
				key = "ip:" + d.IP
			}
			copyDev := d
			copyDev.Sources = uniqueStrings(d.Sources)
			byKey[key] = &copyDev
		} else {
			mergeInto(byKey[key], d)
		}

		if d.MAC != "" {
			macToKey[d.MAC] = key
		}
		if d.IP != "" {
			ipToKey[d.IP] = key
		}
	}

	result := make([]Device, 0, len(byKey))
	for _, dev := range byKey {
		if dev.Status == "" {
			dev.Status = "Ready"
		}
		if dev.URL == "" {
			dev.URL = BuildDSMURL(dev.IP, dev.HTTPPort, dev.HTTPSPort)
		}
		sort.Strings(dev.Sources)
		result = append(result, *dev)
	}

	// Sort deterministically by Name (case-insensitive), then IP.
	sort.Slice(result, func(i, j int) bool {
		ni := strings.ToLower(result[i].Name)
		nj := strings.ToLower(result[j].Name)
		if ni != nj {
			if ni == "" {
				return false
			}
			if nj == "" {
				return true
			}
			return ni < nj
		}
		return compareIPs(result[i].IP, result[j].IP) < 0
	})

	return result
}

func mergeInto(dst *Device, src Device) {
	if dst.Name == "" || (src.Name != "" && strings.EqualFold(dst.Name, dst.IP)) {
		if src.Name != "" {
			dst.Name = src.Name
		}
	}
	if dst.Model == "" && src.Model != "" {
		dst.Model = src.Model
	}
	if dst.IP == "" && src.IP != "" {
		dst.IP = src.IP
	}
	if dst.MAC == "" && src.MAC != "" {
		dst.MAC = src.MAC
	}
	if dst.Serial == "" && src.Serial != "" {
		dst.Serial = src.Serial
	}
	if len(src.DSMVersion) > len(dst.DSMVersion) {
		dst.DSMVersion = src.DSMVersion
	}
	if dst.Status == "" && src.Status != "" {
		dst.Status = src.Status
	}
	if dst.HTTPPort == 0 && src.HTTPPort > 0 {
		dst.HTTPPort = src.HTTPPort
	}
	if dst.HTTPSPort == 0 && src.HTTPSPort > 0 {
		dst.HTTPSPort = src.HTTPSPort
	}
	if src.URL != "" && dst.URL == "" {
		dst.URL = src.URL
	}
	if src.LastSeen != "" {
		dst.LastSeen = src.LastSeen
	}
	dst.Sources = uniqueStrings(append(dst.Sources, src.Sources...))
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func compareIPs(a, b string) int {
	ipa := net.ParseIP(a).To4()
	ipb := net.ParseIP(b).To4()
	if ipa != nil && ipb != nil {
		for i := 0; i < 4; i++ {
			if ipa[i] < ipb[i] {
				return -1
			}
			if ipa[i] > ipb[i] {
				return 1
			}
		}
		return 0
	}
	return strings.Compare(a, b)
}
