package discovery

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	reInfoHash = regexp.MustCompile(`find\.synology\.com#([^'"]+)`)
	reAppName  = regexp.MustCompile(`(?i)<meta\s+name=["']application-name["']\s+content=["']([^"']+)["']`)
	reTitle    = regexp.MustCompile(`(?i)<title>([^<]+)</title>`)
)

// ParseWindowsARPTable parses output from `arp -a` on Windows and returns Devices whose MAC matches a Synology OUI.
func ParseWindowsARPTable(output []byte) []Device {
	var devices []Device
	scanner := bufio.NewScanner(bytes.NewReader(output))
	now := time.Now().Format(time.RFC3339)

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0]).To4()
		if ip == nil {
			continue
		}
		mac := FormatMAC(fields[1])
		if IsSynologyMAC(mac) {
			devices = append(devices, Device{
				IP:       ip.String(),
				MAC:      mac,
				Sources:  []string{"ARP OUI"},
				LastSeen: now,
			})
		}
	}
	return devices
}

// ParseWindowsARPMap parses `arp -a` output into an IP -> normalized MAC map.
func ParseWindowsARPMap(output []byte) map[string]string {
	m := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0]).To4()
		if ip == nil {
			continue
		}
		mac := FormatMAC(fields[1])
		if len(mac) == 17 && mac != "FF:FF:FF:FF:FF:FF" {
			m[ip.String()] = mac
		}
	}
	return m
}

// ReadARPMap runs `arp -a` on Windows (hidden window) and returns IP -> MAC mappings.
func ReadARPMap(ctx context.Context) map[string]string {
	cmd := exec.CommandContext(ctx, "arp", "-a")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return ParseWindowsARPMap(out)
}

// DiscoverARP inspects the local Windows ARP table for known Synology MAC OUI prefixes.
func DiscoverARP(ctx context.Context) []Device {
	cmd := exec.CommandContext(ctx, "arp", "-a")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return ParseWindowsARPTable(out)
}

// ParseSynologyUniqueModel converts a Synology `unique` identifier (e.g., "synology_denverton_1819+" or "synology_v1000_rs1221+")
// into a human-friendly Synology model string (e.g., "DS1819+", "RS1221+").
func ParseSynologyUniqueModel(unique string) string {
	unique = strings.TrimSpace(unique)
	if unique == "" {
		return ""
	}
	parts := strings.Split(unique, "_")
	raw := parts[len(parts)-1]
	if raw == "" {
		return ""
	}
	// If it begins with a digit (e.g. "1819+", "920+", "224+"), Synology uses DS prefix.
	if raw[0] >= '0' && raw[0] <= '9' {
		return "DS" + strings.ToUpper(raw)
	}
	return strings.ToUpper(raw)
}

// ParseDSMInfoCGI extracts model, DSM version, and serial number from DSM's `/webman/info.cgi` HTML response.
func ParseDSMInfoCGI(body []byte) (model, dsmVersion, serial string, ok bool) {
	m := reInfoHash.FindSubmatch(body)
	if len(m) < 2 {
		return "", "", "", false
	}

	vals := make(map[string]string)
	for _, pair := range strings.Split(string(m[1]), "&") {
		k, v, found := strings.Cut(pair, "=")
		if !found {
			continue
		}
		// Decode percent-escapes without turning '+' into space (Synology model names contain '+').
		if unescaped, err := url.PathUnescape(v); err == nil {
			v = unescaped
		}
		vals[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}

	major := vals["major"]
	minor := vals["minor"]
	build := vals["build"]
	junior := vals["junior"]
	unique := vals["unique"]
	serial = vals["sn"]

	model = ParseSynologyUniqueModel(unique)

	if major != "" {
		ver := major
		if minor != "" {
			ver += "." + minor
		}
		if build != "" {
			ver += "-" + build
		}
		if junior != "" && junior != "0" {
			ver += " Update " + junior
		}
		dsmVersion = "DSM " + ver
	}

	return model, dsmVersion, serial, model != "" || dsmVersion != "" || serial != ""
}

// ParseDSMIndexName extracts the NAS server name from `/webman/index.cgi`.
func ParseDSMIndexName(body []byte) string {
	if m := reAppName.FindSubmatch(body); len(m) >= 2 {
		name := strings.TrimSpace(string(m[1]))
		if name != "" && !strings.EqualFold(name, "Synology DiskStation") {
			return name
		}
	}
	if m := reTitle.FindSubmatch(body); len(m) >= 2 {
		title := strings.TrimSpace(string(m[1]))
		if title != "" {
			// Often formatted as "Neptune - Synology DiskStation"
			if left, _, found := strings.Cut(title, " - "); found && strings.TrimSpace(left) != "" {
				return strings.TrimSpace(left)
			}
			return title
		}
	}
	return ""
}

type pingPongResponse struct {
	BootDone        bool `json:"boot_done"`
	DiskHibernation bool `json:"disk_hibernation"`
	Success         bool `json:"success"`
}

// ParsePingPongStatus parses `/webman/pingpong.cgi?action=cors` into a concise status string.
func ParsePingPongStatus(body []byte) (string, bool) {
	var resp pingPongResponse
	if err := json.Unmarshal(body, &resp); err != nil || !resp.Success {
		return "", false
	}
	if !resp.BootDone {
		return "Starting", true
	}
	if resp.DiskHibernation {
		return "Hibernating", true
	}
	return "Ready", true
}

// DiscoverSubnetDSM performs a fast parallel TCP 5000/5001 scan across local IPv4 subnets (up to /22)
// and probes responsive hosts for Synology DSM endpoints.
func DiscoverSubnetDSM(ctx context.Context, ifaces []LocalInterface, timeout time.Duration) []Device {
	var ips []string
	seenIP := make(map[string]struct{})

	for _, li := range ifaces {
		if li.IPNet == nil {
			continue
		}
		ones, bits := li.IPNet.Mask.Size()
		if bits != 32 || ones < 22 || ones >= 31 {
			// Only scan reasonably sized local LAN subnets (/22 through /30).
			continue
		}
		netIP := li.IPNet.IP.To4()
		if netIP == nil {
			continue
		}
		start := binary.BigEndian.Uint32(netIP)
		hostCount := uint32(1) << uint32(32-ones)
		selfIP := li.IP.String()

		for offset := uint32(1); offset < hostCount-1; offset++ {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], start+offset)
			ipStr := net.IPv4(b[0], b[1], b[2], b[3]).String()
			if ipStr == selfIP {
				continue
			}
			if _, exists := seenIP[ipStr]; !exists {
				seenIP[ipStr] = struct{}{}
				ips = append(ips, ipStr)
			}
		}
	}

	if len(ips) == 0 {
		return nil
	}

	dialTimeout := 320 * time.Millisecond
	if timeout > 0 && timeout/4 < dialTimeout {
		dialTimeout = timeout / 4
	}

	type hit struct {
		ip        string
		httpPort  int
		httpsPort int
	}

	jobs := make(chan string, len(ips))
	for _, ip := range ips {
		jobs <- ip
	}
	close(jobs)

	workerCount := 128
	if len(ips) < workerCount {
		workerCount = len(ips)
	}

	var (
		hitMu sync.Mutex
		hits  []hit
		wg    sync.WaitGroup
	)

	dialer := &net.Dialer{Timeout: dialTimeout}
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				var h hit
				h.ip = ip

				// Check 5001 and 5000 concurrently per host for speed.
				var pwg sync.WaitGroup
				pwg.Add(2)
				go func() {
					defer pwg.Done()
					conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip, "5001"))
					if err == nil {
						conn.Close()
						h.httpsPort = 5001
					}
				}()
				go func() {
					defer pwg.Done()
					conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip, "5000"))
					if err == nil {
						conn.Close()
						h.httpPort = 5000
					}
				}()
				pwg.Wait()

				if h.httpPort > 0 || h.httpsPort > 0 {
					hitMu.Lock()
					hits = append(hits, h)
					hitMu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	if len(hits) == 0 {
		return nil
	}

	client := newDSMHTTPClient(2500 * time.Millisecond)
	probeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var (
		devMu   sync.Mutex
		devices []Device
		probeWG sync.WaitGroup
	)

	for _, h := range hits {
		h := h
		probeWG.Add(1)
		go func() {
			defer probeWG.Done()
			dev := Device{
				IP:        h.ip,
				HTTPPort:  h.httpPort,
				HTTPSPort: h.httpsPort,
				LastSeen:  time.Now().Format(time.RFC3339),
			}
			if probeDSM(probeCtx, client, &dev) {
				devMu.Lock()
				devices = append(devices, dev)
				devMu.Unlock()
			}
		}()
	}
	probeWG.Wait()

	return devices
}

func newDSMHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

// EnrichDevicesWithHTTP fills in missing name/model/version/serial/status/MAC info for discovered devices.
func EnrichDevicesWithHTTP(ctx context.Context, devices []Device, timeout time.Duration) []Device {
	if len(devices) == 0 {
		return devices
	}

	client := newDSMHTTPClient(timeout)
	out := make([]Device, len(devices))
	copy(out, devices)

	var wg sync.WaitGroup
	for i := range out {
		if out[i].IP == "" {
			continue
		}
		if out[i].Name != "" && out[i].Model != "" && out[i].DSMVersion != "" && out[i].Serial != "" {
			continue
		}

		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			probeDSM(ctx, client, &out[i])
		}()
	}

	wg.Wait()
	return out
}

func probeDSM(ctx context.Context, client *http.Client, dev *Device) bool {
	type target struct {
		scheme string
		port   int
	}

	var targets []target
	if dev.HTTPSPort > 0 {
		targets = append(targets, target{"https", dev.HTTPSPort})
	}
	if dev.HTTPPort > 0 {
		targets = append(targets, target{"http", dev.HTTPPort})
	}
	if len(targets) == 0 {
		targets = []target{
			{"https", 5001},
			{"http", 5000},
		}
	}

	for _, t := range targets {
		base := fmt.Sprintf("%s://%s:%d", t.scheme, dev.IP, t.port)

		// Fetch info.cgi, index.cgi, and pingpong.cgi in parallel so all metadata arrives in one RTT (~1s).
		var (
			infoBody     []byte
			okInfo       bool
			nameFound    string
			statusFound  string
			reqWG        sync.WaitGroup
		)

		reqWG.Add(1)
		go func() {
			defer reqWG.Done()
			infoBody, okInfo = fetchSmall(ctx, client, base+"/webman/info.cgi")
		}()

		if dev.Name == "" {
			reqWG.Add(1)
			go func() {
				defer reqWG.Done()
				if body, ok := fetchSmall(ctx, client, base+"/webman/index.cgi"); ok {
					nameFound = ParseDSMIndexName(body)
				}
			}()
		}

		reqWG.Add(1)
		go func() {
			defer reqWG.Done()
			if body, ok := fetchSmall(ctx, client, base+"/webman/pingpong.cgi?action=cors"); ok {
				if st, okSt := ParsePingPongStatus(body); okSt {
					statusFound = st
				}
			}
		}()

		reqWG.Wait()

		if !okInfo {
			continue
		}
		model, version, serial, matched := ParseDSMInfoCGI(infoBody)
		if !matched {
			qBody, okQ := fetchSmall(ctx, client, base+"/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.DSM.Info")
			if !okQ || !bytes.Contains(qBody, []byte("SYNO.DSM.Info")) {
				continue
			}
		}

		if t.scheme == "https" && dev.HTTPSPort == 0 {
			dev.HTTPSPort = t.port
		}
		if t.scheme == "http" && dev.HTTPPort == 0 {
			dev.HTTPPort = t.port
		}
		if dev.Model == "" && model != "" {
			dev.Model = model
		}
		if dev.DSMVersion == "" && version != "" {
			dev.DSMVersion = version
		}
		if dev.Serial == "" && serial != "" {
			dev.Serial = serial
		}
		if dev.Name == "" && nameFound != "" {
			dev.Name = nameFound
		}
		if dev.Name == "" {
			if names, err := net.LookupAddr(dev.IP); err == nil && len(names) > 0 {
				dev.Name = strings.TrimSuffix(names[0], ".")
			}
		}
		if statusFound != "" {
			dev.Status = statusFound
		}
		dev.URL = BuildDSMURL(dev.IP, dev.HTTPPort, dev.HTTPSPort)
		dev.Sources = uniqueStrings(append(dev.Sources, "DSM HTTP"))
		return true
	}

	return false
}

func fetchSmall(ctx context.Context, client *http.Client, targetURL string) ([]byte, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if err != nil {
		return nil, false
	}
	return body, true
}
