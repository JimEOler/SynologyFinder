package discovery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ssdpAddr = &net.UDPAddr{
	IP:   net.IPv4(239, 255, 255, 250),
	Port: 1900,
}

const ssdpSearchPayload = "M-SEARCH * HTTP/1.1\r\n" +
	"HOST: 239.255.255.250:1900\r\n" +
	"MAN: \"ssdp:discover\"\r\n" +
	"MX: 2\r\n" +
	"ST: upnp:rootdevice\r\n\r\n"

type upnpRoot struct {
	Device upnpDevice `xml:"device"`
}

type upnpDevice struct {
	FriendlyName     string `xml:"friendlyName"`
	Manufacturer     string `xml:"manufacturer"`
	ModelDescription string `xml:"modelDescription"`
	ModelName        string `xml:"modelName"`
	ModelNumber      string `xml:"modelNumber"`
	SerialNumber     string `xml:"serialNumber"`
	PresentationURL  string `xml:"presentationURL"`
}

// ParseSSDPHeaders extracts lowercase headers from a raw SSDP M-SEARCH response.
func ParseSSDPHeaders(raw []byte) map[string]string {
	headers := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if k, v, ok := strings.Cut(line, ":"); ok {
			headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return headers
}

// ParseUPnPDeviceXML parses a UPnP device description XML and returns a Device if it is a Synology NAS.
func ParseUPnPDeviceXML(xmlBytes []byte, sourceIP string) (Device, bool) {
	var root upnpRoot
	if err := xml.Unmarshal(xmlBytes, &root); err != nil {
		return Device{}, false
	}

	d := root.Device
	combined := strings.ToLower(d.Manufacturer + " " + d.ModelDescription + " " + d.ModelName)
	if !strings.Contains(combined, "synology") {
		return Device{}, false
	}

	ip := sourceIP
	httpPort := 0
	httpsPort := 0
	presURL := strings.TrimSpace(d.PresentationURL)
	if presURL != "" {
		if u, err := url.Parse(presURL); err == nil {
			if host := u.Hostname(); host != "" && net.ParseIP(host) != nil {
				ip = host
			}
			if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
				if u.Scheme == "https" {
					httpsPort = p
				} else {
					httpPort = p
				}
			}
		}
	}

	model := strings.TrimSpace(d.ModelName)
	if model == "" {
		model = strings.TrimSpace(d.ModelNumber)
	}

	dev := Device{
		Name:      strings.TrimSpace(d.FriendlyName),
		Model:     model,
		IP:        ip,
		Serial:    strings.TrimSpace(d.SerialNumber),
		HTTPPort:  httpPort,
		HTTPSPort: httpsPort,
		URL:       presURL,
		Sources:   []string{"SSDP"},
		LastSeen:  time.Now().Format(time.RFC3339),
	}
	if dev.URL == "" {
		dev.URL = BuildDSMURL(dev.IP, dev.HTTPPort, dev.HTTPSPort)
	}

	return dev, true
}

// DiscoverSSDP sends SSDP M-SEARCH requests on active interfaces and inspects Synology UPnP descriptions.
func DiscoverSSDP(ctx context.Context, ifaces []LocalInterface, timeout time.Duration) ([]Device, error) {
	type candidate struct {
		location string
		ip       string
		server   string
	}

	var (
		candMu     sync.Mutex
		candidates = make(map[string]candidate)
		wg         sync.WaitGroup
	)

	// Spend up to 65% of budget listening for UDP replies, remaining time fetching UPnP XMLs.
	listenTimeout := (timeout * 65) / 100
	if listenTimeout < 500*time.Millisecond {
		listenTimeout = 500 * time.Millisecond
	}
	listenDeadline := time.Now().Add(listenTimeout)

	localIPs := make([]net.IP, 0, len(ifaces)+1)
	for _, li := range ifaces {
		localIPs = append(localIPs, li.IP)
	}
	if len(localIPs) == 0 {
		localIPs = append(localIPs, net.IPv4zero)
	}

	payload := []byte(ssdpSearchPayload)
	for _, localIP := range localIPs {
		localIP := localIP
		wg.Add(1)
		go func() {
			defer wg.Done()

			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP, Port: 0})
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(listenDeadline)

			_, _ = conn.WriteToUDP(payload, ssdpAddr)

			buf := make([]byte, 4096)
			for {
				n, raddr, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				hdrs := ParseSSDPHeaders(buf[:n])
				loc := hdrs["location"]
				srv := hdrs["server"]
				if loc == "" && !strings.Contains(strings.ToLower(srv), "synology") {
					continue
				}
				key := loc
				if key == "" {
					key = raddr.IP.String()
				}
				candMu.Lock()
				candidates[key] = candidate{
					location: loc,
					ip:       raddr.IP.String(),
					server:   srv,
				}
				candMu.Unlock()
			}
		}()
	}

	wg.Wait()

	// Fetch UPnP description XML in parallel with a short timeout.
	client := &http.Client{
		Timeout: 800 * time.Millisecond,
	}

	var (
		devMu   sync.Mutex
		devices []Device
		fetchWG sync.WaitGroup
	)

	for _, c := range candidates {
		c := c
		// Fast path: if location exists, inspect XML; if server already says Synology and fetch fails, keep basic info.
		fetchWG.Add(1)
		go func() {
			defer fetchWG.Done()

			if c.location != "" {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.location, nil)
				if err == nil {
					resp, err := client.Do(req)
					if err == nil {
						body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
						resp.Body.Close()
						if dev, ok := ParseUPnPDeviceXML(body, c.ip); ok {
							devMu.Lock()
							devices = append(devices, dev)
							devMu.Unlock()
							return
						}
					}
				}
			}

			if strings.Contains(strings.ToLower(c.server), "synology") {
				devMu.Lock()
				devices = append(devices, Device{
					IP:       c.ip,
					URL:      BuildDSMURL(c.ip, 5000, 0),
					Sources:  []string{"SSDP"},
					LastSeen: time.Now().Format(time.RFC3339),
				})
				devMu.Unlock()
			}
		}()
	}

	fetchWG.Wait()
	return devices, nil
}
