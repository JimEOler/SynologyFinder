package discovery

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var mdnsGroupAddr = &net.UDPAddr{
	IP:   net.IPv4(224, 0, 0, 251),
	Port: 5353,
}

// buildMDNSQuery builds a standard mDNS PTR query for the given service names.
func buildMDNSQuery(services ...string) ([]byte, error) {
	qs := make([]dnsmessage.Question, 0, len(services))
	for _, svc := range services {
		name, err := dnsmessage.NewName(svc)
		if err != nil {
			return nil, err
		}
		qs = append(qs, dnsmessage.Question{
			Name:  name,
			Type:  dnsmessage.TypePTR,
			Class: dnsmessage.ClassINET,
		})
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			RecursionDesired: false,
		},
		Questions: qs,
	}
	return msg.Pack()
}

// ParseMDNSResponse parses an mDNS DNS packet and extracts Synology NAS metadata if present.
func ParseMDNSResponse(packet []byte, sourceIP string) (Device, bool) {
	var msg dnsmessage.Message
	if err := msg.Unpack(packet); err != nil {
		return Device{}, false
	}

	var allRecords []dnsmessage.Resource
	allRecords = append(allRecords, msg.Answers...)
	allRecords = append(allRecords, msg.Additionals...)

	if len(allRecords) == 0 {
		return Device{}, false
	}

	txtMap := make(map[string]string)
	var (
		instanceName string
		targetHost   string
		srvPort      int
		ipAddr       string
	)

	for _, rec := range allRecords {
		switch body := rec.Body.(type) {
		case *dnsmessage.PTRResource:
			ptr := body.PTR.String()
			if strings.Contains(ptr, "._http._tcp.local.") || strings.Contains(ptr, "._https._tcp.local.") {
				if idx := strings.Index(ptr, "._http"); idx > 0 {
					instanceName = unescapeDNSLabel(ptr[:idx])
				}
			}
		case *dnsmessage.SRVResource:
			name := rec.Header.Name.String()
			if strings.Contains(name, "._http._tcp.local.") || strings.Contains(name, "._https._tcp.local.") {
				if instanceName == "" {
					if idx := strings.Index(name, "._http"); idx > 0 {
						instanceName = unescapeDNSLabel(name[:idx])
					}
				}
				targetHost = strings.TrimSuffix(body.Target.String(), ".local.")
				targetHost = strings.TrimSuffix(targetHost, ".")
				srvPort = int(body.Port)
			}
		case *dnsmessage.TXTResource:
			for _, entry := range body.TXT {
				k, v, ok := strings.Cut(entry, "=")
				if ok {
					txtMap[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
				}
			}
		case *dnsmessage.AResource:
			ip := net.IPv4(body.A[0], body.A[1], body.A[2], body.A[3]).String()
			if ip != "0.0.0.0" && !strings.HasPrefix(ip, "169.254.") {
				ipAddr = ip
			}
		}
	}

	vendor := txtMap["vendor"]
	mac := FormatMAC(txtMap["mac_address"])
	isSynology := strings.EqualFold(vendor, "Synology") ||
		IsSynologyMAC(mac) ||
		(txtMap["admin_port"] != "" && txtMap["model"] != "" && txtMap["version_major"] != "")

	if !isSynology {
		return Device{}, false
	}

	if ipAddr == "" {
		ipAddr = sourceIP
	}

	name := instanceName
	if name == "" {
		name = targetHost
	}

	httpPort, _ := strconv.Atoi(txtMap["admin_port"])
	httpsPort, _ := strconv.Atoi(txtMap["secure_admin_port"])
	if httpPort == 0 && srvPort > 0 && srvPort != httpsPort {
		httpPort = srvPort
	}

	ver := buildMDNSVersion(txtMap["version_major"], txtMap["version_minor"], txtMap["version_build"])

	dev := Device{
		Name:       name,
		Model:      txtMap["model"],
		IP:         ipAddr,
		MAC:        mac,
		Serial:     txtMap["serial"],
		DSMVersion: ver,
		HTTPPort:   httpPort,
		HTTPSPort:  httpsPort,
		URL:        BuildDSMURL(ipAddr, httpPort, httpsPort),
		Sources:    []string{"mDNS"},
		LastSeen:   time.Now().Format(time.RFC3339),
	}

	return dev, true
}

func buildMDNSVersion(major, minor, build string) string {
	if major == "" && build == "" {
		return ""
	}
	v := major
	if minor != "" {
		v = v + "." + minor
	}
	if build != "" {
		if v != "" {
			v = fmt.Sprintf("%s-%s", v, build)
		} else {
			v = build
		}
	}
	return "DSM " + v
}

func unescapeDNSLabel(s string) string {
	return strings.ReplaceAll(s, `\ `, " ")
}

// DiscoverMDNS sends mDNS queries for HTTP/HTTPS services on active interfaces and collects Synology responses.
func DiscoverMDNS(ctx context.Context, ifaces []LocalInterface, timeout time.Duration) ([]Device, error) {
	query, err := buildMDNSQuery("_http._tcp.local.", "_https._tcp.local.")
	if err != nil {
		return nil, err
	}

	var (
		mu      sync.Mutex
		devices []Device
		wg      sync.WaitGroup
	)

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	localIPs := make([]net.IP, 0, len(ifaces)+1)
	for _, li := range ifaces {
		localIPs = append(localIPs, li.IP)
	}
	if len(localIPs) == 0 {
		localIPs = append(localIPs, net.IPv4zero)
	}

	for _, localIP := range localIPs {
		localIP := localIP
		wg.Add(1)
		go func() {
			defer wg.Done()

			// Ephemeral port receives unicast mDNS responses cleanly without conflicting with Windows mDNS responder on 5353.
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP, Port: 0})
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(deadline)

			_, _ = conn.WriteToUDP(query, mdnsGroupAddr)
			go func() {
				select {
				case <-time.After(350 * time.Millisecond):
					_, _ = conn.WriteToUDP(query, mdnsGroupAddr)
				case <-ctx.Done():
				}
			}()

			buf := make([]byte, 8192)
			for {
				n, raddr, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if dev, ok := ParseMDNSResponse(buf[:n], raddr.IP.String()); ok {
					mu.Lock()
					devices = append(devices, dev)
					mu.Unlock()
				}
			}
		}()
	}

	wg.Wait()
	return devices, nil
}
