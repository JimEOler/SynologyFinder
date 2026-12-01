package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	findhostPort = 9999
)

var (
	// SynoMagicPlain is the 8-byte plaintext magic header used by Synology findhostd (\x12\x34\x56\x78SYNO).
	SynoMagicPlain = []byte{0x12, 0x34, 0x56, 0x78, 'S', 'Y', 'N', 'O'}
)

// TLV tag IDs from Synology findhostd protocol (syno_finder).
const (
	tlvPacketType    = 0x01
	tlvServerName    = 0x11
	tlvIPAddress     = 0x12
	tlvMACAddress    = 0x19
	tlvPacketSubtype = 0x20
	tlvServerNameAlt = 0x21
	tlvMACAddressAlt = 0x29
	tlvBuildNum      = 0x49
	tlvSerialAlt     = 0x73
	tlvHTTPPort      = 0x75
	tlvHTTPSPort     = 0x76
	tlvProductVer    = 0x77
	tlvModel         = 0x78
	tlvMACAddress7C  = 0x7c
	tlvSmallFixNum   = 0x90
	tlvSerial        = 0xc0
	tlvOSName        = 0xc1
)

// BuildFindhostQuery builds a Synology Assistant UDP 9999 discovery packet.
func BuildFindhostQuery() []byte {
	var buf bytes.Buffer
	buf.Write(SynoMagicPlain)

	// Packet type: 0x00000001 (discovery query)
	writeTLVUint32(&buf, tlvPacketType, 0x00000001)
	// Packet subtype: 0x00000001 (query)
	writeTLVUint32(&buf, tlvPacketSubtype, 0x00000001)

	return buf.Bytes()
}

func writeTLVUint32(buf *bytes.Buffer, tag byte, val uint32) {
	buf.WriteByte(tag)
	buf.WriteByte(4)
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], val)
	buf.Write(b[:])
}

// ParseFindhostPacket parses a plaintext Synology findhostd UDP response packet.
// Returns the parsed Device and true if the packet is a valid NAS response.
func ParseFindhostPacket(data []byte, sourceIP string) (Device, bool) {
	if len(data) <= len(SynoMagicPlain) {
		return Device{}, false
	}
	if !bytes.Equal(data[:len(SynoMagicPlain)], SynoMagicPlain) {
		return Device{}, false
	}

	dev := Device{
		IP:       sourceIP,
		Sources:  []string{"UDP 9999"},
		LastSeen: time.Now().Format(time.RFC3339),
	}

	var (
		packetType uint32
		prodVer    string
		buildNum   uint32
		smallFix   uint32
		osName     string
		hasData    bool
	)

	pos := len(SynoMagicPlain)
	for pos+2 <= len(data) {
		tag := data[pos]
		length := int(data[pos+1])
		pos += 2
		if pos+length > len(data) {
			break
		}
		val := data[pos : pos+length]
		pos += length

		switch tag {
		case tlvPacketType:
			if length == 4 {
				packetType = binary.LittleEndian.Uint32(val)
			}
		case tlvServerName, tlvServerNameAlt:
			if s := cleanNullString(val); s != "" {
				dev.Name = s
				hasData = true
			}
		case tlvIPAddress:
			if length == 4 {
				ip := net.IPv4(val[0], val[1], val[2], val[3]).String()
				if ip != "0.0.0.0" {
					dev.IP = ip
					hasData = true
				}
			}
		case tlvMACAddress, tlvMACAddressAlt, tlvMACAddress7C:
			if length == 6 {
				dev.MAC = FormatMAC(net.HardwareAddr(val).String())
				hasData = true
			} else if s := cleanNullString(val); s != "" {
				dev.MAC = FormatMAC(s)
				hasData = true
			}
		case tlvBuildNum:
			if length == 4 {
				buildNum = binary.LittleEndian.Uint32(val)
				hasData = true
			}
		case tlvHTTPPort:
			if length == 4 {
				dev.HTTPPort = int(binary.LittleEndian.Uint32(val))
				hasData = true
			}
		case tlvHTTPSPort:
			if length == 4 {
				dev.HTTPSPort = int(binary.LittleEndian.Uint32(val))
				hasData = true
			}
		case tlvProductVer:
			if s := cleanNullString(val); s != "" {
				prodVer = s
				hasData = true
			}
		case tlvModel:
			if s := cleanNullString(val); s != "" {
				dev.Model = s
				hasData = true
			}
		case tlvSmallFixNum:
			if length == 4 {
				smallFix = binary.LittleEndian.Uint32(val)
			}
		case tlvSerial, tlvSerialAlt:
			if s := cleanNullString(val); s != "" {
				dev.Serial = s
				hasData = true
			}
		case tlvOSName:
			if s := cleanNullString(val); s != "" {
				osName = s
			}
		}
	}

	// Ignore our own echo'd discovery query packets that have no device fields.
	if !hasData && packetType == 1 {
		return Device{}, false
	}
	if !hasData {
		return Device{}, false
	}

	dev.DSMVersion = formatDSMVersion(osName, prodVer, buildNum, smallFix)
	dev.URL = BuildDSMURL(dev.IP, dev.HTTPPort, dev.HTTPSPort)
	return dev, true
}

func formatDSMVersion(osName, version string, buildNum, smallFix uint32) string {
	prefix := osName
	if prefix == "" {
		prefix = "DSM"
	}
	var parts []string
	if version != "" {
		parts = append(parts, version)
	}
	if buildNum > 0 {
		parts = append(parts, fmt.Sprintf("%d", buildNum))
	}
	if len(parts) == 0 {
		return ""
	}
	ver := strings.Join(parts, "-")
	if smallFix > 0 {
		ver = fmt.Sprintf("%s Update %d", ver, smallFix)
	}
	if strings.HasPrefix(strings.ToUpper(ver), strings.ToUpper(prefix)) {
		return ver
	}
	return fmt.Sprintf("%s %s", prefix, ver)
}

func cleanNullString(b []byte) string {
	return strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
}

// DiscoverFindhost broadcasts Synology findhostd discovery queries on UDP port 9999 across all active LAN interfaces.
func DiscoverFindhost(ctx context.Context, ifaces []LocalInterface, timeout time.Duration) ([]Device, error) {
	query := BuildFindhostQuery()

	var (
		mu      sync.Mutex
		devices []Device
		wg      sync.WaitGroup
	)

	// Bind per interface so broadcasts leave out the right NIC on multi-homed Windows machines.
	targets := make([]struct {
		localIP   net.IP
		broadcast net.IP
	}, 0, len(ifaces)+1)

	for _, li := range ifaces {
		targets = append(targets, struct {
			localIP   net.IP
			broadcast net.IP
		}{localIP: li.IP, broadcast: li.Broadcast})
	}
	if len(targets) == 0 {
		targets = append(targets, struct {
			localIP   net.IP
			broadcast net.IP
		}{localIP: net.IPv4zero, broadcast: net.IPv4bcast})
	}

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	for _, t := range targets {
		t := t
		wg.Add(1)
		go func() {
			defer wg.Done()

			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: t.localIP, Port: 0})
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(deadline)

			// Send to both directed subnet broadcast and global broadcast for maximum reach.
			dests := []*net.UDPAddr{
				{IP: t.broadcast, Port: findhostPort},
				{IP: net.IPv4bcast, Port: findhostPort},
			}
			for _, dst := range dests {
				_, _ = conn.WriteToUDP(query, dst)
			}

			// Send a quick second burst after 250ms in case a UDP packet was dropped.
			go func() {
				select {
				case <-time.After(250 * time.Millisecond):
					for _, dst := range dests {
						_, _ = conn.WriteToUDP(query, dst)
					}
				case <-ctx.Done():
				}
			}()

			buf := make([]byte, 4096)
			for {
				n, raddr, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if dev, ok := ParseFindhostPacket(buf[:n], raddr.IP.String()); ok {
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
