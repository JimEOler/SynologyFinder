package discovery

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func appendTLVString(buf *bytes.Buffer, tag byte, val string) {
	buf.WriteByte(tag)
	buf.WriteByte(byte(len(val)))
	buf.WriteString(val)
}

func appendTLVBytes(buf *bytes.Buffer, tag byte, val []byte) {
	buf.WriteByte(tag)
	buf.WriteByte(byte(len(val)))
	buf.Write(val)
}

func TestParseFindhostPacket_ValidResponse(t *testing.T) {
	var pkt bytes.Buffer
	pkt.Write(SynoMagicPlain)
	writeTLVUint32(&pkt, tlvPacketType, 2)
	appendTLVString(&pkt, tlvServerName, "NAS-Studio")
	appendTLVBytes(&pkt, tlvIPAddress, []byte{10, 10, 20, 42})
	appendTLVString(&pkt, tlvMACAddress, "00:11:32:aa:bb:cc")
	appendTLVString(&pkt, tlvModel, "DS920+")
	appendTLVString(&pkt, tlvSerial, "2140PDN123456")
	appendTLVString(&pkt, tlvOSName, "DSM")
	appendTLVString(&pkt, tlvProductVer, "7.2.1")
	writeTLVUint32(&pkt, tlvBuildNum, 69057)
	writeTLVUint32(&pkt, tlvSmallFixNum, 5)
	writeTLVUint32(&pkt, tlvHTTPPort, 5000)
	writeTLVUint32(&pkt, tlvHTTPSPort, 5001)

	dev, ok := ParseFindhostPacket(pkt.Bytes(), "10.10.20.42")
	if !ok {
		t.Fatalf("expected valid findhost packet")
	}
	if dev.Name != "NAS-Studio" {
		t.Errorf("Name = %q, want %q", dev.Name, "NAS-Studio")
	}
	if dev.Model != "DS920+" {
		t.Errorf("Model = %q, want %q", dev.Model, "DS920+")
	}
	if dev.IP != "10.10.20.42" {
		t.Errorf("IP = %q, want %q", dev.IP, "10.10.20.42")
	}
	if dev.MAC != "00:11:32:AA:BB:CC" {
		t.Errorf("MAC = %q, want %q", dev.MAC, "00:11:32:AA:BB:CC")
	}
	if dev.Serial != "2140PDN123456" {
		t.Errorf("Serial = %q, want %q", dev.Serial, "2140PDN123456")
	}
	if dev.DSMVersion != "DSM 7.2.1-69057 Update 5" {
		t.Errorf("DSMVersion = %q, want %q", dev.DSMVersion, "DSM 7.2.1-69057 Update 5")
	}
	if dev.URL != "https://10.10.20.42:5001" {
		t.Errorf("URL = %q, want %q", dev.URL, "https://10.10.20.42:5001")
	}
}

func TestParseFindhostPacket_IgnoresQueryEcho(t *testing.T) {
	query := BuildFindhostQuery()
	if _, ok := ParseFindhostPacket(query, "10.10.20.161"); ok {
		t.Fatalf("expected discovery query echo to be ignored")
	}
}

func TestParseFindhostPacket_InvalidMagic(t *testing.T) {
	var pkt bytes.Buffer
	pkt.WriteString("NOTSYNO!")
	_ = binary.Write(&pkt, binary.LittleEndian, uint32(1))
	if _, ok := ParseFindhostPacket(pkt.Bytes(), "10.10.20.5"); ok {
		t.Fatalf("expected invalid magic packet to be rejected")
	}
}

func TestParseMDNSResponse_Synology(t *testing.T) {
	svcName := dnsmessage.MustNewName("_http._tcp.local.")
	instName := dnsmessage.MustNewName("MediaNAS._http._tcp.local.")
	hostName := dnsmessage.MustNewName("MediaNAS.local.")

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  svcName,
					Type:  dnsmessage.TypePTR,
					Class: dnsmessage.ClassINET,
					TTL:   120,
				},
				Body: &dnsmessage.PTRResource{PTR: instName},
			},
		},
		Additionals: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  instName,
					Type:  dnsmessage.TypeSRV,
					Class: dnsmessage.ClassINET,
					TTL:   120,
				},
				Body: &dnsmessage.SRVResource{Port: 5000, Target: hostName},
			},
			{
				Header: dnsmessage.ResourceHeader{
					Name:  instName,
					Type:  dnsmessage.TypeTXT,
					Class: dnsmessage.ClassINET,
					TTL:   120,
				},
				Body: &dnsmessage.TXTResource{
					TXT: []string{
						"vendor=Synology",
						"model=DS1621+",
						"serial=20A0S1R999999",
						"version_major=7",
						"version_minor=2",
						"version_build=64570",
						"admin_port=5000",
						"secure_admin_port=5001",
						"mac_address=90:09:d0:11:22:33",
					},
				},
			},
			{
				Header: dnsmessage.ResourceHeader{
					Name:  hostName,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   120,
				},
				Body: &dnsmessage.AResource{A: [4]byte{10, 10, 20, 77}},
			},
		},
	}

	raw, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack mDNS message: %v", err)
	}

	dev, ok := ParseMDNSResponse(raw, "10.10.20.77")
	if !ok {
		t.Fatalf("expected Synology mDNS packet to parse")
	}
	if dev.Name != "MediaNAS" {
		t.Errorf("Name = %q, want MediaNAS", dev.Name)
	}
	if dev.Model != "DS1621+" {
		t.Errorf("Model = %q, want DS1621+", dev.Model)
	}
	if dev.MAC != "90:09:D0:11:22:33" {
		t.Errorf("MAC = %q, want 90:09:D0:11:22:33", dev.MAC)
	}
	if dev.DSMVersion != "DSM 7.2-64570" {
		t.Errorf("DSMVersion = %q, want DSM 7.2-64570", dev.DSMVersion)
	}
	if dev.URL != "https://10.10.20.77:5001" {
		t.Errorf("URL = %q, want https://10.10.20.77:5001", dev.URL)
	}
}

func TestParseUPnPDeviceXML(t *testing.T) {
	xmlData := []byte(`<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <friendlyName>BackupNAS</friendlyName>
    <manufacturer>Synology Inc.</manufacturer>
    <modelDescription>Synology NAS</modelDescription>
    <modelName>DS224+</modelName>
    <serialNumber>2310V1R000111</serialNumber>
    <presentationURL>http://10.10.20.88:5000/</presentationURL>
  </device>
</root>`)

	dev, ok := ParseUPnPDeviceXML(xmlData, "10.10.20.88")
	if !ok {
		t.Fatalf("expected Synology UPnP XML to parse")
	}
	if dev.Name != "BackupNAS" || dev.Model != "DS224+" || dev.IP != "10.10.20.88" {
		t.Errorf("unexpected parsed UPnP device: %+v", dev)
	}
}

func TestParseWindowsARPTable(t *testing.T) {
	sample := []byte(`
Interface: 10.10.20.161 --- 0xc
  Internet Address      Physical Address      Type
  10.10.20.1            aa-bb-cc-dd-ee-ff     dynamic
  10.10.20.50           00-11-32-12-34-56     dynamic
  10.10.20.51           90-09-d0-ab-cd-ef     dynamic
  10.10.20.255          ff-ff-ff-ff-ff-ff     static
`)

	devs := ParseWindowsARPTable(sample)
	if len(devs) != 2 {
		t.Fatalf("got %d devices, want 2: %+v", len(devs), devs)
	}
	if devs[0].IP != "10.10.20.50" || devs[0].MAC != "00:11:32:12:34:56" {
		t.Errorf("unexpected first device: %+v", devs[0])
	}
	if devs[1].IP != "10.10.20.51" || devs[1].MAC != "90:09:D0:AB:CD:EF" {
		t.Errorf("unexpected second device: %+v", devs[1])
	}
}

func TestMergeDevices_DeduplicatesAcrossProtocols(t *testing.T) {
	merged := MergeDevices([]Device{
		{
			IP:      "10.10.20.50",
			MAC:     "00-11-32-12-34-56",
			Sources: []string{"ARP OUI"},
		},
		{
			Name:       "StudioNAS",
			Model:      "DS920+",
			IP:         "10.10.20.50",
			MAC:        "00:11:32:12:34:56",
			DSMVersion: "DSM 7.2.1-69057",
			HTTPPort:   5000,
			HTTPSPort:  5001,
			Sources:    []string{"UDP 9999"},
		},
		{
			Name:    "StudioNAS",
			IP:      "10.10.20.50",
			Serial:  "2140PDN123456",
			Sources: []string{"mDNS"},
		},
	})

	if len(merged) != 1 {
		t.Fatalf("got %d merged devices, want 1", len(merged))
	}
	d := merged[0]
	if d.Name != "StudioNAS" || d.Model != "DS920+" || d.Serial != "2140PDN123456" {
		t.Errorf("incomplete merge: %+v", d)
	}
	if len(d.Sources) != 3 {
		t.Errorf("Sources = %v, want 3 merged sources", d.Sources)
	}
}

func TestParseDSMInfoCGI(t *testing.T) {
	html := []byte(`<html> <script type='text/javascript'>parent.location = 'http://find.synology.com#major=7&minor=3&build=86009&junior=0&unique=synology_denverton_1819+&sn=1980R5RAA51GE'</script> </html>`)
	model, ver, sn, ok := ParseDSMInfoCGI(html)
	if !ok {
		t.Fatalf("expected ParseDSMInfoCGI to succeed")
	}
	if model != "DS1819+" {
		t.Errorf("model = %q, want DS1819+", model)
	}
	if ver != "DSM 7.3-86009" {
		t.Errorf("ver = %q, want DSM 7.3-86009", ver)
	}
	if sn != "1980R5RAA51GE" {
		t.Errorf("sn = %q, want 1980R5RAA51GE", sn)
	}
}

func TestParseSynologyUniqueModel(t *testing.T) {
	cases := map[string]string{
		"synology_denverton_1819+":  "DS1819+",
		"synology_geminilake_920+":  "DS920+",
		"synology_v1000_rs1221+":    "RS1221+",
		"synology_epyc7002_sa6400":  "SA6400",
	}
	for in, want := range cases {
		if got := ParseSynologyUniqueModel(in); got != want {
			t.Errorf("ParseSynologyUniqueModel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseDSMIndexName(t *testing.T) {
	html := []byte(`<!DOCTYPE html><html><head><meta name="application-name" content="Neptune" /></head></html>`)
	if got := ParseDSMIndexName(html); got != "Neptune" {
		t.Errorf("ParseDSMIndexName = %q, want Neptune", got)
	}
}

func TestParsePingPongStatus(t *testing.T) {
	st, ok := ParsePingPongStatus([]byte(`{"boot_done": true, "disk_hibernation": false, "success": true}`))
	if !ok || st != "Ready" {
		t.Errorf("got (%q, %v), want (Ready, true)", st, ok)
	}
	st, ok = ParsePingPongStatus([]byte(`{"boot_done": true, "disk_hibernation": true, "success": true}`))
	if !ok || st != "Hibernating" {
		t.Errorf("got (%q, %v), want (Hibernating, true)", st, ok)
	}
}

