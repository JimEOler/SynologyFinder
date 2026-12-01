package discovery

import (
	"fmt"
	"net"
)

// LocalInterface describes an active IPv4 interface suitable for LAN broadcast/multicast discovery.
type LocalInterface struct {
	Interface net.Interface
	IP        net.IP
	IPNet     *net.IPNet
	Broadcast net.IP
	Label     string
}

// ActiveIPv4Interfaces returns all up, non-loopback IPv4 interfaces with their subnet broadcast addresses.
func ActiveIPv4Interfaces() []LocalInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	var result []LocalInterface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLinkLocalUnicast() || ip4.IsLoopback() {
				continue
			}

			mask := ipNet.Mask
			if len(mask) != 4 {
				continue
			}
			ones, _ := mask.Size()
			// Skip point-to-point /32 tunnels (like Tailscale) for subnet broadcast
			if ones == 32 {
				continue
			}

			bcast := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				bcast[i] = ip4[i] | ^mask[i]
			}

			result = append(result, LocalInterface{
				Interface: iface,
				IP:        ip4,
				IPNet: &net.IPNet{
					IP:   ip4.Mask(mask),
					Mask: mask,
				},
				Broadcast: bcast,
				Label:     fmt.Sprintf("%s (%s/%d)", iface.Name, ip4.String(), ones),
			})
		}
	}

	return result
}
