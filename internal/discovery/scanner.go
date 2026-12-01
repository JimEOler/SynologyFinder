package discovery

import (
	"context"
	"sync"
	"time"
)

// Scan runs all Synology local-network discovery protocols concurrently and returns a merged, sorted result.
func Scan(ctx context.Context, opts ScanOptions) ScanResult {
	if opts.Timeout <= 0 {
		opts = DefaultScanOptions()
	}

	start := time.Now()
	ifaces := ActiveIPv4Interfaces()

	ifaceLabels := make([]string, 0, len(ifaces))
	for _, li := range ifaces {
		ifaceLabels = append(ifaceLabels, li.Label)
	}

	scanCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var (
		mu       sync.Mutex
		rawDevs  []Device
		warnings []string
		wg       sync.WaitGroup
	)

	addDevices := func(devs []Device) {
		if len(devs) == 0 {
			return
		}
		mu.Lock()
		rawDevs = append(rawDevs, devs...)
		mu.Unlock()
	}
	addWarning := func(msg string) {
		mu.Lock()
		warnings = append(warnings, msg)
		mu.Unlock()
	}

	// 1. Synology Assistant proprietary UDP 9999 broadcast (findhostd)
	wg.Add(1)
	go func() {
		defer wg.Done()
		devs, err := DiscoverFindhost(scanCtx, ifaces, opts.Timeout)
		if err != nil {
			addWarning("UDP 9999: " + err.Error())
		}
		addDevices(devs)
	}()

	// 2. mDNS (_http._tcp.local. / _https._tcp.local.)
	wg.Add(1)
	go func() {
		defer wg.Done()
		devs, err := DiscoverMDNS(scanCtx, ifaces, opts.Timeout)
		if err != nil {
			addWarning("mDNS: " + err.Error())
		}
		addDevices(devs)
	}()

	// 3. SSDP / UPnP discovery
	wg.Add(1)
	go func() {
		defer wg.Done()
		devs, err := DiscoverSSDP(scanCtx, ifaces, opts.Timeout)
		if err != nil {
			addWarning("SSDP: " + err.Error())
		}
		addDevices(devs)
	}()

	// 4. Fast parallel local subnet DSM TCP 5000/5001 scan
	wg.Add(1)
	go func() {
		defer wg.Done()
		addDevices(DiscoverSubnetDSM(scanCtx, ifaces, opts.Timeout))
	}()

	// 5. Local ARP cache OUI check for Synology hardware MACs
	wg.Add(1)
	go func() {
		defer wg.Done()
		addDevices(DiscoverARP(scanCtx))
	}()

	wg.Wait()

	merged := MergeDevices(rawDevs)

	// Attach MAC addresses from Windows ARP table (now populated by any TCP/UDP discovery traffic).
	if len(merged) > 0 {
		arpMap := ReadARPMap(ctx)
		for i := range merged {
			if merged[i].MAC == "" && merged[i].IP != "" {
				if mac, ok := arpMap[merged[i].IP]; ok {
					merged[i].MAC = mac
				}
			}
		}
	}

	// Fast enrichment pass for any device still missing name/model/version/serial.
	if len(merged) > 0 {
		enrichCtx, enrichCancel := context.WithTimeout(ctx, 3000*time.Millisecond)
		merged = EnrichDevicesWithHTTP(enrichCtx, merged, 2500*time.Millisecond)
		enrichCancel()
	}

	return ScanResult{
		Devices:    merged,
		Interfaces: ifaceLabels,
		DurationMs: time.Since(start).Milliseconds(),
		ScannedAt:  time.Now().Format("15:04:05"),
		Warnings:   warnings,
	}
}
