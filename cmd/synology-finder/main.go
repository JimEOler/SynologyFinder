package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"synologyfinder/internal/discovery"
	"synologyfinder/internal/ui"
)

func main() {
	cliMode := flag.Bool("cli", false, "Run a quick terminal grid scan instead of opening the Windows GUI")
	jsonMode := flag.Bool("json", false, "Output scan results as JSON")
	timeout := flag.Duration("timeout", 2500*time.Millisecond, "Network discovery timeout")
	flag.Parse()

	if *cliMode || *jsonMode {
		res := discovery.Scan(context.Background(), discovery.ScanOptions{
			Timeout: *timeout,
		})
		if *jsonMode {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
			return
		}
		printCLIGrid(res)
		return
	}

	if err := ui.Run(*timeout); err != nil {
		fmt.Fprintf(os.Stderr, "Synology Finder error: %v\n", err)
		os.Exit(1)
	}
}

func printCLIGrid(res discovery.ScanResult) {
	if len(res.Devices) == 0 {
		fmt.Printf("No Synology NAS devices found (%d ms).\n", res.DurationMs)
		if len(res.Interfaces) > 0 {
			fmt.Printf("Scanned interfaces: %s\n", strings.Join(res.Interfaces, ", "))
		}
		return
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tMODEL\tIP ADDRESS\tMAC ADDRESS\tDSM VERSION\tSERIAL\tURL\tSOURCES")
	for _, d := range res.Devices {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			dashIfEmpty(d.Name),
			dashIfEmpty(d.Model),
			dashIfEmpty(d.IP),
			dashIfEmpty(d.MAC),
			dashIfEmpty(d.DSMVersion),
			dashIfEmpty(d.Serial),
			dashIfEmpty(d.URL),
			strings.Join(d.Sources, ","),
		)
	}
	_ = w.Flush()
	fmt.Printf("\nFound %d device(s) in %d ms.\n", len(res.Devices), res.DurationMs)
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
