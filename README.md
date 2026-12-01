# Synology Finder

A small, purpose-built Windows 11 application written in pure Go (`CGO_ENABLED=0`) that quickly discovers Synology NAS boxes on the local network and displays them in a sortable data grid.

## How Discovery Works

All discovery methods run concurrently and merge into a single deduplicated grid:

- **Synology `findhostd` (UDP 9999)** — broadcasts native Synology Assistant discovery packets across active IPv4 subnets.
- **mDNS (UDP 5353)** — queries `_http._tcp.local.` / `_https._tcp.local.` and parses Synology TXT metadata.
- **SSDP / UPnP (UDP 1900)** — discovers Synology UPnP root devices.
- **Fast Subnet DSM Probe (TCP 5000/5001)** — sweeps local IPv4 subnets and queries `/webman/info.cgi`, `/webman/index.cgi`, and `/webman/pingpong.cgi` in parallel so Synology NAS boxes are found even when UDP broadcast/multicast is disabled or firewalled.
- **ARP Cache OUI Matching** — detects Synology MAC OUIs (`00:11:32`, `90:09:D0`) and fills in hardware MAC addresses.

## Features

- Native Windows 11 window powered by Edge WebView2 (`github.com/jchv/go-webview2`) with automatic Light/Dark mode and immersive dark titlebar.
- Sortable data grid showing **Server Name**, **Model**, **IP Address**, **MAC Address**, **DSM Version**, **Serial Number**, **Status**, **Discovery Sources**, and quick actions (**Open DSM**, **Copy IP**, double-click row to open DSM).
- Live search/filter and `F5` / `Ctrl+R` quick rescan.
- Optional terminal modes: `-cli` (aligned text grid) and `-json`.

## Download

Download the standalone `SynologyFinder.exe` from the [GitHub Releases](https://github.com/JimEOler/SynologyFinder/releases) page and double-click to run on Windows 11.

## Build & Run

```powershell
# Run tests
go test -v ./...

# Build standalone Windows 11 GUI executable (no CGO required)
$env:CGO_ENABLED = "0"
go build -ldflags="-H windowsgui -s -w" -o SynologyFinder.exe ./cmd/synology-finder

# Launch GUI
.\SynologyFinder.exe

# Or run a quick terminal scan
go run ./cmd/synology-finder -cli
```
