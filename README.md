<div align="center">
    <img src="https://raw.githubusercontent.com/David-Hydra/Bugscanner-x/main/assets/IMG-20261222-WA9062.jpg" width="256" height="256"/>
    <h1>BugScanX</h1>
    <p><b>All-in-One Tool for Finding SNI Bug Hosts</b></p>
</div>

<p align="center">
    <img src="https://img.shields.io/github/stars/David-Hydra/Bugscanner-x?color=e57474&labelColor=1e2528&style=for-the-badge"/>
    <img src="https://img.shields.io/pypi/dm/bugscan-x?color=67b0e8&labelColor=1e2528&style=for-the-badge"/>
    <img src="https://img.shields.io/pypi/v/bugscan-x?color=8ccf7e&labelColor=1e2528&style=for-the-badge"/>
    <img src="https://img.shields.io/github/license/David-Hydra/Bugscanner-x?color=f39c12&labelColor=1e2528&style=for-the-badge"/>
</p>

## 🎯 Overview

**BugScanX** is a specialized bug host discovery tool designed for finding working SNI/HTTP hosts suitable for tunneling applications. It enables users to discover bug hosts that can be used to create configurations for various tunneling and VPN applications, providing unrestricted internet access.

## ✨ Features

### 🎯 Host Scanner

Advanced multi-mode bug host scanning with specialized capabilities:

- **Direct Scanning**: HTTP/HTTPS bug host discovery with custom methods
- **DirectNon302**: Specialized scanning that excludes redirect responses (essential for bug hosts)
- **SSL/SNI Analysis**: TLS/SSL configuration analysis for SNI bug hosts
- **Proxy Testing**: Comprehensive proxy validation for tunneling compatibility
- **Ping Scanning**: Connectivity testing for discovered hosts
- Support for all HTTP methods and custom payload injection
- Multi-threaded concurrent processing

### 🔍 Subdomain Enumeration

Professional subdomain discovery for expanding bug host lists:

- **Passive Discovery**: Leverages multiple API providers and search engines
- **Batch Processing**: Mass domain enumeration from target lists

### 🌐 IP Lookup & Reverse DNS

Comprehensive IP intelligence for bug host clustering:

- **Reverse IP Lookup**: Discover all domains hosted on target IPs
- **CIDR Range Processing**: Bulk analysis of IP ranges
- **Multi-Source Aggregation**: Combines data from multiple sources

### 🚪 Port Scanner

Advanced port scanning for service discovery with common tunneling ports (80, 443, 8080, 8443).

### 🔎 DNS & SSL Analysis

Comprehensive analysis for SNI bug hosts including DNS records and SSL certificate validation.

### 📁 File Management & Processing

Professional-grade file processing with smart splitting, merging, deduplication, and filtering tools.

### 🧪 SNI Testing Suite (New)

Dedicated multi-mode SNI testing engine with live progress and reporting:

- **Zero-Rating Tester (Option 1)**: Full SNI/SNI-TLS probe with HTTP method selection, TLS version pinning, cert-error fallback, pause/resume, manual save (`s + Enter`), auto-save reports, and status-coded output
- **Cloudflare WebSocket Scanner (Option 2)**: Tests hosts for `HTTP/1.1 101 Switching Protocols` against a Cloudflare-fronted WebSocket endpoint
- **Cloudfront WebSocket Scanner (Option 3)**: Tests hosts for `HTTP/1.1 101 Switching Protocols` against a Cloudfront-fronted WebSocket endpoint
- **VLESS/WS SNI Probe (Option 4)**: Tests hosts against a VLESS-over-WebSocket endpoint (`hydra.vkwyk.co.za`, path `/hydraXD`) and reports 101 responses
- Clean ANSI color output (2xx green, 3xx yellow, 401/403 magenta, 4xx/5xx red, 1xx blue)
- Report export with per-response detail (method, status, IP, server, port, TLS version, redirect)

## 📦 Requirements

- Python **3.8+** (recommended: 3.10 or newer)
- OpenSSL that supports TLS 1.2/1.3 (standard on Termux, Kali, and most distros)
- Network access to target hosts on port 443/80 (no root required)
- Optional: `git` if installing from source

## ⚡ Quick Start

### 🚀 Installation

#### 🐧 Kali Linux / Debian / Ubuntu

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git

# Install from PyPI
pip install bugscan-x

# Or from source
git clone https://github.com/David-Hydra/Bugscanner-x.git
cd Bugscanner-x
pip install -r requirements.txt
pip install .
```
### 🚀 Installation

#### Termux
```bash
pkg update && pkg upgrade -y
pkg install -y python python-pip git openssl-tool

# Install from PyPI
pip install bugscan-x

# Or from source
git clone https://github.com/David-Hydra/Bugscanner-x.git
cd Bugscanner-x
pip install -r requirements.txt
pip install .

```
# Primary command
```bash
bugscanx
```
# Alternative commands
```bash
bugscan-x
bx 
