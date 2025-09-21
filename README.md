ProScanner 🔎⚡

A fast and professional port scanner written in Rust. It uses masscan (if installed) for ultra-fast port discovery and nmap for detailed service/version reporting. The output is colorful and readable in the terminal, and can optionally be saved as JSON.


---

Features ✨

Fast discovery with masscan (if available), followed by detailed analysis with nmap.

Automatic fallback to nmap if masscan is not found.

Colorful, user-friendly terminal output.

Save reports in JSON (--out report.json).

Customizable masscan rate, timeout, and port range.



---

Requirements 🧰

Rust (with cargo) — for building

nmap — required

masscan — optional (for faster scanning)



---

Install: Termux, iSH, macOS, Linux, Windows (WSL) — Copyable commands 🖨️

> The snippets below are practical, copy-pastable commands for common environments. Read the notes after each platform for important caveats.



Termux (Android)

# update packages
pkg update && pkg upgrade -y

# install rust and nmap
pkg install -y rust nmap

# optional: try installing masscan (often not in Termux repos)
pkg install -y git build-essential clang
# if masscan unavailable, you can build from source (see section below)

Notes:

Termux often lacks prebuilt masscan. Building from source on Android is possible but may require additional deps and trouble.

Lower the --rate value for mobile devices (e.g. --rate 500).



---

iSH (Alpine Linux on iOS)

# Update and install packages in iSH (Alpine)
apk update && apk add build-base rust nmap

# masscan may not be packaged; building from source is recommended if you need it

Notes:

iSH has limited resources; large scans and high rates are not recommended.



---

Debian / Ubuntu / Raspberry Pi

sudo apt update
sudo apt install -y build-essential cargo git nmap
# optional masscan (in many repos):
sudo apt install -y masscan

Notes:

On Debian/Ubuntu masscan is often available via apt. If you need the latest masscan, build from source (instructions below).

To run masscan at high rates you may need root or set capabilities on the binary.



---

Fedora / CentOS / RHEL

# Fedora
sudo dnf install -y cargo gcc make nmap git
# CentOS/RHEL (enable EPEL if necessary)
sudo yum install -y epel-release
sudo yum install -y gcc make cargo nmap git

Masscan may be in EPEL or built from source.


---

macOS (Homebrew)

# install homebrew if needed, then:
brew update
brew install rust nmap masscan

Notes:

Homebrew provides masscan on macOS, which simplifies installation.



---

Windows (WSL recommended)

For Windows, use WSL (Windows Subsystem for Linux) with Ubuntu/Debian for best compatibility.

# In PowerShell (as admin) enable WSL and install Ubuntu
wsl --install -d ubuntu
# Then inside WSL terminal:
sudo apt update && sudo apt install -y build-essential cargo nmap masscan

Notes:

Running network scanning tools on native Windows can be more complex; WSL offers a Linux-like environment.



---

Build masscan from source (generic)

If your platform doesn't ship masscan, this is a common build flow. Commands assume git, cmake, gcc/clang and make are installed.

# clone
git clone https://github.com/robertdavidgraham/masscan.git
cd masscan

# build
make

# (optional) move binary to /usr/local/bin - may require sudo
sudo cp bin/masscan /usr/local/bin/

Notes:

On some systems you may need to tweak the Makefile or install additional deps (libpcap dev headers, cmake, net-tools).

On Android/Termux you may face missing headers or incompatible toolchains; building on an x86 machine and transferring the binary is sometimes easier (but may not run on ARM). Always prefer an ARM build for ARM devices.



---

Permissions & capabilities

masscan may require elevated privileges or special capabilities to send raw packets at high rates. On Linux you can set capabilities instead of running as root:


# give masscan capability to open raw sockets (Linux)
sudo setcap cap_net_raw,cap_net_admin+ep /usr/local/bin/masscan

If capabilities are not set, run masscan as root (with caution).

On mobile (Termux/iSH) root/elevated privileges are often not available — use lower --rate values or rely on nmap fallback.



---

Build & Run 🚀

# Create project
cargo new pro_scanner
cd pro_scanner

# Replace Cargo.toml and src/main.rs with the provided project files

# Build (release)
cargo build --release

# Run
./target/release/pro_scanner example.com


---

Usage 🧭

# Quick scan (default 1-1024)
./target/release/pro_scanner example.com

# Full ports, longer timeout, save JSON
./target/release/pro_scanner 8.8.8.8 -p 1-65535 -t 180 -o report.json --rate 2000

# Debug / verbose
./target/release/pro_scanner example.com --verbose


---

Notes ⚠️

Running masscan at high rates may require root or extra capabilities. On mobile/Termux environments, lower the rate (e.g. --rate 1000 or --rate 500).

Scanning without permission may be illegal. Only scan systems/networks you own or have explicit permission to test.



---

Project structure 📁

Cargo.toml — dependencies and metadata

src/main.rs — main scanner code



---

Common Issues & Fixes 🩺

error: the following required arguments were not provided: <TARGET> → You need to provide a target. Example: ./pro_scanner 8.8.8.8.

masscan not found → Falls back to nmap. If you want masscan, install it or build from source.

Permission error with masscan → Lower the --rate or run in a privileged environment.



---

License 📜

This project is released under the MIT License. You are free to use, modify, and redistribute the code.

MIT License

Copyright (c) 2025 Matin

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.


---

Made with 💙 by Matin
