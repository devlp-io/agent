package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ToolkitItem defines a core authorized security-assessment CLI tool or wordlist asset.
type ToolkitItem struct {
	Binary      string `json:"binary"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Path        string `json:"path,omitempty"`
	AptPkg      string `json:"apt_pkg,omitempty"`
	BrewPkg     string `json:"brew_pkg,omitempty"`
	GoPkg       string `json:"go_pkg,omitempty"`
	PipPkg      string `json:"pip_pkg,omitempty"`
}

// ToolkitItemStatus describes live availability of one ToolkitItem on the host.
type ToolkitItemStatus struct {
	Binary      string `json:"binary"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Installed   bool   `json:"installed"`
	Source      string `json:"source"`
}

// DefaultToolkit is the curated red-team, pentesting, and wordlist toolkit.
var DefaultToolkit = []ToolkitItem{
	// Core utilities & DNS
	{Binary: "curl", Category: "Core", Description: "HTTP client & payload transfer", AptPkg: "curl", BrewPkg: "curl"},
	{Binary: "python3", Category: "Core", Description: "Python runtime for exploit & PoC scripts", AptPkg: "python3", BrewPkg: "python3"},
	{Binary: "jq", Category: "Core", Description: "JSON processor for API telemetry", AptPkg: "jq", BrewPkg: "jq"},
	{Binary: "whois", Category: "Recon", Description: "Domain & IP ownership lookup", AptPkg: "whois", BrewPkg: "whois"},
	{Binary: "dig", Category: "Recon", Description: "DNS record & zone enumeration", AptPkg: "dnsutils", BrewPkg: "bind"},
	// Network & service scanning
	{Binary: "nmap", Category: "Network", Description: "Port, service, and NSE vulnerability scanner", AptPkg: "nmap", BrewPkg: "nmap"},
	{Binary: "masscan", Category: "Network", Description: "High-speed asynchronous TCP port scanner", AptPkg: "masscan", BrewPkg: "masscan"},
	{Binary: "naabu", Category: "Network", Description: "Fast port scanner integrated with ProjectDiscovery", GoPkg: "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"},
	{Binary: "sslscan", Category: "Network", Description: "TLS/SSL cipher and certificate auditor", AptPkg: "sslscan", BrewPkg: "sslscan"},
	{Binary: "tcpdump", Category: "Network", Description: "Packet capture & network traffic analyzer", AptPkg: "tcpdump", BrewPkg: "tcpdump"},
	{Binary: "smbclient", Category: "Network", Description: "SMB/CIFS share enumeration & access client", AptPkg: "smbclient"},
	{Binary: "enum4linux", Category: "Network", Description: "Windows/Samba RPC & SMB enumeration", AptPkg: "enum4linux"},
	// Web & API discovery / crawling / WAF / fingerprinting
	{Binary: "whatweb", Category: "Web Recon", Description: "Web technology & CMS fingerprinter", AptPkg: "whatweb"},
	{Binary: "wafw00f", Category: "Web Recon", Description: "Web Application Firewall detector", AptPkg: "wafw00f"},
	{Binary: "httpx", Category: "Web Recon", Description: "Fast multi-purpose HTTP prober", BrewPkg: "httpx", GoPkg: "github.com/projectdiscovery/httpx/cmd/httpx@latest"},
	{Binary: "katana", Category: "Web Recon", Description: "Next-gen web crawler & JS endpoint extractor", GoPkg: "github.com/projectdiscovery/katana/cmd/katana@latest"},
	{Binary: "subfinder", Category: "Web Recon", Description: "Passive subdomain discovery tool", BrewPkg: "subfinder", GoPkg: "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"},
	{Binary: "dnsx", Category: "Web Recon", Description: "Fast multi-purpose DNS toolkit", GoPkg: "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"},
	{Binary: "assetfinder", Category: "Web Recon", Description: "Domain & subdomain asset discovery", GoPkg: "github.com/tomnomnom/assetfinder@latest"},
	{Binary: "gau", Category: "Web Recon", Description: "Fetch known URLs from AlienVault/Wayback/CommonCrawl", GoPkg: "github.com/lc/gau/v2/cmd/gau@latest"},
	{Binary: "waybackurls", Category: "Web Recon", Description: "Wayback Machine historical URL collector", GoPkg: "github.com/tomnomnom/waybackurls@latest"},
	// Fuzzing, vulnerability scanning & exploitation
	{Binary: "ffuf", Category: "Fuzzing", Description: "Fast web fuzzer for paths, vhosts, and params", AptPkg: "ffuf", BrewPkg: "ffuf", GoPkg: "github.com/ffuf/ffuf/v2@latest"},
	{Binary: "gobuster", Category: "Fuzzing", Description: "Directory, DNS, and vhost brute-forcer", AptPkg: "gobuster", BrewPkg: "gobuster", GoPkg: "github.com/OJ/gobuster/v3@latest"},
	{Binary: "feroxbuster", Category: "Fuzzing", Description: "Recursive content & directory discovery", AptPkg: "feroxbuster", BrewPkg: "feroxbuster"},
	{Binary: "nikto", Category: "Web Vuln", Description: "Web server misconfiguration & dangerous file scanner", AptPkg: "nikto", BrewPkg: "nikto"},
	{Binary: "nuclei", Category: "Web Vuln", Description: "Template-based CVE & misconfiguration scanner", BrewPkg: "nuclei", GoPkg: "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
	{Binary: "sqlmap", Category: "Exploitation", Description: "Automated SQL injection detection & exploitation", AptPkg: "sqlmap", BrewPkg: "sqlmap"},
	{Binary: "commix", Category: "Exploitation", Description: "Automated OS command injection exploiter", AptPkg: "commix"},
	{Binary: "dalfox", Category: "Exploitation", Description: "XSS parameter analyzer & payload scanner", GoPkg: "github.com/hahwul/dalfox/v2@latest"},
	{Binary: "interactsh-client", Category: "Exploitation", Description: "OOB interaction client for SSRF, XXE & blind RCE", GoPkg: "github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"},
	{Binary: "msfconsole", Category: "Exploitation", Description: "Metasploit Framework console & exploit modules", AptPkg: "metasploit-framework", BrewPkg: "metasploit"},
	// Red Team / AD / Pivoting / Reverse Engineering
	{Binary: "impacket-secretsdump", Category: "Red Team / AD", Description: "Impacket AD, SMB, Kerberos & credential suite", AptPkg: "impacket-scripts", PipPkg: "impacket"},
	{Binary: "nxc", Category: "Red Team / AD", Description: "NetExec (CrackMapExec) AD & service exploitation", PipPkg: "netexec"},
	{Binary: "responder", Category: "Red Team / AD", Description: "LLMNR/NBT-NS/MDNS poisoner & relay capture", AptPkg: "responder"},
	{Binary: "chisel", Category: "Pivoting", Description: "Fast TCP/UDP tunnel & SOCKS proxy over HTTP", GoPkg: "github.com/jpillora/chisel@latest"},
	{Binary: "socat", Category: "Pivoting", Description: "Bidirectional socket relay & port forwarder", AptPkg: "socat", BrewPkg: "socat"},
	{Binary: "r2", Category: "Reverse Eng", Description: "Radare2 binary disassembly & analysis", AptPkg: "radare2", BrewPkg: "radare2"},
	{Binary: "binwalk", Category: "Reverse Eng", Description: "Firmware & binary blob extractor", AptPkg: "binwalk", BrewPkg: "binwalk"},
	{Binary: "gdb", Category: "Reverse Eng", Description: "GNU debugger for binary & exploit analysis", AptPkg: "gdb", BrewPkg: "gdb"},
	// Auth & credential testing
	{Binary: "hydra", Category: "Credentials", Description: "Fast network login brute-forcer", AptPkg: "hydra", BrewPkg: "hydra"},
	{Binary: "john", Category: "Credentials", Description: "John the Ripper password hash cracker", AptPkg: "john", BrewPkg: "john-jumbo"},
	{Binary: "hashcat", Category: "Credentials", Description: "GPU/CPU password recovery & hash cracker", AptPkg: "hashcat", BrewPkg: "hashcat"},
	// Wordlists
	{Binary: "seclists", Category: "Wordlists", Description: "SecLists discovery, fuzzing & password wordlists", Path: "/usr/share/seclists", AptPkg: "seclists", BrewPkg: "seclists"},
	{Binary: "dirb-wordlists", Category: "Wordlists", Description: "Standard web path wordlists (/usr/share/wordlists/dirb)", Path: "/usr/share/wordlists/dirb/common.txt", AptPkg: "dirb"},
}

// prependUserToolDirs adds ~/go/bin, ~/.local/bin, and /opt/metasploit-framework/bin to PATH.
func prependUserToolDirs() {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return
	}
	cur := os.Getenv("PATH")
	var extra []string
	for _, dir := range []string{
		filepath.Join(home, "go", "bin"),
		filepath.Join(home, ".local", "bin"),
		"/opt/metasploit-framework/bin",
	} {
		if !strings.Contains(cur, dir) {
			extra = append(extra, dir)
		}
	}
	if len(extra) > 0 {
		_ = os.Setenv("PATH", strings.Join(extra, string(os.PathListSeparator))+string(os.PathListSeparator)+cur)
	}
}

func isToolItemInstalled(item ToolkitItem) bool {
	if item.Path != "" {
		if _, err := os.Stat(item.Path); err == nil {
			return true
		}
	}
	if item.Binary != "" {
		if _, err := exec.LookPath(item.Binary); err == nil {
			return true
		}
	}
	return false
}

func isToolInstalled(binary string) bool {
	return isToolItemInstalled(ToolkitItem{Binary: binary})
}

func itemInstallSource(item ToolkitItem) string {
	var srcs []string
	if item.AptPkg != "" {
		srcs = append(srcs, "apt:"+item.AptPkg)
	}
	if item.GoPkg != "" {
		srcs = append(srcs, "go")
	}
	if item.PipPkg != "" {
		srcs = append(srcs, "pip:"+item.PipPkg)
	}
	if item.BrewPkg != "" {
		srcs = append(srcs, "brew:"+item.BrewPkg)
	}
	if len(srcs) == 0 {
		return "system"
	}
	return strings.Join(srcs, " · ")
}

// EnsureToolkitAsync checks DefaultToolkit in the background on startup,
// skipping all already-installed tools and installing missing ones when a
// non-interactive package manager (apt-get with root/sudo -n, brew, or go) is available.
// Set SOMSCAN_AUTO_INSTALL_TOOLS=0 to disable auto-installation.
func EnsureToolkitAsync() {
	prependUserToolDirs()
	if strings.TrimSpace(os.Getenv("SOMSCAN_AUTO_INSTALL_TOOLS")) == "0" {
		log.Printf("[toolkit] auto-install disabled via SOMSCAN_AUTO_INSTALL_TOOLS=0")
		return
	}
	go func() {
		ensureToolkit(DefaultToolkit, "")
	}()
}

// ToolkitStatusReport returns current installed/missing counts, names, and per-item status.
func ToolkitStatusReport() map[string]any {
	prependUserToolDirs()
	var installed, missing []string
	items := make([]ToolkitItemStatus, 0, len(DefaultToolkit))
	for _, item := range DefaultToolkit {
		ok := isToolItemInstalled(item)
		if ok {
			installed = append(installed, item.Binary)
		} else {
			missing = append(missing, item.Binary)
		}
		items = append(items, ToolkitItemStatus{
			Binary:      item.Binary,
			Category:    item.Category,
			Description: item.Description,
			Installed:   ok,
			Source:      itemInstallSource(item),
		})
	}
	return map[string]any{
		"total":           len(DefaultToolkit),
		"installed_count": len(installed),
		"missing_count":   len(missing),
		"installed":       installed,
		"missing":         missing,
		"items":           items,
	}
}

// EnsureToolkitSync checks and installs missing tools (all DefaultToolkit if only is empty).
func EnsureToolkitSync(only []string) map[string]any {
	rep, _ := EnsureToolkitWithSudo(only, "")
	return rep
}

// EnsureToolkitWithSudo checks and installs missing tools using optional in-memory sudoPassword
// (never persisted or logged) and returns the updated report plus human-readable install logs.
func EnsureToolkitWithSudo(only []string, sudoPassword string) (map[string]any, []string) {
	prependUserToolDirs()
	items := DefaultToolkit
	if len(only) > 0 {
		want := make(map[string]bool, len(only))
		for _, n := range only {
			want[strings.ToLower(strings.TrimSpace(n))] = true
		}
		var filtered []ToolkitItem
		for _, item := range DefaultToolkit {
			if want[strings.ToLower(item.Binary)] {
				filtered = append(filtered, item)
			}
		}
		if len(filtered) > 0 {
			items = filtered
		}
	}
	logs := ensureToolkit(items, sudoPassword)
	return ToolkitStatusReport(), logs
}

func ensureToolkit(items []ToolkitItem, sudoPassword string) []string {
	var logs []string
	addLog := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		log.Print(msg)
		logs = append(logs, msg)
	}

	var installed []string
	var missing []ToolkitItem
	for _, item := range items {
		if isToolItemInstalled(item) {
			installed = append(installed, item.Binary)
		} else {
			missing = append(missing, item)
		}
	}
	addLog("[toolkit] baseline check: %d/%d already installed (skipped: %s)", len(installed), len(items), strings.Join(installed, ", "))
	if len(missing) == 0 {
		return logs
	}

	var missingNames []string
	for _, m := range missing {
		missingNames = append(missingNames, m.Binary)
	}
	addLog("[toolkit] missing %d tool(s): %s", len(missing), strings.Join(missingNames, ", "))

	if runtime.GOOS == "windows" {
		addLog("[toolkit] Windows host detected; install missing tools in WSL or Docker")
		return logs
	}

	// 1. Apt-based Linux (root, sudo -n, or in-memory sudo -S password)
	if _, err := exec.LookPath("apt-get"); err == nil {
		var aptPkgs []string
		wantMSF := false
		for _, m := range missing {
			if m.Binary == "msfconsole" {
				wantMSF = true
			}
			if m.AptPkg != "" {
				aptPkgs = append(aptPkgs, m.AptPkg)
			}
		}
		if len(aptPkgs) > 0 {
			canApt := os.Geteuid() == 0 || sudoPassword != ""
			if !canApt {
				if _, err := exec.LookPath("sudo"); err == nil && exec.Command("sudo", "-n", "true").Run() == nil {
					canApt = true
				}
			}
			if !canApt {
				addLog("[toolkit] skipping apt install for [%s] (enter WSL sudo password in Tools UI or run scripts/bootstrap-toolkit.sh)", strings.Join(aptPkgs, " "))
			} else {
				_ = runAptCommand(sudoPassword, addLog, "apt-get", "update", "-qq")
				// Install each apt package individually so one unavailable pkg (e.g. metasploit-framework on Ubuntu) doesn't block the rest.
				for _, pkg := range aptPkgs {
					ok := runAptCommand(sudoPassword, addLog, "apt-get", "install", "-y", "-qq", pkg)
					if !ok && pkg == "metasploit-framework" && wantMSF {
						addLog("[toolkit] apt metasploit-framework unavailable; trying official Rapid7 omnibus installer...")
						installMetasploitOmnibus(sudoPassword, addLog)
					}
				}
			}
		}
	} else if _, err := exec.LookPath("brew"); err == nil {
		// 2. macOS Homebrew
		var brewPkgs []string
		for _, m := range missing {
			if m.BrewPkg != "" {
				brewPkgs = append(brewPkgs, m.BrewPkg)
			}
		}
		if len(brewPkgs) > 0 {
			runToolkitInstall(addLog, "brew", append([]string{"install"}, brewPkgs...)...)
		}
	}

	// 3. Go-based security tools (works without root, installs into ~/go/bin)
	if goBin, err := exec.LookPath("go"); err == nil {
		for _, m := range missing {
			if m.GoPkg == "" || isToolItemInstalled(m) {
				continue
			}
			addLog("[toolkit] installing %s via go install %s", m.Binary, m.GoPkg)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			cmd := exec.CommandContext(ctx, goBin, "install", m.GoPkg)
			if out, err := cmd.CombinedOutput(); err != nil {
				addLog("[toolkit] go install %s failed: %v (%s)", m.Binary, err, strings.TrimSpace(string(out)))
			} else {
				addLog("[toolkit] installed %s", m.Binary)
			}
			cancel()
		}
	}

	// 4. Python pip/pipx tools (works without root, installs into ~/.local/bin)
	pipBin, _ := exec.LookPath("pip3")
	if pipBin == "" {
		pipBin, _ = exec.LookPath("pip")
	}
	pipxBin, _ := exec.LookPath("pipx")
	for _, m := range missing {
		if m.PipPkg == "" || isToolItemInstalled(m) {
			continue
		}
		if pipxBin != "" {
			addLog("[toolkit] installing %s via pipx install %s", m.Binary, m.PipPkg)
			runToolkitInstall(addLog, pipxBin, "install", m.PipPkg)
		} else if pipBin != "" {
			addLog("[toolkit] installing %s via pip install --user %s", m.Binary, m.PipPkg)
			runToolkitInstall(addLog, pipBin, "install", "--user", "--break-system-packages", "-q", m.PipPkg)
		}
	}
	return logs
}

func runAptCommand(sudoPassword string, addLog func(string, ...any), args ...string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		cmd = exec.CommandContext(ctx, args[0], args[1:]...)
	} else if sudoPassword != "" {
		full := append([]string{"-S", "-p", ""}, args...)
		cmd = exec.CommandContext(ctx, "sudo", full...)
		cmd.Stdin = strings.NewReader(sudoPassword + "\n")
	} else {
		full := append([]string{"-n"}, args...)
		cmd = exec.CommandContext(ctx, "sudo", full...)
	}
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	out, err := cmd.CombinedOutput()
	if err != nil {
		addLog("[toolkit] %s failed: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		return false
	}
	addLog("[toolkit] %s completed", strings.Join(args, " "))
	return true
}

func installMetasploitOmnibus(sudoPassword string, addLog func(string, ...any)) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	script := "curl -fsSL https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb -o /tmp/msfinstall && chmod 755 /tmp/msfinstall && /tmp/msfinstall && rm -f /tmp/msfinstall"
	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		cmd = exec.CommandContext(ctx, "sh", "-c", script)
	} else if sudoPassword != "" {
		cmd = exec.CommandContext(ctx, "sudo", "-S", "-p", "", "sh", "-c", script)
		cmd.Stdin = strings.NewReader(sudoPassword + "\n")
	} else {
		cmd = exec.CommandContext(ctx, "sudo", "-n", "sh", "-c", script)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		addLog("[toolkit] metasploit installer failed: %v (%s)", err, strings.TrimSpace(string(out)))
		return
	}
	addLog("[toolkit] installed msfconsole via Rapid7 omnibus installer")
}

func runToolkitInstall(addLog func(string, ...any), bin string, args ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	addLog("[toolkit] running: %s %s", bin, strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	if out, err := cmd.CombinedOutput(); err != nil {
		addLog("[toolkit] %s failed: %v (%s)", bin, err, strings.TrimSpace(string(out)))
		return
	}
	addLog("[toolkit] %s completed", bin)
}
