package server

import (
	"context"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ToolkitItem defines a core authorized security-assessment CLI tool.
type ToolkitItem struct {
	Binary  string
	AptPkg  string
	BrewPkg string
	GoPkg   string
}

// DefaultToolkit is the curated baseline ethical-hacking & security-assessment toolkit.
var DefaultToolkit = []ToolkitItem{
	{Binary: "curl", AptPkg: "curl", BrewPkg: "curl"},
	{Binary: "python3", AptPkg: "python3", BrewPkg: "python3"},
	{Binary: "jq", AptPkg: "jq", BrewPkg: "jq"},
	{Binary: "whois", AptPkg: "whois", BrewPkg: "whois"},
	{Binary: "dig", AptPkg: "dnsutils", BrewPkg: "bind"},
	{Binary: "nmap", AptPkg: "nmap", BrewPkg: "nmap"},
	{Binary: "sqlmap", AptPkg: "sqlmap", BrewPkg: "sqlmap"},
	{Binary: "nikto", AptPkg: "nikto", BrewPkg: "nikto"},
	{Binary: "whatweb", AptPkg: "whatweb"},
	{Binary: "ffuf", AptPkg: "ffuf", BrewPkg: "ffuf", GoPkg: "github.com/ffuf/ffuf/v2@latest"},
	{Binary: "gobuster", AptPkg: "gobuster", BrewPkg: "gobuster", GoPkg: "github.com/OJ/gobuster/v3@latest"},
	{Binary: "subfinder", BrewPkg: "subfinder", GoPkg: "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"},
	{Binary: "httpx", BrewPkg: "httpx", GoPkg: "github.com/projectdiscovery/httpx/cmd/httpx@latest"},
	{Binary: "dnsx", GoPkg: "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"},
	{Binary: "nuclei", BrewPkg: "nuclei", GoPkg: "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
}

// prependUserToolDirs adds ~/go/bin and ~/.local/bin to PATH so installed tools
// are immediately discoverable by the server and agent subprocesses.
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
	} {
		if !strings.Contains(cur, dir) {
			extra = append(extra, dir)
		}
	}
	if len(extra) > 0 {
		_ = os.Setenv("PATH", strings.Join(extra, string(os.PathListSeparator))+string(os.PathListSeparator)+cur)
	}
}

func isToolInstalled(binary string) bool {
	_, err := exec.LookPath(binary)
	return err == nil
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
		ensureToolkit(DefaultToolkit)
	}()
}

func ensureToolkit(items []ToolkitItem) {
	var installed []string
	var missing []ToolkitItem
	for _, item := range items {
		if isToolInstalled(item.Binary) {
			installed = append(installed, item.Binary)
		} else {
			missing = append(missing, item)
		}
	}
	log.Printf("[toolkit] baseline check: %d/%d already installed (skipped: %s)", len(installed), len(items), strings.Join(installed, ", "))
	if len(missing) == 0 {
		return
	}

	var missingNames []string
	for _, m := range missing {
		missingNames = append(missingNames, m.Binary)
	}
	log.Printf("[toolkit] missing %d tool(s): %s", len(missing), strings.Join(missingNames, ", "))

	if runtime.GOOS == "windows" {
		log.Printf("[toolkit] Windows host detected; install missing tools in WSL or Docker")
		return
	}

	// 1. Apt-based Linux (root or passwordless sudo)
	if _, err := exec.LookPath("apt-get"); err == nil {
		var aptPkgs []string
		for _, m := range missing {
			if m.AptPkg != "" {
				aptPkgs = append(aptPkgs, m.AptPkg)
			}
		}
		if len(aptPkgs) > 0 {
			if os.Geteuid() == 0 {
				runToolkitInstall("apt-get", append([]string{"install", "-y", "-qq"}, aptPkgs...)...)
			} else if _, err := exec.LookPath("sudo"); err == nil {
				if exec.Command("sudo", "-n", "true").Run() == nil {
					runToolkitInstall("sudo", append([]string{"-n", "apt-get", "install", "-y", "-qq"}, aptPkgs...)...)
				} else {
					log.Printf("[toolkit] skipping apt install for [%s] (requires root or passwordless sudo; run scripts/bootstrap-toolkit.sh)", strings.Join(aptPkgs, " "))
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
			runToolkitInstall("brew", append([]string{"install"}, brewPkgs...)...)
		}
	}

	// 3. Go-based security tools (works without root, installs into ~/go/bin)
	if goBin, err := exec.LookPath("go"); err == nil {
		for _, m := range missing {
			if m.GoPkg == "" || isToolInstalled(m.Binary) {
				continue
			}
			log.Printf("[toolkit] installing %s via go install %s", m.Binary, m.GoPkg)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			cmd := exec.CommandContext(ctx, goBin, "install", m.GoPkg)
			if out, err := cmd.CombinedOutput(); err != nil {
				log.Printf("[toolkit] go install %s failed: %v (%s)", m.Binary, err, strings.TrimSpace(string(out)))
			} else {
				log.Printf("[toolkit] installed %s", m.Binary)
			}
			cancel()
		}
	}
}

func runToolkitInstall(bin string, args ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	log.Printf("[toolkit] running: %s %s", bin, strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("[toolkit] %s failed: %v (%s)", bin, err, strings.TrimSpace(string(out)))
		return
	}
	log.Printf("[toolkit] %s completed", bin)
}

