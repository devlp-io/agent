package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const settingSudoPassword = "sudo_password"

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
	Script      string `json:"script,omitempty"`
}

// ToolkitItemStatus describes live availability of one ToolkitItem on the host.
type ToolkitItemStatus struct {
	Binary       string `json:"binary"`
	Category     string `json:"category"`
	Description  string `json:"description"`
	Installed    bool   `json:"installed"`
	Source       string `json:"source"`
	ResolvedPath string `json:"resolved_path,omitempty"`
}

// DefaultToolkit is the curated red-team, pentesting, and wordlist toolkit.
var DefaultToolkit = []ToolkitItem{
	// Core utilities & DNS
	{Binary: "curl", Category: "Core", Description: "HTTP client & payload transfer", AptPkg: "curl", BrewPkg: "curl"},
	{Binary: "python3", Category: "Core", Description: "Python runtime for exploit & PoC scripts", AptPkg: "python3", BrewPkg: "python3"},
	{Binary: "jq", Category: "Core", Description: "JSON processor for API telemetry", AptPkg: "jq", BrewPkg: "jq"},
	{Binary: "playwright-cli", Category: "Core", Description: "Headless browser automation & JS challenge solver", Script: `npm install -g @playwright/cli@latest && export PATH="$HOME/.local/node/bin:$PATH" && playwright-cli install chromium`},
	{Binary: "whois", Category: "Recon", Description: "Domain & IP ownership lookup", AptPkg: "whois", BrewPkg: "whois"},
	{Binary: "dig", Category: "Recon", Description: "DNS record & zone enumeration", AptPkg: "dnsutils", BrewPkg: "bind"},
	// Network & service scanning
	{Binary: "nmap", Category: "Network", Description: "Port, service, and NSE vulnerability scanner", AptPkg: "nmap", BrewPkg: "nmap"},
	{Binary: "masscan", Category: "Network", Description: "High-speed asynchronous TCP port scanner", AptPkg: "masscan", BrewPkg: "masscan"},
	{Binary: "naabu", Category: "Network", Description: "Fast port scanner integrated with ProjectDiscovery", GoPkg: "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest", Script: `mkdir -p "$HOME/.local/bin" && ARCH=$(uname -m) && ([ "$ARCH" = "aarch64" ] && PARCH="arm64" || PARCH="amd64") && VER=$(curl -fsSL https://api.github.com/repos/projectdiscovery/naabu/releases/latest | grep -oE '"tag_name":[[:space:]]*"v[^"]+"' | head -1 | cut -d'"' -f4 | sed 's/^v//') && curl -fsSL "https://github.com/projectdiscovery/naabu/releases/download/v${VER}/naabu_${VER}_linux_${PARCH}.zip" -o /tmp/naabu.zip && unzip -oq /tmp/naabu.zip naabu -d "$HOME/.local/bin" && chmod +x "$HOME/.local/bin/naabu" && rm -f /tmp/naabu.zip`},
	{Binary: "sslscan", Category: "Network", Description: "TLS/SSL cipher and certificate auditor", AptPkg: "sslscan", BrewPkg: "sslscan"},
	{Binary: "tcpdump", Category: "Network", Description: "Packet capture & network traffic analyzer", AptPkg: "tcpdump", BrewPkg: "tcpdump"},
	{Binary: "smbclient", Category: "Network", Description: "SMB/CIFS share enumeration & access client", AptPkg: "smbclient"},
	{Binary: "enum4linux", Category: "Network", Description: "Windows/Samba RPC & SMB enumeration", AptPkg: "enum4linux", Script: `mkdir -p "$HOME/.local/bin" && curl -fsSL https://raw.githubusercontent.com/CiscoCXSecurity/enum4linux/master/enum4linux.pl -o "$HOME/.local/bin/enum4linux" && chmod +x "$HOME/.local/bin/enum4linux"`},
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
	{Binary: "amass", Category: "Web Recon", Description: "In-depth attack-surface mapping & passive/active subdomain enumeration", AptPkg: "amass", BrewPkg: "amass", GoPkg: "github.com/owasp-amass/amass/v4/cmd/amass@latest"},
	{Binary: "testssl.sh", Category: "Network", Description: "Deep TLS/SSL configuration, cipher & known-vulnerability auditor (Heartbleed, POODLE, ROBOT, etc.)", Script: `mkdir -p "$HOME/.local/share" "$HOME/.local/bin" && (git -C "$HOME/.local/share/testssl.sh" pull -q || git clone --depth 1 https://github.com/drwetter/testssl.sh.git "$HOME/.local/share/testssl.sh") && printf '#!/usr/bin/env sh\nexec "%s/.local/share/testssl.sh/testssl.sh" "$@"\n' "$HOME" > "$HOME/.local/bin/testssl.sh" && chmod +x "$HOME/.local/bin/testssl.sh"`},
	// Secrets & source exposure
	{Binary: "gitleaks", Category: "Secrets", Description: "Git history, filesystem & CI log secret/API-key scanner", AptPkg: "gitleaks", BrewPkg: "gitleaks", GoPkg: "github.com/gitleaks/gitleaks/v8@latest"},
	{Binary: "trufflehog", Category: "Secrets", Description: "Deep secret scanner with live credential verification across git, filesystems, S3 & Docker images", BrewPkg: "trufflehog", Script: `mkdir -p "$HOME/.local/share" "$HOME/.local/bin" && (git -C "$HOME/.local/share/trufflehog" pull -q || git clone --depth 1 https://github.com/trufflesecurity/trufflehog.git "$HOME/.local/share/trufflehog") && (cd "$HOME/.local/share/trufflehog" && go build -o "$HOME/.local/bin/trufflehog" .)`},
	// API, GraphQL & token testing
	{Binary: "arjun", Category: "API Testing", Description: "HTTP parameter discovery fuzzer (hidden GET/POST/JSON/headers params)", PipPkg: "arjun"},
	{Binary: "jwt_tool", Category: "API Testing", Description: "JSON Web Token tester: algorithm confusion (alg=none/RS256->HS256), weak-secret cracking, claim tampering", Script: `mkdir -p "$HOME/.local/share" "$HOME/.local/bin" && (git -C "$HOME/.local/share/jwt_tool" pull -q || git clone --depth 1 https://github.com/ticarpi/jwt_tool.git "$HOME/.local/share/jwt_tool") && pip3 install --user --break-system-packages -q -r "$HOME/.local/share/jwt_tool/requirements.txt" 2>/dev/null; printf '#!/usr/bin/env sh\nexec python3 "%s/.local/share/jwt_tool/jwt_tool.py" "$@"\n' "$HOME" > "$HOME/.local/bin/jwt_tool" && chmod +x "$HOME/.local/bin/jwt_tool"`},
	{Binary: "graphql-cop", Category: "API Testing", Description: "GraphQL security scanner: introspection exposure, batching abuse, field-suggestion & DoS checks", Script: `mkdir -p "$HOME/.local/share" "$HOME/.local/bin" && (git -C "$HOME/.local/share/graphql-cop" pull -q || git clone --depth 1 https://github.com/dolevf/graphql-cop.git "$HOME/.local/share/graphql-cop") && pip3 install --user --break-system-packages -q -r "$HOME/.local/share/graphql-cop/requirements.txt" 2>/dev/null; printf '#!/usr/bin/env sh\nexec python3 "%s/.local/share/graphql-cop/graphql-cop.py" "$@"\n' "$HOME" > "$HOME/.local/bin/graphql-cop" && chmod +x "$HOME/.local/bin/graphql-cop"`},
	// Cloud attack surface
	{Binary: "cloud_enum", Category: "Cloud", Description: "Multi-cloud (AWS/Azure/GCP) public resource & storage bucket name enumerator", Script: `mkdir -p "$HOME/.local/share" "$HOME/.local/bin" && (git -C "$HOME/.local/share/cloud_enum" pull -q || git clone --depth 1 https://github.com/initstring/cloud_enum.git "$HOME/.local/share/cloud_enum") && pip3 install --user --break-system-packages -q -r "$HOME/.local/share/cloud_enum/requirements.txt" 2>/dev/null; printf '#!/usr/bin/env sh\nexec python3 "%s/.local/share/cloud_enum/cloud_enum.py" "$@"\n' "$HOME" > "$HOME/.local/bin/cloud_enum" && chmod +x "$HOME/.local/bin/cloud_enum"`},
	{Binary: "s3scanner", Category: "Cloud", Description: "AWS S3 bucket existence, permission & public object listing scanner", GoPkg: "github.com/sa7mon/s3scanner@latest"},
	{Binary: "trivy", Category: "Cloud", Description: "Container image, filesystem, Git repo & IaC (Terraform/K8s) misconfiguration & CVE scanner", AptPkg: "trivy", BrewPkg: "trivy", Script: `mkdir -p "$HOME/.local/bin" && curl -fsSL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b "$HOME/.local/bin"`},
	// Fuzzing, vulnerability scanning & exploitation
	{Binary: "ffuf", Category: "Fuzzing", Description: "Fast web fuzzer for paths, vhosts, and params", AptPkg: "ffuf", BrewPkg: "ffuf", GoPkg: "github.com/ffuf/ffuf/v2@latest"},
	{Binary: "gobuster", Category: "Fuzzing", Description: "Directory, DNS, and vhost brute-forcer", AptPkg: "gobuster", BrewPkg: "gobuster", GoPkg: "github.com/OJ/gobuster/v3@latest"},
	{Binary: "feroxbuster", Category: "Fuzzing", Description: "Recursive content & directory discovery", AptPkg: "feroxbuster", BrewPkg: "feroxbuster", Script: `mkdir -p "$HOME/.local/bin" && ARCH=$(uname -m); if [ "$ARCH" = "aarch64" ]; then URL="https://github.com/epi052/feroxbuster/releases/latest/download/aarch64-linux-feroxbuster.tar.gz"; else URL="https://github.com/epi052/feroxbuster/releases/latest/download/x86_64-linux-feroxbuster.tar.gz"; fi && curl -fsSL "$URL" | tar -xz -C "$HOME/.local/bin" feroxbuster && chmod +x "$HOME/.local/bin/feroxbuster"`},
	{Binary: "nikto", Category: "Web Vuln", Description: "Web server misconfiguration & dangerous file scanner", AptPkg: "nikto", BrewPkg: "nikto"},
	{Binary: "nuclei", Category: "Web Vuln", Description: "Template-based CVE & misconfiguration scanner", BrewPkg: "nuclei", GoPkg: "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
	{Binary: "sqlmap", Category: "Exploitation", Description: "Automated SQL injection detection & exploitation", AptPkg: "sqlmap", BrewPkg: "sqlmap"},
	{Binary: "commix", Category: "Exploitation", Description: "Automated OS command injection exploiter", AptPkg: "commix", Script: `mkdir -p "$HOME/.local/share" "$HOME/.local/bin" && (git -C "$HOME/.local/share/commix" pull -q || git clone --depth 1 https://github.com/commixproject/commix.git "$HOME/.local/share/commix") && printf '#!/usr/bin/env sh\nexec python3 "%s/.local/share/commix/commix.py" "$@"\n' "$HOME" > "$HOME/.local/bin/commix" && chmod +x "$HOME/.local/bin/commix"`},
	{Binary: "dalfox", Category: "Exploitation", Description: "XSS parameter analyzer & payload scanner", GoPkg: "github.com/hahwul/dalfox/v2@latest"},
	{Binary: "interactsh-client", Category: "Exploitation", Description: "OOB interaction client for SSRF, XXE & blind RCE", GoPkg: "github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"},
	{Binary: "msfconsole", Category: "Exploitation", Description: "Metasploit Framework console & exploit modules", AptPkg: "metasploit-framework", BrewPkg: "metasploit"},
	// Red Team / AD / Pivoting / Reverse Engineering
	{Binary: "impacket-secretsdump", Category: "Red Team / AD", Description: "Impacket AD, SMB, Kerberos & credential suite", AptPkg: "impacket-scripts", PipPkg: "impacket", Script: `if command -v secretsdump.py >/dev/null 2>&1; then mkdir -p "$HOME/.local/bin" && ln -sf "$(command -v secretsdump.py)" "$HOME/.local/bin/impacket-secretsdump"; fi`},
	{Binary: "nxc", Category: "Red Team / AD", Description: "NetExec (CrackMapExec) AD & service exploitation", PipPkg: "git+https://github.com/Pennyw0rth/NetExec"},
	{Binary: "responder", Category: "Red Team / AD", Description: "LLMNR/NBT-NS/MDNS poisoner & relay capture", AptPkg: "responder", Script: `mkdir -p "$HOME/.local/share" "$HOME/.local/bin" && (git -C "$HOME/.local/share/responder" pull -q || git clone --depth 1 https://github.com/lgandx/Responder.git "$HOME/.local/share/responder") && printf '#!/usr/bin/env sh\nexec python3 "%s/.local/share/responder/Responder.py" "$@"\n' "$HOME" > "$HOME/.local/bin/responder" && chmod +x "$HOME/.local/bin/responder"`},
	{Binary: "kerbrute", Category: "Red Team / AD", Description: "Kerberos pre-auth username enumeration & password spraying (no lockout-triggering bind)", GoPkg: "github.com/ropnop/kerbrute@latest"},
	{Binary: "bloodhound-python", Category: "Red Team / AD", Description: "Active Directory BloodHound data collector (ingestor) via LDAP/SMB, no .NET/Windows host required", PipPkg: "bloodhound"},
	{Binary: "chisel", Category: "Pivoting", Description: "Fast TCP/UDP tunnel & SOCKS proxy over HTTP", GoPkg: "github.com/jpillora/chisel@latest"},
	{Binary: "socat", Category: "Pivoting", Description: "Bidirectional socket relay & port forwarder", AptPkg: "socat", BrewPkg: "socat"},
	{Binary: "r2", Category: "Reverse Eng", Description: "Radare2 binary disassembly & analysis", AptPkg: "radare2", BrewPkg: "radare2"},
	{Binary: "binwalk", Category: "Reverse Eng", Description: "Firmware & binary blob extractor", AptPkg: "binwalk", BrewPkg: "binwalk"},
	{Binary: "gdb", Category: "Reverse Eng", Description: "GNU debugger for binary & exploit analysis", AptPkg: "gdb", BrewPkg: "gdb"},
	{Binary: "rea", Category: "Reverse Eng", Description: "REA (Reverse Engineer Anything, morluto/rea) CLI & MCP server for APKs, binaries, and JS bundles", Script: `mkdir -p "$HOME/.local/bin" && npm install -g rea-agents@latest && ln -sf "$(npm prefix -g)/bin/rea" "$HOME/.local/bin/rea"`},
	// Android / APK Pentesting & Mobile Reverse Engineering
	{Binary: "java", Category: "Mobile / APK", Description: "OpenJDK JDK 21 runtime (java, javac, keytool, jar) for APK build/signing", AptPkg: "default-jdk-headless", BrewPkg: "openjdk", Script: `mkdir -p "$HOME/.local/share/jdk" "$HOME/.local/bin" && ARCH=$(uname -m) && ([ "$ARCH" = "aarch64" ] && JARCH="aarch64" || JARCH="x64") && curl -fsSL "https://api.adoptium.net/v3/binary/latest/21/ga/linux/${JARCH}/jdk/hotspot/normal/eclipse" -o /tmp/jdk21.tar.gz && tar -xzf /tmp/jdk21.tar.gz -C "$HOME/.local/share/jdk" --strip-components=1 && for b in java javac jar jarsigner keytool; do ln -sf "$HOME/.local/share/jdk/bin/$b" "$HOME/.local/bin/$b"; done && rm -f /tmp/jdk21.tar.gz`},
	{Binary: "javac", Category: "Mobile / APK", Description: "Java compiler (JDK 21) for building Android PoC & instrumentation classes", AptPkg: "default-jdk-headless", BrewPkg: "openjdk", Script: `mkdir -p "$HOME/.local/share/jdk" "$HOME/.local/bin" && ARCH=$(uname -m) && ([ "$ARCH" = "aarch64" ] && JARCH="aarch64" || JARCH="x64") && curl -fsSL "https://api.adoptium.net/v3/binary/latest/21/ga/linux/${JARCH}/jdk/hotspot/normal/eclipse" -o /tmp/jdk21.tar.gz && tar -xzf /tmp/jdk21.tar.gz -C "$HOME/.local/share/jdk" --strip-components=1 && for b in java javac jar jarsigner keytool; do ln -sf "$HOME/.local/share/jdk/bin/$b" "$HOME/.local/bin/$b"; done && rm -f /tmp/jdk21.tar.gz`},
	{Binary: "d8", Category: "Mobile / APK", Description: "Android R8/D8 DEX compiler (.class -> classes.dex) with android-34 API stub", Script: `mkdir -p "$HOME/.local/share/android-sdk" "$HOME/.local/bin" && curl -fsSL "https://dl.google.com/android/maven2/com/android/tools/r8/8.7.18/r8-8.7.18.jar" -o "$HOME/.local/share/android-sdk/r8.jar" && printf '#!/usr/bin/env sh\nexec java -cp "%s/.local/share/android-sdk/r8.jar" com.android.tools.r8.D8 "$@"\n' "$HOME" > "$HOME/.local/bin/d8" && chmod +x "$HOME/.local/bin/d8" && ([ -s "$HOME/.local/share/android-sdk/android.jar" ] || curl -fsSL "https://github.com/Sable/android-platforms/raw/master/android-34/android.jar" -o "$HOME/.local/share/android-sdk/android.jar")`},
	{Binary: "baksmali", Category: "Mobile / APK", Description: "DEX to Smali disassembler for dropping compiled Java classes into APKs", Script: `mkdir -p "$HOME/.local/share" "$HOME/.local/bin" && curl -fsSL "https://bitbucket.org/JesusFreke/smali/downloads/baksmali-2.5.2.jar" -o "$HOME/.local/share/baksmali.jar" && printf '#!/usr/bin/env sh\nexec java -jar "%s/.local/share/baksmali.jar" "$@"\n' "$HOME" > "$HOME/.local/bin/baksmali" && chmod +x "$HOME/.local/bin/baksmali"`},
	{Binary: "smali", Category: "Mobile / APK", Description: "Smali to DEX assembler for Android bytecode patching", Script: `mkdir -p "$HOME/.local/share" "$HOME/.local/bin" && curl -fsSL "https://bitbucket.org/JesusFreke/smali/downloads/smali-2.5.2.jar" -o "$HOME/.local/share/smali.jar" && printf '#!/usr/bin/env sh\nexec java -jar "%s/.local/share/smali.jar" "$@"\n' "$HOME" > "$HOME/.local/bin/smali" && chmod +x "$HOME/.local/bin/smali"`},
	{Binary: "bundletool", Category: "Mobile / APK", Description: "Google Android App Bundle (.aab / .apks split APK) conversion tool", Script: `mkdir -p "$HOME/.local/share" "$HOME/.local/bin" && BVER=$(curl -fsSL https://api.github.com/repos/google/bundletool/releases/latest | grep -oE '"tag_name":[[:space:]]*"[^"]+"' | head -1 | cut -d'"' -f4) && curl -fsSL "https://github.com/google/bundletool/releases/download/${BVER}/bundletool-all-${BVER}.jar" -o "$HOME/.local/share/bundletool.jar" && printf '#!/usr/bin/env sh\nexec java -jar "%s/.local/share/bundletool.jar" "$@"\n' "$HOME" > "$HOME/.local/bin/bundletool" && chmod +x "$HOME/.local/bin/bundletool"`},
	{Binary: "apktool", Category: "Mobile / APK", Description: "APK resource decoder, smali disassembler & rebuild tool", AptPkg: "apktool", BrewPkg: "apktool", Script: `mkdir -p "$HOME/.local/bin" && VER=$(curl -fsSL https://api.github.com/repos/iBotPeaches/Apktool/releases/latest | grep -oE '"tag_name":[[:space:]]*"v[^"]+"' | head -1 | cut -d'"' -f4 | sed 's/^v//') && curl -fsSL "https://github.com/iBotPeaches/Apktool/releases/download/v${VER}/apktool_${VER}.jar" -o "$HOME/.local/bin/apktool.jar" && printf '#!/usr/bin/env sh\nexec java -jar "%s/.local/bin/apktool.jar" "$@"\n' "$HOME" > "$HOME/.local/bin/apktool" && chmod +x "$HOME/.local/bin/apktool"`},
	{Binary: "jadx", Category: "Mobile / APK", Description: "Dex to Java/Kotlin decompiler for APK static inspection", BrewPkg: "jadx", Script: `mkdir -p "$HOME/.local/share/jadx" "$HOME/.local/bin" && VER=$(curl -fsSL https://api.github.com/repos/skylot/jadx/releases/latest | grep -oE '"tag_name":[[:space:]]*"v[^"]+"' | head -1 | cut -d'"' -f4 | sed 's/^v//') && curl -fsSL "https://github.com/skylot/jadx/releases/download/v${VER}/jadx-${VER}.zip" -o /tmp/jadx.zip && unzip -oq /tmp/jadx.zip -d "$HOME/.local/share/jadx" && chmod +x "$HOME/.local/share/jadx/bin/"* && ln -sf "$HOME/.local/share/jadx/bin/jadx" "$HOME/.local/bin/jadx" && ln -sf "$HOME/.local/share/jadx/bin/jadx-cli" "$HOME/.local/bin/jadx-cli" 2>/dev/null || true && rm -f /tmp/jadx.zip`},
	{Binary: "adb", Category: "Mobile / APK", Description: "Android Debug Bridge for device & emulator interaction", AptPkg: "adb", BrewPkg: "android-platform-tools", Script: `mkdir -p "$HOME/.local/share/android-sdk" "$HOME/.local/bin" && curl -fsSL "https://dl.google.com/android/repository/platform-tools-latest-linux.zip" -o /tmp/pt.zip && unzip -oq /tmp/pt.zip -d "$HOME/.local/share/android-sdk" && chmod +x "$HOME/.local/share/android-sdk/platform-tools/adb" && ln -sf "$HOME/.local/share/android-sdk/platform-tools/adb" "$HOME/.local/bin/adb" && rm -f /tmp/pt.zip`},
	{Binary: "apksigner", Category: "Mobile / APK", Description: "Android APK v1/v2/v3 signing & signature verification", AptPkg: "apksigner", BrewPkg: "android-commandlinetools"},
	{Binary: "zipalign", Category: "Mobile / APK", Description: "APK archive alignment utility for rebuilt packages", AptPkg: "zipalign"},
	{Binary: "androguard", Category: "Mobile / APK", Description: "Python Android APK/DEX/AXML analyzer", PipPkg: "androguard", Script: `pipx install androguard || python3 -m pip install --user --break-system-packages androguard`},
	{Binary: "frida", Category: "Mobile / APK", Description: "Dynamic binary instrumentation toolkit for runtime hooking", PipPkg: "frida-tools", Script: `pipx install frida-tools || python3 -m pip install --user --break-system-packages frida-tools`},
	{Binary: "objection", Category: "Mobile / APK", Description: "Runtime mobile exploration powered by Frida", PipPkg: "objection", Script: `pipx install objection || python3 -m pip install --user --break-system-packages objection`},
	{Binary: "sqlite3", Category: "Mobile / APK", Description: "SQLite CLI for inspecting local mobile app databases", AptPkg: "sqlite3", BrewPkg: "sqlite"},
	// Auth & credential testing
	{Binary: "hydra", Category: "Credentials", Description: "Fast network login brute-forcer", AptPkg: "hydra", BrewPkg: "hydra"},
	{Binary: "john", Category: "Credentials", Description: "John the Ripper password hash cracker", AptPkg: "john", BrewPkg: "john-jumbo"},
	{Binary: "hashcat", Category: "Credentials", Description: "GPU/CPU password recovery & hash cracker", AptPkg: "hashcat", BrewPkg: "hashcat"},
	// Wordlists
	{Binary: "seclists", Category: "Wordlists", Description: "SecLists discovery, fuzzing & password wordlists", Path: "/usr/share/seclists", AptPkg: "seclists", BrewPkg: "seclists", Script: `mkdir -p "$HOME/wordlists" && (git -C "$HOME/wordlists/seclists" pull -q || git clone --depth 1 https://github.com/danielmiessler/SecLists.git "$HOME/wordlists/seclists")`},
	{Binary: "dirb-wordlists", Category: "Wordlists", Description: "Standard web path wordlists (dirb's common/big/small.txt)", Path: "/usr/share/dirb/wordlists/common.txt", AptPkg: "dirb", Script: `mkdir -p "$HOME/wordlists/dirb" && (git -C "$HOME/wordlists/_dirb_src" pull -q || git clone --depth 1 https://github.com/digination/dirbuster-ng.git "$HOME/wordlists/_dirb_src" 2>/dev/null); if [ -d "$HOME/wordlists/_dirb_src/wordlists" ]; then cp "$HOME/wordlists/_dirb_src/wordlists"/*.txt "$HOME/wordlists/dirb/" 2>/dev/null; fi; ls "$HOME/wordlists/dirb/common.txt" >/dev/null 2>&1 || (mkdir -p "$HOME/wordlists/dirb" && cp /usr/share/seclists/Discovery/Web-Content/common.txt "$HOME/wordlists/dirb/common.txt" 2>/dev/null)`},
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
		filepath.Join(home, ".local", "node", "bin"),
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

func resolveToolItemPath(item ToolkitItem) string {
	if item.Path != "" {
		if _, err := os.Stat(item.Path); err == nil {
			return item.Path
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		switch item.Binary {
		case "seclists":
			p := filepath.Join(home, "wordlists", "seclists")
			if _, err := os.Stat(p); err == nil {
				return p
			}
		case "dirb-wordlists":
			p := filepath.Join(home, "wordlists", "dirb", "common.txt")
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	if item.Binary != "" {
		if p, err := exec.LookPath(item.Binary); err == nil {
			return p
		}
		if item.Binary == "impacket-secretsdump" {
			if p, err := exec.LookPath("secretsdump.py"); err == nil {
				return p
			}
		}
	}
	return ""
}

func isToolItemInstalled(item ToolkitItem) bool {
	return resolveToolItemPath(item) != ""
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
	if item.Script != "" {
		srcs = append(srcs, "script")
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
		resolved := resolveToolItemPath(item)
		ok := resolved != ""
		if ok {
			installed = append(installed, item.Binary)
		} else {
			missing = append(missing, item.Binary)
		}
		items = append(items, ToolkitItemStatus{
			Binary:       item.Binary,
			Category:     item.Category,
			Description:  item.Description,
			Installed:    ok,
			Source:       itemInstallSource(item),
			ResolvedPath: resolved,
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
	canApt := false
	if _, err := exec.LookPath("apt-get"); err == nil {
		var aptPkgs []string
		wantMSF := false
		wantPip := false
		for _, m := range missing {
			if m.Binary == "msfconsole" {
				wantMSF = true
			}
			if m.PipPkg != "" {
				wantPip = true
			}
			if m.AptPkg != "" {
				aptPkgs = append(aptPkgs, m.AptPkg)
			}
		}
		canApt = os.Geteuid() == 0 || sudoPassword != ""
		if !canApt {
			if _, err := exec.LookPath("sudo"); err == nil && exec.Command("sudo", "-n", "true").Run() == nil {
				canApt = true
			}
		}
		if wantPip && canApt {
			if _, err := exec.LookPath("pipx"); err != nil {
				_ = runAptCommand(sudoPassword, addLog, "apt-get", "update", "-qq")
				_ = runAptCommand(sudoPassword, addLog, "apt-get", "install", "-y", "-qq", "python3-pip", "pipx")
			}
		}
		if len(aptPkgs) > 0 {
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

	// 5. Direct script fallbacks (GitHub releases / git clones / standalone scripts in ~/.local/bin & ~/wordlists)
	for _, m := range missing {
		if m.Script == "" || isToolItemInstalled(m) {
			continue
		}
		addLog("[toolkit] installing %s via direct fallback script...", m.Binary)
		runToolkitInstall(addLog, "bash", "-lc", m.Script)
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

func (s *Server) savedSudoPassword() string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return ""
	}
	v, ok, err := s.m.pg.GetSetting(settingSudoPassword)
	if err != nil || !ok {
		return ""
	}
	return v
}

func findRealSudoBinary() string {
	for _, p := range []string{"/usr/bin/sudo", "/bin/sudo"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("sudo"); err == nil {
		return p
	}
	return ""
}

// validateSudoPassword verifies sudo credentials using the real system sudo binary (-S -k).
func validateSudoPassword(ctx context.Context, pw string) (ok bool, user string, errMsg string) {
	if runtime.GOOS == "windows" {
		return false, "", "sudo validation requires Linux / WSL host"
	}
	if os.Geteuid() == 0 {
		return true, "root", "Running as root (no sudo password required)"
	}
	sudoBin := findRealSudoBinary()
	if sudoBin == "" {
		return false, "", "sudo binary not found on host"
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if pw != "" {
		cmd = exec.CommandContext(tctx, sudoBin, "-S", "-k", "-p", "", "id")
		cmd.Stdin = strings.NewReader(pw + "\n")
	} else {
		cmd = exec.CommandContext(tctx, sudoBin, "-n", "id")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		if pw == "" {
			msg = "No sudo password configured and passwordless sudo is not enabled"
		} else if strings.Contains(strings.ToLower(msg), "incorrect password") || strings.Contains(strings.ToLower(msg), "try again") {
			msg = "Incorrect sudo password"
		}
		return false, "", msg
	}
	return true, strings.TrimSpace(string(out)), ""
}

// syncSudoHelper writes a 0700 SUDO_ASKPASS script + PATH-prepended sudo wrapper inside
// <dataDir>/bin when a sudo password is saved, so all agents and tools (Bash, shell_*,
// toolkit installers, custom tools, Strix) can execute sudo commands without exposing the
// password in environment variables or LLM prompts.
func (s *Server) syncSudoFromDB() {
	if s == nil || s.m == nil || runtime.GOOS == "windows" || s.m.dir == "" {
		return
	}
	pw := s.savedSudoPassword()
	binDir := filepath.Join(s.m.dir, "bin")
	askpassPath := filepath.Join(binDir, "askpass")
	wrapperPath := filepath.Join(binDir, "sudo")
	if strings.TrimSpace(pw) == "" {
		_ = os.Remove(askpassPath)
		_ = os.Remove(wrapperPath)
		_ = os.Unsetenv("SUDO_ASKPASS")
		return
	}
	realSudo := findRealSudoBinary()
	if realSudo == "" {
		return
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		log.Printf("[sudo] mkdir %s: %v", binDir, err)
		return
	}
	escaped := strings.ReplaceAll(pw, `'`, `'\''`)
	askScript := fmt.Sprintf("#!/usr/bin/env sh\nprintf '%%s\\n' '%s'\n", escaped)
	if err := os.WriteFile(askpassPath, []byte(askScript), 0o700); err != nil {
		log.Printf("[sudo] write askpass: %v", err)
		return
	}
	wrapperScript := fmt.Sprintf(`#!/usr/bin/env sh
REAL_SUDO=%q
has_stdin=0
use_askpass=1
for a in "$@"; do
  case "$a" in
    -S|-k|-h|-V|--help|--version) has_stdin=1 ;;
  esac
done
if [ "$has_stdin" -eq 1 ]; then
  exec "$REAL_SUDO" "$@"
fi
if [ "$use_askpass" -eq 1 ] && [ -x "${SUDO_ASKPASS:-}" ]; then
  filtered=""
  # Strip -n when operator explicitly configured askpass so non-interactive checks & apt/tools succeed.
  exec "$REAL_SUDO" -A "$@"
fi
exec "$REAL_SUDO" "$@"
`, realSudo)
	// Build argument-safe wrapper that strips -n cleanly via positional shift when askpass is active.
	wrapperScript = fmt.Sprintf(`#!/usr/bin/env sh
REAL_SUDO=%q
for a in "$@"; do
  case "$a" in
    -S|-k|-h|-V|--help|--version) exec "$REAL_SUDO" "$@" ;;
  esac
done
if [ -x "${SUDO_ASKPASS:-}" ]; then
  set -- -A "$@"
  out_args=""
  n=0
  for a in "$@"; do
    if [ "$a" = "-n" ] && [ "$n" -gt 0 ]; then
      continue
    fi
    n=$((n+1))
  done
  # Filter -n cleanly while preserving exact quoting via "$@" reconstruction.
  i=0
  total=$#
  while [ "$i" -lt "$total" ]; do
    arg="$1"
    shift
    i=$((i+1))
    if [ "$arg" != "-n" ]; then
      set -- "$@" "$arg"
    fi
  done
  exec "$REAL_SUDO" "$@"
fi
exec "$REAL_SUDO" "$@"
`, realSudo)
	if err := os.WriteFile(wrapperPath, []byte(wrapperScript), 0o755); err != nil {
		log.Printf("[sudo] write wrapper: %v", err)
		return
	}
	_ = os.Setenv("SUDO_ASKPASS", askpassPath)
	curPath := os.Getenv("PATH")
	if !strings.Contains(curPath, binDir) {
		_ = os.Setenv("PATH", binDir+":"+curPath)
	}
}

func (s *Server) testSudoPassword(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		SudoPassword string `json:"sudo_password"`
	}
	_ = decode(w, r, &req)
	pw := req.SudoPassword
	if pw == "" {
		pw = s.savedSudoPassword()
	}
	ok, user, errMsg := validateSudoPassword(r.Context(), pw)
	if !ok {
		writeJSON(w, 200, map[string]any{"ok": false, "error": errMsg})
		return
	}
	msg := "Sudo credentials verified"
	if user == "root" {
		msg = "Running as root (no sudo password required)"
	}
	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"user":    user,
		"message": msg,
	})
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
