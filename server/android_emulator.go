package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type emulatorHostSpecs struct {
	RAMTotalMB    int  `json:"ram_total_mb"`
	RAMAvailMB    int  `json:"ram_avail_mb"`
	CPUCores      int  `json:"cpu_cores"`
	DiskFreeGB    int  `json:"disk_free_gb"`
	KVMAccessible bool `json:"kvm_accessible"`
}

type emulatorProfileInfo struct {
	ID          string `json:"id"`
	AVDName     string `json:"avd_name"`
	Name        string `json:"name"`
	Tier        string `json:"tier"` // low | small | medium | high
	AndroidVer  string `json:"android_version"`
	API         int    `json:"api"`
	SystemImage string `json:"system_image"`
	PlatformPkg string `json:"platform_pkg"`
	RAMMB       int    `json:"ram_mb"`
	Cores       int    `json:"cores"`
	Width       int    `json:"width"`
	Height      int    `json:"height"`
	DPI         int    `json:"dpi"`
	GooglePlay  bool   `json:"google_play"`
	Rooted      bool   `json:"rooted"`
	Description string `json:"description"`
	Installed   bool   `json:"installed"`
	Compatible  bool   `json:"compatible"`
	Recommended bool   `json:"recommended"`
	CompatNote  string `json:"compat_note,omitempty"`
}

type emulatorStatusResp struct {
	SDKInstalled      bool                  `json:"sdk_installed"`
	EmulatorInstalled bool                  `json:"emulator_installed"`
	KVMAvailable      bool                  `json:"kvm_available"`
	KVMAccessible     bool                  `json:"kvm_accessible"`
	HostSpecs         emulatorHostSpecs     `json:"host_specs"`
	Profiles          []emulatorProfileInfo `json:"profiles"`
	AVDs              []string              `json:"avds"`
	ActiveAVD         string                `json:"active_avd,omitempty"`
	Running           bool                  `json:"running"`
	Serial            string                `json:"serial,omitempty"`
	Device            *androidDeviceInfo    `json:"device,omitempty"`
	Booting           bool                  `json:"booting"`
	SetupRunning      bool                  `json:"setup_running"`
	SetupLog          string                `json:"setup_log,omitempty"`
	Error             string                `json:"error,omitempty"`
}

type emulatorManager struct {
	mu           sync.Mutex
	setupRunning bool
	booting      bool
	activeAVD    string
	setupLog     strings.Builder
	lastErr      string
}

func (e *emulatorManager) appendLog(line string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.setupLog.Len() > 16384 {
		s := e.setupLog.String()
		e.setupLog.Reset()
		e.setupLog.WriteString(s[len(s)-8192:])
	}
	e.setupLog.WriteString(line)
	if !strings.HasSuffix(line, "\n") {
		e.setupLog.WriteByte('\n')
	}
}

func androidSDKRoot() string {
	if v := strings.TrimSpace(os.Getenv("ANDROID_SDK_ROOT")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("ANDROID_HOME")); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "android-sdk")
}

func resolveEmulatorBinary() string {
	sdk := androidSDKRoot()
	for _, cand := range []string{
		filepath.Join(sdk, "emulator", "emulator"),
		filepath.Join(os.Getenv("HOME"), ".local", "bin", "emulator"),
	} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	if p, err := exec.LookPath("emulator"); err == nil {
		return p
	}
	return ""
}

func resolveSDKTool(name string) string {
	sdk := androidSDKRoot()
	for _, cand := range []string{
		filepath.Join(sdk, "cmdline-tools", "latest", "bin", name),
		filepath.Join(os.Getenv("HOME"), ".local", "bin", name),
	} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

func listAVDs() []string {
	avds := make([]string, 0)
	home, _ := os.UserHomeDir()
	avdDir := filepath.Join(home, ".android", "avd")
	entries, err := os.ReadDir(avdDir)
	if err == nil {
		for _, ent := range entries {
			if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".ini") {
				avds = append(avds, strings.TrimSuffix(ent.Name(), ".ini"))
			}
		}
	}
	if len(avds) > 0 {
		return avds
	}
	if bin := resolveEmulatorBinary(); bin != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, bin, "-list-avds").CombinedOutput(); err == nil {
			sc := bufio.NewScanner(strings.NewReader(string(out)))
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line != "" {
					avds = append(avds, line)
				}
			}
		}
	}
	return avds
}

func checkKVM() (available bool, accessible bool) {
	if _, err := os.Stat("/dev/kvm"); err != nil {
		return false, false
	}
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return true, false
	}
	_ = f.Close()
	return true, true
}

func (s *Server) registerEmulatorRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/android/emulator/status", s.androidEmulatorStatus)
	mux.HandleFunc("POST /api/android/emulator/setup", s.androidEmulatorSetup)
	mux.HandleFunc("POST /api/android/emulator/start", s.androidEmulatorStart)
	mux.HandleFunc("POST /api/android/emulator/stop", s.androidEmulatorStop)
	mux.HandleFunc("POST /api/android/emulator/wipe", s.androidEmulatorWipe)
}

func detectHostSpecs(kvmOK bool) emulatorHostSpecs {
	specs := emulatorHostSpecs{
		CPUCores:      runtime.NumCPU(),
		KVMAccessible: kvmOK,
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.Atoi(fields[1])
				switch fields[0] {
				case "MemTotal:":
					specs.RAMTotalMB = kb / 1024
				case "MemAvailable:":
					specs.RAMAvailMB = kb / 1024
				}
			}
		}
	}
	var st syscall.Statfs_t
	if home, err := os.UserHomeDir(); err == nil && syscall.Statfs(home, &st) == nil {
		specs.DiskFreeGB = int((st.Bavail * uint64(st.Bsize)) / (1024 * 1024 * 1024))
	}
	return specs
}

func defaultEmulatorProfiles() []emulatorProfileInfo {
	return []emulatorProfileInfo{
		{
			ID:          "low_aosp_10",
			AVDName:     "somscan_low",
			Name:        "Low-End Compact (Android 10)",
			Tier:        "low",
			AndroidVer:  "10",
			API:         29,
			SystemImage: "system-images;android-29;default;x86_64",
			PlatformPkg: "platforms;android-29",
			RAMMB:       1024,
			Cores:       1,
			Width:       540,
			Height:      960,
			DPI:         240,
			GooglePlay:  false,
			Rooted:      true,
			Description: "Ultra-lightweight 540x960 rooted device for low-RAM PCs.",
		},
		{
			ID:          "small_play_11",
			AVDName:     "somscan_small_play",
			Name:        "Small Phone + Play Store (Android 11)",
			Tier:        "small",
			AndroidVer:  "11",
			API:         30,
			SystemImage: "system-images;android-30;google_apis_playstore;x86_64",
			PlatformPkg: "platforms;android-30",
			RAMMB:       1536,
			Cores:       2,
			Width:       720,
			Height:      1280,
			DPI:         280,
			GooglePlay:  true,
			Rooted:      false,
			Description: "Compact 720p Android 11 with Google Play Store & GMS.",
		},
		{
			ID:          "medium_aosp_11",
			AVDName:     "somscan_avd",
			Name:        "Medium Pentest Phone (Android 11 Rooted)",
			Tier:        "medium",
			AndroidVer:  "11",
			API:         30,
			SystemImage: "system-images;android-30;default;x86_64",
			PlatformPkg: "platforms;android-30",
			RAMMB:       1536,
			Cores:       2,
			Width:       720,
			Height:      1280,
			DPI:         280,
			GooglePlay:  false,
			Rooted:      true,
			Description: "Fast 720p rooted AOSP image with adb root & Frida support.",
		},
		{
			ID:          "medium_gapi_11",
			AVDName:     "somscan_arm64",
			Name:        "Medium Pentest + ARM64 Bridge (Android 11 Rooted)",
			Tier:        "medium",
			AndroidVer:  "11",
			API:         30,
			SystemImage: "system-images;android-30;google_apis;x86_64",
			PlatformPkg: "platforms;android-30",
			RAMMB:       1536,
			Cores:       2,
			Width:       720,
			Height:      1280,
			DPI:         280,
			GooglePlay:  false,
			Rooted:      true,
			Description: "Rooted Android 11 with Google ARM64->x86_64 native bridge (runs arm64-v8a Flutter/Unity APKs + Frida).",
		},
		{
			ID:          "medium_play_13",
			AVDName:     "somscan_medium_play",
			Name:        "Medium Phone + Play Store (Android 13)",
			Tier:        "medium",
			AndroidVer:  "13",
			API:         33,
			SystemImage: "system-images;android-33;google_apis_playstore;x86_64",
			PlatformPkg: "platforms;android-33",
			RAMMB:       2048,
			Cores:       2,
			Width:       1080,
			Height:      2400,
			DPI:         420,
			GooglePlay:  true,
			Rooted:      false,
			Description: "1080p modern Android 13 with Google Play Store, GMS & Play Services.",
		},
		{
			ID:          "high_play_14",
			AVDName:     "somscan_high_play",
			Name:        "High-End Flagship + Play Store (Android 14)",
			Tier:        "high",
			AndroidVer:  "14",
			API:         34,
			SystemImage: "system-images;android-34;google_apis_playstore;x86_64",
			PlatformPkg: "platforms;android-34",
			RAMMB:       4096,
			Cores:       4,
			Width:       1440,
			Height:      3120,
			DPI:         560,
			GooglePlay:  true,
			Rooted:      false,
			Description: "Flagship 1440p Android 14 with Google Play Store (needs >=10 GB host RAM).",
		},
	}
}

func buildEmulatorProfiles(specs emulatorHostSpecs, installedAVDs []string) []emulatorProfileInfo {
	installedSet := make(map[string]bool, len(installedAVDs))
	for _, a := range installedAVDs {
		installedSet[a] = true
	}
	profiles := defaultEmulatorProfiles()

	// Pick the best recommended profile based on host RAM, CPU cores, and KVM.
	recID := "medium_aosp_11"
	if specs.RAMTotalMB > 0 && specs.RAMTotalMB < 4500 {
		recID = "low_aosp_10"
	} else if specs.RAMTotalMB >= 12000 && specs.CPUCores >= 6 && specs.KVMAccessible {
		recID = "medium_play_13"
	}

	for i := range profiles {
		p := &profiles[i]
		p.Installed = installedSet[p.AVDName]
		p.Recommended = p.ID == recID
		p.Compatible = true
		if specs.RAMTotalMB > 0 && p.RAMMB > (specs.RAMTotalMB*60)/100 {
			p.Compatible = false
			p.CompatNote = fmt.Sprintf("Needs ~%d GB host RAM (PC has %.1f GB)", (p.RAMMB*2)/1024, float64(specs.RAMTotalMB)/1024.0)
		} else if p.Cores > specs.CPUCores && specs.CPUCores > 0 {
			p.Compatible = false
			p.CompatNote = fmt.Sprintf("Needs %d CPU cores (PC has %d)", p.Cores, specs.CPUCores)
		} else if !specs.KVMAccessible && p.Tier == "high" {
			p.Compatible = false
			p.CompatNote = "Requires KVM acceleration"
		}
	}
	return profiles
}

func findEmulatorProfile(idOrAVD string) emulatorProfileInfo {
	q := strings.TrimSpace(idOrAVD)
	for _, p := range defaultEmulatorProfiles() {
		if p.ID == q || p.AVDName == q {
			return p
		}
	}
	return defaultEmulatorProfiles()[2] // medium_aosp_11
}

func runningEmulatorAVD(ctx context.Context, serial string) string {
	out, err := runADB(ctx, 2*time.Second, "-s", serial, "emu", "avd", "name")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if l != "" && l != "OK" {
			return l
		}
	}
	return ""
}

func (s *Server) getEmulatorStatus(ctx context.Context) emulatorStatusResp {
	kvmAvail, kvmAccess := checkKVM()
	specs := detectHostSpecs(kvmAccess)
	avds := listAVDs()
	resp := emulatorStatusResp{
		SDKInstalled:      resolveSDKTool("sdkmanager") != "",
		EmulatorInstalled: resolveEmulatorBinary() != "",
		KVMAvailable:      kvmAvail,
		KVMAccessible:     kvmAccess,
		HostSpecs:         specs,
		Profiles:          buildEmulatorProfiles(specs, avds),
		AVDs:              avds,
	}
	if devs, err := listAndroidDevices(ctx); err == nil {
		for i := range devs {
			if strings.HasPrefix(devs[i].Serial, "emulator-") {
				d := devs[i]
				resp.Serial = d.Serial
				resp.Device = &d
				resp.Running = d.State == "device"
				if resp.Running {
					if name := runningEmulatorAVD(ctx, d.Serial); name != "" {
						resp.ActiveAVD = name
					}
				}
				break
			}
		}
	}
	if s.emu != nil {
		s.emu.mu.Lock()
		resp.Booting = s.emu.booting && !resp.Running
		if resp.ActiveAVD == "" {
			resp.ActiveAVD = s.emu.activeAVD
		}
		resp.SetupRunning = s.emu.setupRunning
		resp.SetupLog = s.emu.setupLog.String()
		resp.Error = s.emu.lastErr
		s.emu.mu.Unlock()
	}
	if !resp.SetupRunning && !resp.EmulatorInstalled {
		if st, err := os.Stat("/tmp/cmdline-tools.zip"); err == nil && st.Size() > 0 {
			resp.SetupLog = strings.TrimSpace(resp.SetupLog + fmt.Sprintf("\n[download] /tmp/cmdline-tools.zip: %.1f MB / 146.4 MB", float64(st.Size())/(1024*1024)))
		}
	}
	return resp
}

func (s *Server) androidEmulatorStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.getEmulatorStatus(r.Context()))
}

func (s *Server) startEmulatorSetup(profileID string) error {
	if s.emu == nil {
		return fmt.Errorf("emulator manager not initialized")
	}
	prof := findEmulatorProfile(profileID)
	s.emu.mu.Lock()
	if s.emu.setupRunning {
		s.emu.mu.Unlock()
		return nil
	}
	s.emu.setupRunning = true
	s.emu.lastErr = ""
	s.emu.setupLog.Reset()
	s.emu.mu.Unlock()

	go func() {
		defer func() {
			s.emu.mu.Lock()
			s.emu.setupRunning = false
			s.emu.mu.Unlock()
		}()
		s.emu.appendLog(fmt.Sprintf("[setup 1/4] Preparing %s (%s)...", prof.Name, prof.AVDName))
		sdk := androidSDKRoot()
		playLine := ""
		if prof.GooglePlay {
			playLine = "PlayStore.enabled=true\n"
		}
		script := fmt.Sprintf(`
set -euo pipefail
SDK_ROOT=%q
CMDLINE_DIR="$SDK_ROOT/cmdline-tools/latest"
mkdir -p "$SDK_ROOT/cmdline-tools" "$HOME/.local/bin"
if [ ! -x "$CMDLINE_DIR/bin/sdkmanager" ]; then
  echo "[setup 1/4] Downloading/resuming Android command-line tools (146.4 MB)..."
  curl -4 -fSL -C - --retry 10 --retry-delay 3 --connect-timeout 15 --speed-time 30 --speed-limit 1024 \
    "https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip" -o /tmp/cmdline-tools.zip
  rm -rf /tmp/cmdline-unpack
  unzip -oq /tmp/cmdline-tools.zip -d /tmp/cmdline-unpack
  rm -rf "$CMDLINE_DIR"
  mv /tmp/cmdline-unpack/cmdline-tools "$CMDLINE_DIR"
  rm -f /tmp/cmdline-tools.zip
fi
export ANDROID_SDK_ROOT="$SDK_ROOT"
export ANDROID_HOME="$SDK_ROOT"
export PATH="$CMDLINE_DIR/bin:$SDK_ROOT/emulator:$SDK_ROOT/platform-tools:$PATH"
echo "[setup 2/4] Installing %s + %s..."
yes | sdkmanager --sdk_root="$SDK_ROOT" --licenses >/dev/null 2>&1 || true
sdkmanager --sdk_root="$SDK_ROOT" "platform-tools" "emulator" %q %q
ln -sf "$SDK_ROOT/emulator/emulator" "$HOME/.local/bin/emulator"
ln -sf "$CMDLINE_DIR/bin/avdmanager" "$HOME/.local/bin/avdmanager"
ln -sf "$CMDLINE_DIR/bin/sdkmanager" "$HOME/.local/bin/sdkmanager"
echo "[setup 3/4] Creating %s (%dx%d, %dMB RAM)..."
if ! avdmanager list avd 2>/dev/null | grep -q "Name: %s"; then
  echo "no" | avdmanager create avd -n %q -k %q --device "pixel_4" --force
fi
AVD_CFG="$HOME/.android/avd/%s.avd/config.ini"
if [ -f "$AVD_CFG" ]; then
  sed -i '/^hw.ramSize=/d;/^hw.lcd.width=/d;/^hw.lcd.height=/d;/^hw.lcd.density=/d;/^hw.keyboard=/d;/^PlayStore.enabled=/d' "$AVD_CFG"
  printf 'hw.ramSize=%d\nhw.lcd.width=%d\nhw.lcd.height=%d\nhw.lcd.density=%d\nhw.keyboard=yes\n%s' >> "$AVD_CFG"
fi
echo "[setup 4/4] %s (%s) ready."
`, sdk, prof.PlatformPkg, prof.SystemImage, prof.PlatformPkg, prof.SystemImage,
			prof.AVDName, prof.Width, prof.Height, prof.DPI,
			prof.AVDName, prof.AVDName, prof.SystemImage, prof.AVDName,
			prof.RAMMB, prof.Width, prof.Height, prof.DPI, playLine,
			prof.Name, prof.AVDName)
		cmd := exec.CommandContext(s.ctx, "bash", "-lc", script)
		pr, pw, pipeErr := os.Pipe()
		if pipeErr != nil {
			out, err := cmd.CombinedOutput()
			s.emu.appendLog(string(out))
			if err != nil {
				s.emu.mu.Lock()
				s.emu.lastErr = err.Error()
				s.emu.mu.Unlock()
			}
			return
		}
		cmd.Stdout = pw
		cmd.Stderr = pw
		if err := cmd.Start(); err != nil {
			_ = pw.Close()
			_ = pr.Close()
			s.emu.mu.Lock()
			s.emu.lastErr = err.Error()
			s.emu.mu.Unlock()
			return
		}
		_ = pw.Close()

		sc := bufio.NewScanner(pr)
		sc.Split(func(data []byte, atEOF bool) (advance int, token []byte, err error) {
			if atEOF && len(data) == 0 {
				return 0, nil, nil
			}
			if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
				return i + 1, data[0:i], nil
			}
			if atEOF {
				return len(data), data, nil
			}
			return 0, nil, nil
		})
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" {
				s.emu.appendLog(line)
			}
		}
		_ = pr.Close()
		if err := cmd.Wait(); err != nil {
			s.emu.mu.Lock()
			s.emu.lastErr = err.Error()
			s.emu.mu.Unlock()
		}
	}()
	return nil
}

func (s *Server) androidEmulatorSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProfileID string `json:"profile_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if err := s.startEmulatorSetup(req.ProfileID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": "Emulator setup started"})
}

func (s *Server) startAndroidEmulator(ctx context.Context, avd string, wipe bool, restart bool) (string, error) {
	emuBin := resolveEmulatorBinary()
	if emuBin == "" {
		return "", fmt.Errorf("Android emulator binary not installed yet; run setup first")
	}
	if strings.TrimSpace(avd) == "" {
		avds := listAVDs()
		if len(avds) == 0 {
			return "", fmt.Errorf("no AVD found; run emulator setup first")
		}
		avd = avds[0]
		for _, a := range avds {
			if a == "somscan_avd" {
				avd = a
				break
			}
		}
	}
	prof := findEmulatorProfile(avd)
	if prof.ID == strings.TrimSpace(avd) {
		avd = prof.AVDName
	}
	memMB := prof.RAMMB
	if memMB <= 0 {
		memMB = 1536
	}
	cores := prof.Cores
	if cores <= 0 {
		cores = 2
	}

	var existingSerial, existingAVD string
	if devs, err := listAndroidDevices(ctx); err == nil {
		for _, d := range devs {
			if strings.HasPrefix(d.Serial, "emulator-") {
				existingSerial = d.Serial
				if d.State == "device" {
					existingAVD = runningEmulatorAVD(ctx, d.Serial)
				}
				break
			}
		}
	}
	if existingAVD == "" && s.emu != nil {
		s.emu.mu.Lock()
		existingAVD = s.emu.activeAVD
		s.emu.mu.Unlock()
	}
	if existingSerial != "" {
		if !wipe && !restart && (existingAVD == avd || avd == "") {
			return existingSerial, nil
		}
		_, _ = s.stopAndroidEmulator(ctx)
	}

	sdk := androidSDKRoot()
	home, _ := os.UserHomeDir()
	logDir := filepath.Join(home, ".somscan-dev")
	_ = os.MkdirAll(logDir, 0o755)
	logPath := filepath.Join(logDir, "emulator.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}

	kvmAvail, kvmOK := checkKVM()
	if kvmAvail && !kvmOK {
		if pw := strings.TrimSpace(s.savedSudoPassword()); pw != "" {
			if realSudo := findRealSudoBinary(); realSudo != "" {
				sCmd := exec.CommandContext(ctx, realSudo, "-S", "-p", "", "chmod", "666", "/dev/kvm")
				sCmd.Stdin = strings.NewReader(pw + "\n")
				_ = sCmd.Run()
				_, kvmOK = checkKVM()
			}
		}
	}

	args := []string{
		"-avd", avd,
		"-port", "5554",
		"-no-window",
		"-no-audio",
		"-no-boot-anim",
		"-no-metrics",
		"-gpu", "swiftshader_indirect",
		"-memory", strconv.Itoa(memMB),
		"-cores", strconv.Itoa(cores),
	}
	if wipe {
		args = append(args, "-wipe-data", "-no-snapshot-load")
	}
	extraEnv := []string{
		"ANDROID_SDK_ROOT=" + sdk,
		"ANDROID_HOME=" + sdk,
	}
	if !kvmOK {
		args = append(args, "-accel", "off")
		extraEnv = append(extraEnv, "ANDROID_I_WANT_MY_TCG=yes")
	}

	cmd := exec.Command(emuBin, args...)
	cmd.Env = append(os.Environ(), extraEnv...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return "", fmt.Errorf("launch emulator: %v", err)
	}

	if s.emu != nil {
		s.emu.mu.Lock()
		s.emu.booting = true
		s.emu.activeAVD = avd
		s.emu.lastErr = ""
		s.emu.mu.Unlock()
	}

	go func() {
		defer logFile.Close()
		doneCh := make(chan error, 1)
		go func() { doneCh <- cmd.Wait() }()

		// Poll until emulator-5554 completes Android boot (up to 120s), then enable adb root.
		deadline := time.Now().Add(120 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case waitErr := <-doneCh:
				if s.emu != nil {
					s.emu.mu.Lock()
					s.emu.booting = false
					if waitErr != nil {
						s.emu.lastErr = fmt.Sprintf("emulator exited: %v (see %s)", waitErr, logPath)
					}
					s.emu.mu.Unlock()
				}
				return
			default:
			}
			out, err := runADB(context.Background(), 4*time.Second, "-s", "emulator-5554", "shell", "getprop", "sys.boot_completed")
			if err == nil && strings.TrimSpace(out) == "1" {
				_, _ = runADB(context.Background(), 5*time.Second, "-s", "emulator-5554", "root")
				if s.emu != nil {
					s.emu.mu.Lock()
					s.emu.booting = false
					s.emu.mu.Unlock()
				}
				return
			}
			time.Sleep(2 * time.Second)
		}
		if s.emu != nil {
			s.emu.mu.Lock()
			s.emu.booting = false
			s.emu.mu.Unlock()
		}
	}()

	return "emulator-5554", nil
}

func (s *Server) stopAndroidEmulator(ctx context.Context) (string, error) {
	stopped := make([]string, 0)
	if devs, err := listAndroidDevices(ctx); err == nil {
		for _, d := range devs {
			if strings.HasPrefix(d.Serial, "emulator-") {
				_, _ = runADB(ctx, 8*time.Second, "-s", d.Serial, "emu", "kill")
				stopped = append(stopped, d.Serial)
			}
		}
	}
	// Wait up to 6s for emulator-5554 to exit cleanly, then force-kill QEMU if lingering.
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		stillRunning := false
		if devs, err := listAndroidDevices(ctx); err == nil {
			for _, d := range devs {
				if strings.HasPrefix(d.Serial, "emulator-") {
					stillRunning = true
					break
				}
			}
		}
		if !stillRunning {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	_ = exec.CommandContext(ctx, "pkill", "-f", "qemu-system.*-port 5554").Run()
	if s.emu != nil {
		s.emu.mu.Lock()
		s.emu.booting = false
		s.emu.activeAVD = ""
		s.emu.mu.Unlock()
	}
	if len(stopped) == 0 {
		return "no running emulator found", nil
	}
	return "stopped " + strings.Join(stopped, ", "), nil
}

func (s *Server) androidEmulatorStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AVD       string `json:"avd"`
		ProfileID string `json:"profile_id"`
		Wipe      bool   `json:"wipe"`
		Restart   bool   `json:"restart"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	target := strings.TrimSpace(req.AVD)
	if target == "" {
		target = strings.TrimSpace(req.ProfileID)
	}
	serial, err := s.startAndroidEmulator(r.Context(), target, req.Wipe, req.Restart)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "serial": serial})
}

func (s *Server) androidEmulatorStop(w http.ResponseWriter, r *http.Request) {
	msg, err := s.stopAndroidEmulator(r.Context())
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": msg})
}

func (s *Server) androidEmulatorWipe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AVD       string `json:"avd"`
		ProfileID string `json:"profile_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	target := strings.TrimSpace(req.AVD)
	if target == "" {
		target = strings.TrimSpace(req.ProfileID)
	}
	serial, err := s.startAndroidEmulator(r.Context(), target, true, true)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "serial": serial, "wiped": true})
}
