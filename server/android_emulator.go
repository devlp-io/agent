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
	"strings"
	"sync"
	"time"
)

type emulatorStatusResp struct {
	SDKInstalled      bool                `json:"sdk_installed"`
	EmulatorInstalled bool                `json:"emulator_installed"`
	KVMAvailable      bool                `json:"kvm_available"`
	KVMAccessible     bool                `json:"kvm_accessible"`
	AVDs              []string            `json:"avds"`
	Running           bool                `json:"running"`
	Serial            string              `json:"serial,omitempty"`
	Device            *androidDeviceInfo  `json:"device,omitempty"`
	Booting           bool                `json:"booting"`
	SetupRunning      bool                `json:"setup_running"`
	SetupLog          string              `json:"setup_log,omitempty"`
	Error             string              `json:"error,omitempty"`
}

type emulatorManager struct {
	mu           sync.Mutex
	setupRunning bool
	booting      bool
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

func (s *Server) getEmulatorStatus(ctx context.Context) emulatorStatusResp {
	kvmAvail, kvmAccess := checkKVM()
	resp := emulatorStatusResp{
		SDKInstalled:      resolveSDKTool("sdkmanager") != "",
		EmulatorInstalled: resolveEmulatorBinary() != "",
		KVMAvailable:      kvmAvail,
		KVMAccessible:     kvmAccess,
		AVDs:              listAVDs(),
	}
	if devs, err := listAndroidDevices(ctx); err == nil {
		for i := range devs {
			if strings.HasPrefix(devs[i].Serial, "emulator-") {
				d := devs[i]
				resp.Serial = d.Serial
				resp.Device = &d
				resp.Running = d.State == "device"
				break
			}
		}
	}
	if s.emu != nil {
		s.emu.mu.Lock()
		resp.Booting = s.emu.booting && !resp.Running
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

func (s *Server) startEmulatorSetup() error {
	if s.emu == nil {
		return fmt.Errorf("emulator manager not initialized")
	}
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
		s.emu.appendLog("[setup 1/4] Preparing Android SDK Emulator + AOSP Android 11 (x86_64)...")
		sdk := androidSDKRoot()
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
echo "[setup 2/4] Installing emulator + Android 11 x86_64 image..."
yes | sdkmanager --sdk_root="$SDK_ROOT" --licenses >/dev/null 2>&1 || true
sdkmanager --sdk_root="$SDK_ROOT" "platform-tools" "emulator" "platforms;android-30" "system-images;android-30;default;x86_64"
ln -sf "$SDK_ROOT/emulator/emulator" "$HOME/.local/bin/emulator"
ln -sf "$CMDLINE_DIR/bin/avdmanager" "$HOME/.local/bin/avdmanager"
ln -sf "$CMDLINE_DIR/bin/sdkmanager" "$HOME/.local/bin/sdkmanager"
echo "[setup 3/4] Creating somscan_avd (720x1280, 1536MB RAM)..."
if ! avdmanager list avd 2>/dev/null | grep -q "Name: somscan_avd"; then
  echo "no" | avdmanager create avd -n somscan_avd -k "system-images;android-30;default;x86_64" --device "pixel_4" --force
fi
AVD_CFG="$HOME/.android/avd/somscan_avd.avd/config.ini"
if [ -f "$AVD_CFG" ]; then
  sed -i '/^hw.ramSize=/d;/^hw.lcd.width=/d;/^hw.lcd.height=/d;/^hw.lcd.density=/d;/^hw.keyboard=/d' "$AVD_CFG"
  printf 'hw.ramSize=1536\nhw.lcd.width=720\nhw.lcd.height=1280\nhw.lcd.density=280\nhw.keyboard=yes\n' >> "$AVD_CFG"
fi
echo "[setup 4/4] Emulator & somscan_avd ready."
`, sdk)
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
	if err := s.startEmulatorSetup(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": "Emulator setup started"})
}

func (s *Server) startAndroidEmulator(ctx context.Context, avd string, wipe bool) (string, error) {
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

	if !wipe {
		if devs, err := listAndroidDevices(ctx); err == nil {
			for _, d := range devs {
				if strings.HasPrefix(d.Serial, "emulator-") && d.State == "device" {
					return d.Serial, nil
				}
			}
		}
	} else {
		_, _ = s.stopAndroidEmulator(ctx)
		time.Sleep(1500 * time.Millisecond)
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
		"-memory", "1536",
		"-cores", "2",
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
	if s.emu != nil {
		s.emu.mu.Lock()
		s.emu.booting = false
		s.emu.mu.Unlock()
	}
	if len(stopped) == 0 {
		return "no running emulator found", nil
	}
	return "stopped " + strings.Join(stopped, ", "), nil
}

func (s *Server) androidEmulatorStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AVD  string `json:"avd"`
		Wipe bool   `json:"wipe"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	serial, err := s.startAndroidEmulator(r.Context(), req.AVD, req.Wipe)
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
		AVD string `json:"avd"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	serial, err := s.startAndroidEmulator(r.Context(), req.AVD, true)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "serial": serial, "wiped": true})
}
