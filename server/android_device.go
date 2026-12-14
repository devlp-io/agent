package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	validSerialRE  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	validPkgRE     = regexp.MustCompile(`^[A-Za-z0-9._]{1,200}$`)
	validHostPort  = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]+:\d{1,5}$`)
	validPairCode  = regexp.MustCompile(`^\d{4,10}$`)
	boundsRE       = regexp.MustCompile(`\[(\d+),(\d+)\]\[(\d+),(\d+)\]`)
)

type androidDeviceInfo struct {
	Serial       string `json:"serial"`
	State        string `json:"state"`
	Model        string `json:"model,omitempty"`
	AndroidVer   string `json:"android_version,omitempty"`
	SDK          string `json:"sdk,omitempty"`
	ABI          string `json:"abi,omitempty"`
	ScreenSize   string `json:"screen_size,omitempty"`
	Rooted       bool   `json:"rooted"`
	FridaRunning bool   `json:"frida_running"`
	ProxyActive  bool   `json:"proxy_active"`
	Transport    string `json:"transport,omitempty"`
}

type androidUINode struct {
	Text        string `json:"text,omitempty"`
	ContentDesc string `json:"content_desc,omitempty"`
	ResourceID  string `json:"resource_id,omitempty"`
	Class       string `json:"class,omitempty"`
	Bounds      string `json:"bounds,omitempty"`
	CenterX     int    `json:"center_x"`
	CenterY     int    `json:"center_y"`
	Clickable   bool   `json:"clickable"`
	Enabled     bool   `json:"enabled"`
}

var builtinFridaScripts = map[string]string{
	"ssl_bypass": `Java.perform(function() {
  try {
    var TrustManager = Java.registerClass({
      name: 'org.somscan.TrustAllManager',
      implements: [Java.use('javax.net.ssl.X509TrustManager')],
      methods: {
        checkClientTrusted: function(chain, authType) {},
        checkServerTrusted: function(chain, authType) {},
        getAcceptedIssuers: function() { return []; }
      }
    });
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom').implementation = function(km, tm, sr) {
      console.log('[ssl_bypass] Bypassed SSLContext.init');
      return this.init(km, [TrustManager.$new()], sr);
    };
  } catch (e) { console.log('[ssl_bypass] SSLContext err: ' + e); }
  try {
    var Pinner = Java.use('okhttp3.CertificatePinner');
    Pinner.check.overload('java.lang.String', 'java.util.List').implementation = function(host, certs) {
      console.log('[ssl_bypass] Bypassed OkHttp CertificatePinner for ' + host);
    };
  } catch (e) {}
});`,
	"root_bypass": `Java.perform(function() {
  var File = Java.use('java.io.File');
  File.exists.implementation = function() {
    var p = this.getAbsolutePath();
    if (p && (p.indexOf('/su') !== -1 || p.indexOf('magisk') !== -1 || p.indexOf('Superuser') !== -1)) {
      console.log('[root_bypass] Hiding root path: ' + p);
      return false;
    }
    return this.exists();
  };
});`,
	"crypto_trace": `Java.perform(function() {
  try {
    var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
    SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function(key, alg) {
      var hex = Array.prototype.map.call(key, function(b) { return ('0' + (b & 0xFF).toString(16)).slice(-2); }).join('');
      console.log('[crypto] SecretKeySpec alg=' + alg + ' key_hex=' + hex);
      return this.$init(key, alg);
    };
  } catch (e) {}
  try {
    var Cipher = Java.use('javax.crypto.Cipher');
    Cipher.doFinal.overload('[B').implementation = function(input) {
      var res = this.doFinal(input);
      console.log('[crypto] Cipher(' + this.getAlgorithm() + ').doFinal len=' + (input ? input.length : 0));
      return res;
    };
  } catch (e) {}
});`,
	"storage_log_hook": `Java.perform(function() {
  try {
    var Editor = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
    Editor.putString.implementation = function(k, v) {
      console.log('[prefs] putString(' + k + ', ' + v + ')');
      return this.putString(k, v);
    };
  } catch (e) {}
  try {
    var Log = Java.use('android.util.Log');
    Log.d.overload('java.lang.String', 'java.lang.String').implementation = function(tag, msg) {
      console.log('[log.d] ' + tag + ': ' + msg);
      return this.d(tag, msg);
    };
  } catch (e) {}
});`,
}

func resolveADBBinary() string {
	if p, err := exec.LookPath("adb"); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cand := filepath.Join(home, ".local", "bin", "adb")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

func resolveFridaBinary(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, cand := range []string{
			filepath.Join(home, ".local", "bin", name),
			filepath.Join(home, ".strix-venv", "bin", name),
		} {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand
			}
		}
	}
	return ""
}

func runADB(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
	adb := resolveADBBinary()
	if adb == "" {
		return "", fmt.Errorf("adb binary not found on host")
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, adb, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runADBBytes(ctx context.Context, timeout time.Duration, args ...string) ([]byte, error) {
	adb := resolveADBBinary()
	if adb == "" {
		return nil, fmt.Errorf("adb binary not found on host")
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(cctx, adb, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return stdout.Bytes(), nil
}

func listAndroidDevices(ctx context.Context) ([]androidDeviceInfo, error) {
	out, err := runADB(ctx, 8*time.Second, "devices", "-l")
	if err != nil {
		return nil, fmt.Errorf("adb devices: %v (%s)", err, strings.TrimSpace(out))
	}
	devices := make([]androidDeviceInfo, 0)
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "List of devices") || strings.HasPrefix(line, "*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		dev := androidDeviceInfo{
			Serial: fields[0],
			State:  fields[1],
		}
		if strings.Contains(dev.Serial, ":") {
			dev.Transport = "wireless"
		} else if strings.HasPrefix(dev.Serial, "emulator-") {
			dev.Transport = "emulator"
		} else {
			dev.Transport = "usb"
		}
		for _, f := range fields[2:] {
			if strings.HasPrefix(f, "model:") {
				dev.Model = strings.ReplaceAll(strings.TrimPrefix(f, "model:"), "_", " ")
			}
		}
		if dev.State == "device" {
			enrichAndroidDevice(ctx, &dev)
		}
		devices = append(devices, dev)
	}
	return devices, nil
}

func enrichAndroidDevice(ctx context.Context, dev *androidDeviceInfo) {
	if out, err := runADB(ctx, 4*time.Second, "-s", dev.Serial, "shell",
		"echo MODEL=$(getprop ro.product.model); echo REL=$(getprop ro.build.version.release); echo SDK=$(getprop ro.build.version.sdk); echo ABI=$(getprop ro.product.cpu.abi); echo SIZE=$(wm size 2>/dev/null | tail -1); echo PROXY=$(settings get global http_proxy 2>/dev/null); id; (su -c id 2>/dev/null || true); ps -A 2>/dev/null | grep -i frida-server || true"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "MODEL="):
				if v := strings.TrimPrefix(line, "MODEL="); v != "" {
					dev.Model = v
				}
			case strings.HasPrefix(line, "REL="):
				dev.AndroidVer = strings.TrimPrefix(line, "REL=")
			case strings.HasPrefix(line, "SDK="):
				dev.SDK = strings.TrimPrefix(line, "SDK=")
			case strings.HasPrefix(line, "ABI="):
				dev.ABI = strings.TrimPrefix(line, "ABI=")
			case strings.HasPrefix(line, "SIZE="):
				v := strings.TrimPrefix(line, "SIZE=")
				v = strings.TrimPrefix(v, "Physical size:")
				dev.ScreenSize = strings.TrimSpace(v)
			case strings.HasPrefix(line, "PROXY="):
				p := strings.TrimSpace(strings.TrimPrefix(line, "PROXY="))
				dev.ProxyActive = p != "" && p != "null" && p != ":0"
			case strings.Contains(line, "uid=0(root)"):
				dev.Rooted = true
			case strings.Contains(strings.ToLower(line), "frida-server"):
				dev.FridaRunning = true
			}
		}
	}
}

func (s *Server) registerAndroidRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/android/devices", s.androidListDevices)
	mux.HandleFunc("POST /api/android/pair", s.androidPairDevice)
	mux.HandleFunc("POST /api/android/connect", s.androidConnectDevice)
	mux.HandleFunc("POST /api/android/disconnect", s.androidDisconnectDevice)
	mux.HandleFunc("GET /api/android/devices/{serial}/packages", s.androidListPackages)
	mux.HandleFunc("POST /api/android/devices/{serial}/install", s.androidInstallAPK)
	mux.HandleFunc("POST /api/android/devices/{serial}/uninstall", s.androidUninstallPackage)
	mux.HandleFunc("POST /api/android/devices/{serial}/launch", s.androidLaunchPackage)
	mux.HandleFunc("POST /api/android/devices/{serial}/stop", s.androidStopPackage)
	mux.HandleFunc("POST /api/android/devices/{serial}/clear", s.androidClearPackage)
	mux.HandleFunc("GET /api/android/devices/{serial}/screenshot", s.androidScreenshot)
	mux.HandleFunc("POST /api/android/devices/{serial}/input", s.androidInput)
	mux.HandleFunc("GET /api/android/devices/{serial}/ui-tree", s.androidUITree)
	mux.HandleFunc("GET /api/android/devices/{serial}/logcat", s.androidLogcat)
	mux.HandleFunc("POST /api/android/devices/{serial}/proxy", s.androidSetProxy)
	mux.HandleFunc("POST /api/android/devices/{serial}/pin-port", s.androidPinPort)
	mux.HandleFunc("POST /api/android/devices/{serial}/frida/setup", s.androidFridaSetup)
	mux.HandleFunc("GET /api/android/devices/{serial}/frida/ps", s.androidFridaPS)
	mux.HandleFunc("POST /api/android/devices/{serial}/frida/run", s.androidFridaRun)
}

func (s *Server) androidListDevices(w http.ResponseWriter, r *http.Request) {
	devs, err := listAndroidDevices(r.Context())
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"devices":       []androidDeviceInfo{},
			"adb_available": resolveADBBinary() != "",
			"frida_version": fridaHostVersion(),
			"error":         err.Error(),
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"devices":       devs,
		"adb_available": true,
		"frida_version": fridaHostVersion(),
	})
}

func fridaHostVersion() string {
	bin := resolveFridaBinary("frida")
	if bin == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "--version").CombinedOutput()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (s *Server) androidPairDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		HostPort string `json:"host_port"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	hp := strings.TrimSpace(req.HostPort)
	code := strings.TrimSpace(req.Code)
	if !validHostPort.MatchString(hp) {
		writeErr(w, 400, "host_port must be IP:PORT (e.g. 192.168.1.50:37123)")
		return
	}
	if !validPairCode.MatchString(code) {
		writeErr(w, 400, "pairing code must be 4-10 digits")
		return
	}
	out, err := runADB(r.Context(), 15*time.Second, "pair", hp, code)
	if err != nil {
		writeErr(w, 400, strings.TrimSpace(out))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}

func (s *Server) androidConnectDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		HostPort string `json:"host_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	hp := strings.TrimSpace(req.HostPort)
	if !validHostPort.MatchString(hp) {
		writeErr(w, 400, "host_port must be IP:PORT (e.g. 192.168.1.50:5555)")
		return
	}
	out, err := runADB(r.Context(), 12*time.Second, "connect", hp)
	if err != nil || strings.Contains(strings.ToLower(out), "cannot connect") || strings.Contains(strings.ToLower(out), "failed") {
		writeErr(w, 400, strings.TrimSpace(out))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}

func (s *Server) androidDisconnectDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Serial string `json:"serial"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	serial := strings.TrimSpace(req.Serial)
	if serial == "" {
		out, err := runADB(r.Context(), 8*time.Second, "disconnect")
		if err != nil {
			writeErr(w, 400, strings.TrimSpace(out))
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
		return
	}
	if !validSerialRE.MatchString(serial) {
		writeErr(w, 400, "invalid serial")
		return
	}
	out, err := runADB(r.Context(), 8*time.Second, "disconnect", serial)
	if err != nil {
		writeErr(w, 400, strings.TrimSpace(out))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}

func checkSerial(w http.ResponseWriter, r *http.Request) (string, bool) {
	serial := strings.TrimSpace(r.PathValue("serial"))
	if !validSerialRE.MatchString(serial) {
		writeErr(w, 400, "invalid device serial")
		return "", false
	}
	return serial, true
}

func (s *Server) androidListPackages(w http.ResponseWriter, r *http.Request) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	all := r.URL.Query().Get("all") == "1"
	args := []string{"-s", serial, "shell", "pm", "list", "packages", "-3"}
	if all {
		args = []string{"-s", serial, "shell", "pm", "list", "packages"}
	}
	out, err := runADB(r.Context(), 10*time.Second, args...)
	if err != nil {
		writeErr(w, 500, strings.TrimSpace(out))
		return
	}
	filter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	var pkgs []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "package:") {
			continue
		}
		p := strings.TrimPrefix(line, "package:")
		if filter == "" || strings.Contains(strings.ToLower(p), filter) {
			pkgs = append(pkgs, p)
		}
	}
	writeJSON(w, 200, map[string]any{"packages": pkgs})
}

func (s *Server) resolveAPKPath(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("apk path is required")
	}
	baseAbs, err := filepath.Abs(s.m.dir)
	if err != nil {
		return "", err
	}
	cand := raw
	if !filepath.IsAbs(cand) {
		cand = filepath.Join(baseAbs, cand)
	}
	abs, err := filepath.Abs(cand)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(abs, baseAbs+string(filepath.Separator)) {
		return "", fmt.Errorf("apk path must reside inside SOM-SCAN workspace (%s)", baseAbs)
	}
	st, err := os.Stat(abs)
	if err != nil || st.IsDir() {
		return "", fmt.Errorf("apk file not found: %s", raw)
	}
	return abs, nil
}

func installAPKOnDevice(ctx context.Context, serial, apkPath string) (string, error) {
	ext := strings.ToLower(filepath.Ext(apkPath))
	if ext == ".apks" || ext == ".xapk" || ext == ".zip" {
		tmpDir, err := os.MkdirTemp("", "somscan-apks-*")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(tmpDir)
		uCmd := exec.CommandContext(ctx, "unzip", "-oq", apkPath, "-d", tmpDir)
		if uOut, uErr := uCmd.CombinedOutput(); uErr != nil {
			return "", fmt.Errorf("unzip split bundle: %v (%s)", uErr, strings.TrimSpace(string(uOut)))
		}
		var splits []string
		_ = filepath.Walk(tmpDir, func(p string, info os.FileInfo, walkErr error) error {
			if walkErr == nil && !info.IsDir() && strings.EqualFold(filepath.Ext(p), ".apk") {
				splits = append(splits, p)
			}
			return nil
		})
		if len(splits) == 0 {
			return "", fmt.Errorf("no .apk slices found inside %s", filepath.Base(apkPath))
		}
		args := append([]string{"-s", serial, "install-multiple", "-r", "-d", "-g"}, splits...)
		return runADB(ctx, 2*time.Minute, args...)
	}
	return runADB(ctx, 2*time.Minute, "-s", serial, "install", "-r", "-d", "-g", apkPath)
}

func (s *Server) androidInstallAPK(w http.ResponseWriter, r *http.Request) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	abs, err := s.resolveAPKPath(req.Path)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	out, err := installAPKOnDevice(r.Context(), serial, abs)
	if err != nil || strings.Contains(out, "Failure") {
		writeErr(w, 400, strings.TrimSpace(out))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}

func (s *Server) androidUninstallPackage(w http.ResponseWriter, r *http.Request) {
	s.handlePackageOp(w, r, func(ctx context.Context, serial, pkg string) (string, error) {
		return runADB(ctx, 30*time.Second, "-s", serial, "uninstall", pkg)
	})
}

func (s *Server) androidLaunchPackage(w http.ResponseWriter, r *http.Request) {
	s.handlePackageOp(w, r, func(ctx context.Context, serial, pkg string) (string, error) {
		return runADB(ctx, 15*time.Second, "-s", serial, "shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
	})
}

func (s *Server) androidStopPackage(w http.ResponseWriter, r *http.Request) {
	s.handlePackageOp(w, r, func(ctx context.Context, serial, pkg string) (string, error) {
		return runADB(ctx, 10*time.Second, "-s", serial, "shell", "am", "force-stop", pkg)
	})
}

func (s *Server) androidClearPackage(w http.ResponseWriter, r *http.Request) {
	s.handlePackageOp(w, r, func(ctx context.Context, serial, pkg string) (string, error) {
		return runADB(ctx, 15*time.Second, "-s", serial, "shell", "pm", "clear", pkg)
	})
}

func (s *Server) handlePackageOp(w http.ResponseWriter, r *http.Request, fn func(context.Context, string, string) (string, error)) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	var req struct {
		PackageName string `json:"package_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pkg := strings.TrimSpace(req.PackageName)
	if !validPkgRE.MatchString(pkg) {
		writeErr(w, 400, "invalid package_name")
		return
	}
	out, err := fn(r.Context(), serial, pkg)
	if err != nil {
		writeErr(w, 400, strings.TrimSpace(out))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}

func (s *Server) androidScreenshot(w http.ResponseWriter, r *http.Request) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	pngBytes, err := runADBBytes(r.Context(), 8*time.Second, "-s", serial, "exec-out", "screencap", "-p")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(pngBytes)
}

func (s *Server) androidInput(w http.ResponseWriter, r *http.Request) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	var req struct {
		Action     string `json:"action"` // tap | swipe | text | keyevent
		X          int    `json:"x"`
		Y          int    `json:"y"`
		X2         int    `json:"x2"`
		Y2         int    `json:"y2"`
		DurationMs int    `json:"duration_ms"`
		Text       string `json:"text"`
		Keycode    string `json:"keycode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var args []string
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "tap":
		args = []string{"-s", serial, "shell", "input", "tap", strconv.Itoa(req.X), strconv.Itoa(req.Y)}
	case "swipe":
		dur := req.DurationMs
		if dur <= 0 {
			dur = 250
		}
		args = []string{"-s", serial, "shell", "input", "swipe", strconv.Itoa(req.X), strconv.Itoa(req.Y), strconv.Itoa(req.X2), strconv.Itoa(req.Y2), strconv.Itoa(dur)}
	case "text":
		// Android input text expects %s for spaces and escaped shell metacharacters.
		safe := strings.ReplaceAll(req.Text, `\`, `\\`)
		safe = strings.ReplaceAll(safe, `"`, `\"`)
		safe = strings.ReplaceAll(safe, `'`, `\'`)
		safe = strings.ReplaceAll(safe, ` `, `%s`)
		args = []string{"-s", serial, "shell", "input", "text", safe}
	case "keyevent":
		kc := strings.TrimSpace(req.Keycode)
		if kc == "" {
			writeErr(w, 400, "keycode is required")
			return
		}
		args = []string{"-s", serial, "shell", "input", "keyevent", kc}
	default:
		writeErr(w, 400, "action must be tap|swipe|text|keyevent")
		return
	}
	out, err := runADB(r.Context(), 8*time.Second, args...)
	if err != nil {
		writeErr(w, 400, strings.TrimSpace(out))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func fetchUITreeNodes(ctx context.Context, serial string) ([]androidUINode, error) {
	_, err := runADB(ctx, 10*time.Second, "-s", serial, "shell", "uiautomator", "dump", "/data/local/tmp/somscan_ui.xml")
	if err != nil {
		return nil, err
	}
	xmlData, err := runADBBytes(ctx, 8*time.Second, "-s", serial, "shell", "cat", "/data/local/tmp/somscan_ui.xml")
	if err != nil {
		return nil, err
	}
	dec := xml.NewDecoder(bytes.NewReader(xmlData))
	var nodes []androidUINode
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nodes, nil
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "node" {
			continue
		}
		var node androidUINode
		for _, a := range se.Attr {
			switch a.Name.Local {
			case "text":
				node.Text = a.Value
			case "content-desc":
				node.ContentDesc = a.Value
			case "resource-id":
				node.ResourceID = a.Value
			case "class":
				node.Class = a.Value
			case "bounds":
				node.Bounds = a.Value
				if m := boundsRE.FindStringSubmatch(a.Value); len(m) == 5 {
					x1, _ := strconv.Atoi(m[1])
					y1, _ := strconv.Atoi(m[2])
					x2, _ := strconv.Atoi(m[3])
					y2, _ := strconv.Atoi(m[4])
					node.CenterX = (x1 + x2) / 2
					node.CenterY = (y1 + y2) / 2
				}
			case "clickable":
				node.Clickable = a.Value == "true"
			case "enabled":
				node.Enabled = a.Value == "true"
			}
		}
		if node.Clickable || node.Text != "" || node.ContentDesc != "" || node.ResourceID != "" {
			nodes = append(nodes, node)
		}
	}
	return nodes, nil
}

func (s *Server) androidUITree(w http.ResponseWriter, r *http.Request) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	nodes, err := fetchUITreeNodes(r.Context(), serial)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"nodes": nodes})
}

func (s *Server) androidLogcat(w http.ResponseWriter, r *http.Request) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	lines := atoiDefault(r.URL.Query().Get("lines"), 150)
	if lines <= 0 || lines > 1000 {
		lines = 150
	}
	pkg := strings.TrimSpace(r.URL.Query().Get("package"))
	args := []string{"-s", serial, "logcat", "-d", "-t", strconv.Itoa(lines)}
	if pkg != "" && validPkgRE.MatchString(pkg) {
		if pidOut, err := runADB(r.Context(), 4*time.Second, "-s", serial, "shell", "pidof", "-s", pkg); err == nil {
			pid := strings.TrimSpace(pidOut)
			if _, pErr := strconv.Atoi(pid); pErr == nil {
				args = append(args, "--pid="+pid)
			}
		}
	}
	out, err := runADB(r.Context(), 8*time.Second, args...)
	if err != nil {
		writeErr(w, 500, strings.TrimSpace(out))
		return
	}
	writeJSON(w, 200, map[string]any{"lines": out})
}

func (s *Server) androidSetProxy(w http.ResponseWriter, r *http.Request) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	var req struct {
		Enable bool `json:"enable"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Enable {
		proxyAddr := s.m.ProxyAddr()
		if proxyAddr == "" {
			proxyAddr = "127.0.0.1:8788"
		}
		port := "8788"
		if idx := strings.LastIndexByte(proxyAddr, ':'); idx >= 0 {
			port = proxyAddr[idx+1:]
		}
		if out, err := runADB(r.Context(), 8*time.Second, "-s", serial, "reverse", "tcp:"+port, "tcp:"+port); err != nil {
			writeErr(w, 400, "adb reverse failed: "+strings.TrimSpace(out))
			return
		}
		if out, err := runADB(r.Context(), 8*time.Second, "-s", serial, "shell", "settings", "put", "global", "http_proxy", "127.0.0.1:"+port); err != nil {
			writeErr(w, 400, "settings put http_proxy failed: "+strings.TrimSpace(out))
			return
		}
		caNote := ""
		caPath := filepath.Join(s.m.dir, "ca.crt")
		if _, err := os.Stat(caPath); err == nil {
			_, _ = runADB(r.Context(), 10*time.Second, "-s", serial, "push", caPath, "/sdcard/Download/somscan-ca.crt")
			caNote = " (CA pushed to /sdcard/Download/somscan-ca.crt)"
		}
		writeJSON(w, 200, map[string]any{"ok": true, "proxy": "127.0.0.1:" + port + caNote})
		return
	}
	_, _ = runADB(r.Context(), 8*time.Second, "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0")
	_, _ = runADB(r.Context(), 8*time.Second, "-s", serial, "reverse", "--remove-all")
	writeJSON(w, 200, map[string]any{"ok": true, "proxy": "disabled"})
}

func (s *Server) androidPinPort(w http.ResponseWriter, r *http.Request) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	out, err := runADB(r.Context(), 10*time.Second, "-s", serial, "tcpip", "5555")
	if err != nil {
		writeErr(w, 400, "adb tcpip 5555 failed: "+strings.TrimSpace(out))
		return
	}
	target := ""
	if idx := strings.LastIndex(serial, ":"); idx > 0 {
		ip := serial[:idx]
		target = ip + ":5555"
		time.Sleep(1500 * time.Millisecond)
		if cOut, cErr := runADB(r.Context(), 10*time.Second, "connect", target); cErr == nil {
			out = strings.TrimSpace(out) + "\n" + strings.TrimSpace(cOut)
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "target": target, "output": strings.TrimSpace(out)})
}

func mapAndroidABIToFrida(abi string) string {
	switch strings.ToLower(strings.TrimSpace(abi)) {
	case "arm64-v8a":
		return "arm64"
	case "armeabi-v7a", "armeabi":
		return "arm"
	case "x86_64":
		return "x86_64"
	case "x86":
		return "x86"
	default:
		return "arm64"
	}
}

func setupFridaServer(ctx context.Context, serial string) (string, error) {
	ver := fridaHostVersion()
	if ver == "" {
		return "", fmt.Errorf("frida-tools not installed on host")
	}
	abiOut, err := runADB(ctx, 5*time.Second, "-s", serial, "shell", "getprop", "ro.product.cpu.abi")
	if err != nil {
		return "", fmt.Errorf("failed to read device ABI: %v", err)
	}
	arch := mapAndroidABIToFrida(abiOut)
	home, _ := os.UserHomeDir()
	cacheDir := filepath.Join(home, ".local", "share", "frida-cache")
	_ = os.MkdirAll(cacheDir, 0o755)
	binPath := filepath.Join(cacheDir, fmt.Sprintf("frida-server-%s-android-%s", ver, arch))
	if _, err := os.Stat(binPath); err != nil {
		xzURL := fmt.Sprintf("https://github.com/frida/frida/releases/download/%s/frida-server-%s-android-%s.xz", ver, ver, arch)
		xzPath := binPath + ".xz"
		cCmd := exec.CommandContext(ctx, "curl", "-fsSL", xzURL, "-o", xzPath)
		if cOut, cErr := cCmd.CombinedOutput(); cErr != nil {
			return "", fmt.Errorf("download frida-server (%s): %v (%s)", xzURL, cErr, strings.TrimSpace(string(cOut)))
		}
		xCmd := exec.CommandContext(ctx, "xz", "-df", xzPath)
		if xOut, xErr := xCmd.CombinedOutput(); xErr != nil {
			return "", fmt.Errorf("extract frida-server: %v (%s)", xErr, strings.TrimSpace(string(xOut)))
		}
	}
	if out, err := runADB(ctx, 45*time.Second, "-s", serial, "push", binPath, "/data/local/tmp/frida-server"); err != nil {
		return "", fmt.Errorf("adb push frida-server: %v (%s)", err, strings.TrimSpace(out))
	}
	_, _ = runADB(ctx, 5*time.Second, "-s", serial, "shell", "chmod", "755", "/data/local/tmp/frida-server")
	// Try rooted launch first, then direct fallback.
	out, err := runADB(ctx, 8*time.Second, "-s", serial, "shell", "su -c 'pkill -f frida-server 2>/dev/null; nohup /data/local/tmp/frida-server -D >/dev/null 2>&1 &' || (nohup /data/local/tmp/frida-server -D >/dev/null 2>&1 &)")
	if err != nil {
		return out, fmt.Errorf("start frida-server (device may require root or Frida Gadget): %v (%s)", err, strings.TrimSpace(out))
	}
	return fmt.Sprintf("frida-server %s (%s) deployed & started on %s", ver, arch, serial), nil
}

func (s *Server) androidFridaSetup(w http.ResponseWriter, r *http.Request) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	msg, err := setupFridaServer(r.Context(), serial)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": msg})
}

func (s *Server) androidFridaPS(w http.ResponseWriter, r *http.Request) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	bin := resolveFridaBinary("frida-ps")
	if bin == "" {
		writeErr(w, 500, "frida-ps not found on host")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-D", serial, "-a").CombinedOutput()
	if err != nil {
		writeErr(w, 400, strings.TrimSpace(string(out)))
		return
	}
	writeJSON(w, 200, map[string]any{"output": string(out)})
}

func runFridaScript(ctx context.Context, serial, pkg, scriptName, customScript string, spawn bool, timeoutSec int) (string, error) {
	bin := resolveFridaBinary("frida")
	if bin == "" {
		return "", fmt.Errorf("frida binary not found on host")
	}
	code := strings.TrimSpace(customScript)
	if code == "" {
		code = builtinFridaScripts[strings.TrimSpace(scriptName)]
	}
	if code == "" {
		return "", fmt.Errorf("either custom_script or a valid script_name (ssl_bypass|root_bypass|crypto_trace|storage_log_hook) is required")
	}
	tmp, err := os.CreateTemp("", "somscan-frida-*.js")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	_, _ = tmp.WriteString(code)
	_ = tmp.Close()
	defer os.Remove(tmpPath)

	if timeoutSec <= 0 || timeoutSec > 30 {
		timeoutSec = 8
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	args := []string{"-D", serial, "-l", tmpPath, "-q"}
	if spawn {
		args = append(args, "-f", pkg)
	} else {
		args = append(args, "-n", pkg)
	}
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Stdin = strings.NewReader("%resume\n")
	out, runErr := cmd.CombinedOutput()
	if cctx.Err() == context.DeadlineExceeded && len(out) > 0 {
		return string(out), nil
	}
	if runErr != nil && len(out) == 0 {
		return "", runErr
	}
	return string(out), nil
}

func (s *Server) androidFridaRun(w http.ResponseWriter, r *http.Request) {
	serial, ok := checkSerial(w, r)
	if !ok {
		return
	}
	var req struct {
		PackageName  string `json:"package_name"`
		ScriptName   string `json:"script_name"`
		CustomScript string `json:"custom_script"`
		Spawn        bool   `json:"spawn"`
		TimeoutSec   int    `json:"timeout_sec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pkg := strings.TrimSpace(req.PackageName)
	if !validPkgRE.MatchString(pkg) {
		writeErr(w, 400, "invalid package_name")
		return
	}
	out, err := runFridaScript(r.Context(), serial, pkg, req.ScriptName, req.CustomScript, req.Spawn, req.TimeoutSec)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "output": out})
}
