package server

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMobileAnalyzeAPKAndEndpointsAndConfinement(t *testing.T) {
	tmp := t.TempDir()
	apkPath := filepath.Join(tmp, "sample.apk")

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	writeEntry := func(name string, data []byte) {
		f, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			t.Fatal(err)
		}
	}

	writeEntry("AndroidManifest.xml", []byte(`<?xml version="1.0" encoding="utf-8"?>
<manifest package="com.somscan.testapp">
  <application android:debuggable="true" android:usesCleartextTraffic="true" android:allowBackup="true" />
</manifest>`))
	writeEntry("classes.dex", []byte("dex\n035\x00https://api.somscan-demo.io/v1/auth/login\x00https://staging-pay.somscan-demo.io/checkout\x00AKIA1234567890ABCDEF\x00"))
	writeEntry("lib/arm64-v8a/libnative.so", []byte("\x7fELFhttps://internal-admin.somscan-demo.io/status\x00"))
	writeEntry("META-INF/CERT.RSA", []byte("dummy-pkcs7"))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	// Append APK Sig Block 42 marker at tail
	raw := append(buf.Bytes(), []byte("APK Sig Block 42")...)
	if err := os.WriteFile(apkPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	unpackDir := filepath.Join(tmp, "unpacked")
	meta, sha, err := analyzeAndUnpackAPK(apkPath, unpackDir)
	if err != nil {
		t.Fatalf("analyzeAndUnpackAPK failed: %v", err)
	}
	if len(sha) != 64 {
		t.Fatalf("unexpected sha256 length: %q", sha)
	}
	if meta.DEXCount != 1 || len(meta.ABIs) != 1 || meta.ABIs[0] != "arm64-v8a" {
		t.Fatalf("unexpected dex/abi counts: dex=%d abis=%v", meta.DEXCount, meta.ABIs)
	}
	if !meta.Signing.V1Present || !meta.Signing.V2Present {
		t.Fatalf("expected both v1 and v2 signatures detected, got %+v", meta.Signing)
	}
	if len(meta.Endpoints) < 3 {
		t.Fatalf("expected >= 3 extracted endpoints, got %d (%+v)", len(meta.Endpoints), meta.Endpoints)
	}
	foundAWS := false
	for _, s := range meta.Secrets {
		if strings.Contains(s.Kind, "AWS") {
			foundAWS = true
			if strings.Contains(s.Match, "1234567890ABCD") {
				t.Fatalf("secret match was not masked: %q", s.Match)
			}
		}
	}
	if !foundAWS {
		t.Fatal("expected AWS secret detection")
	}

	if _, ok := confineSubPath(unpackDir, "../../etc/passwd"); ok {
		t.Fatal("confineSubPath allowed directory traversal")
	}
	if _, ok := confineSubPath(unpackDir, "assets/config.json"); !ok {
		t.Fatal("confineSubPath rejected valid relative path")
	}
}
