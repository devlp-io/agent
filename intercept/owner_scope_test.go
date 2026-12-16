package intercept

import "testing"

func TestOutOfScope(t *testing.T) {
	i := &Interceptor{}
	allow := []string{"beco.so", "10.0.0.0/24"}
	for cmd, blocked := range map[string]bool{
		"curl https://beco.so/login":            false,
		"nmap api.beco.so":                      false,
		"curl http://10.0.0.7:8080/":            false,
		"python3 scan.py --out report.json":     false,
		"ls /usr/lib/x/libc.so":                 false,
		"nmap google.com":                       true,
		"curl https://evilbeco.so":              true,
		"curl https://beco.so.attacker.com":     true,
		"curl http://10.0.1.7/":                 true,
		"curl https://beco.so; ping hormuud.so": true,
	} {
		_, got := i.OutOfScope(allow, "Bash", []byte(`{"command":"`+cmd+`"}`))
		if got != blocked {
			t.Errorf("%q: blocked=%v, want %v", cmd, got, blocked)
		}
	}
	if _, got := i.OutOfScope(nil, "WebFetch", []byte(`{"url":"https://beco.so"}`)); !got {
		t.Error("an empty allowlist must refuse every target")
	}
}
