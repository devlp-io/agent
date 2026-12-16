package server

import "testing"

func TestOwnableDomain(t *testing.T) {
	for raw, ok := range map[string]bool{
		"beco.so": true, "https://app.beco.so/x": true, "*.beco.so": true,
		"so": false, "com.so": false, "co.uk": false, "10.0.0.1": false, "": false,
	} {
		if _, err := ownableDomain(raw); (err == nil) != ok {
			t.Errorf("%q: err=%v, want ok=%v", raw, err, ok)
		}
	}
	_, a := domainRecord("k", "u1", "beco.so")
	_, b := domainRecord("k", "u2", "beco.so")
	if a == b {
		t.Error("two users must get different records")
	}
}
