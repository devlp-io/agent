package server

import "testing"

func TestInvestigationMessage(t *testing.T) {
	ok := investigationReq{Kind: "phone", Value: "+252610000000", CaseRef: "C-1", Reason: "Fraud complaint filed by a customer"}
	if _, err := investigationMessage(ok); err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]investigationReq{
		"no case":   {Kind: "phone", Value: "1", Reason: ok.Reason},
		"no reason": {Kind: "phone", Value: "1", CaseRef: "C-1"},
		"no value":  {Kind: "profile", CaseRef: "C-1", Reason: ok.Reason},
		"bad kind":  {Kind: "face", Value: "1", CaseRef: "C-1", Reason: ok.Reason},
	} {
		if _, err := investigationMessage(req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
