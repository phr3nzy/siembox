package integrations_test

import (
	"testing"

	"github.com/phr3nzy/siembox/internal/integrations"
)

func TestValidateBaseURLBlocksNAT64AndBenchmarkingCIDRs(t *testing.T) {
	blocked := []string{
		"https://[64:ff9b::1]/api",
		"https://[64:ff9b::127.0.0.1]/api",
		"http://198.18.0.1/api",
		"http://198.19.255.254/api",
		"http://metadata.internal/api",
		"http://localhost./api",
		"http://0x7f000001/api",
	}
	for _, u := range blocked {
		if err := integrations.ValidateBaseURL(u, false); err == nil {
			t.Fatalf("expected SSRF error for %q", u)
		}
	}
	if err := integrations.ValidateBaseURL("https://api.github.com", false); err != nil {
		t.Fatalf("expected public URL allowed, got %v", err)
	}
}
