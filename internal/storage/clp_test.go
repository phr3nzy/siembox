package storage

import (
	"bytes"
	"math"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func TestCLPRoundTripEdgeCases(t *testing.T) {
	var allBytes [256]byte
	for i := range allBytes {
		allBytes[i] = byte(i)
	}

	cases := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"single_open_brace", "{"},
		{"all_bytes_00_ff", string(allBytes[:])},
		{"all_bytes_json_prefixed", "{" + string(allBytes[:])},
		{"placeholders_plain", "hello \x10 \x11 \x12 \x13 \x10\x11\x12\x13 world"},
		{"placeholders_json", `{"a":"\x10\x11\x12\x13","b":` + "\x10\x11\x12\x13}"},
		{"leading_zeros_int", "code=007 port=000080 id=012345"},
		{"negative_zero_plus", "delta=-0 offset=+42 neg=-42 zero=0"},
		{"json_non_canonical_nums", `{"a":007,"b":-0,"c":+12,"d":1.25e-4,"e":18446744073709551615}`},
		{"int64_bounds", "min=-9223372036854775808 max=9223372036854775807 over=9223372036854775808 under=-9223372036854775809"},
		{"ipv4_valid_and_invalid", "ok=192.168.1.1 min=0.0.0.0 max=255.255.255.255 bad1=01.2.3.4 bad2=1.2.3.256 bad3=1.2.3"},
		{"non_utf8", "raw=\xff\xfe\xfd\x80\x81 json={\xff\xfe}"},
		{"non_utf8_json", `{"raw":"` + "\xff\xfe\x10\x11\x12\x13" + `","ok":"🚀🔥✅"}`},
		{"escaped_json_strings", `{"msg":"hello \"quoted\" \\ slash \n newline \\\"nested\\\"","path":"C:\\temp\\10.0.0.1"}`},
		{"unterminated_json", `{"k":"v","broken":"unclosed\`},
		{"vpc_flow", "2 123456789012 eni-0a1b2c3d4e5f60001 10.0.3.14 10.0.19.22 45123 443 6 12 8400 1764583200 1764583230 ACCEPT OK"},
		{"access_log", "GET /api/v1/orders/12345 completed status=200 duration_ms=17 src=198.51.100.42"},
	}

	// Deeply nested 100KB JSON.
	var deep strings.Builder
	deep.WriteByte('{')
	for i := 0; i < 3500; i++ {
		if i > 0 {
			deep.WriteByte(',')
		}
		deep.WriteString(`"k`)
		deep.WriteString(strconv.Itoa(i))
		deep.WriteString(`":{"ip":"10.0.`)
		deep.WriteString(strconv.Itoa(i % 256))
		deep.WriteByte('.')
		deep.WriteString(strconv.Itoa((i%254)+1))
		deep.WriteString(`","n":`)
		deep.WriteString(strconv.Itoa(i * 17))
		deep.WriteByte('}')
	}
	deep.WriteByte('}')
	if deep.Len() < 100*1024 {
		t.Fatalf("expected >100KB nested JSON, got %d", deep.Len())
	}
	cases = append(cases, struct {
		name string
		in   string
	}{"deep_100kb_json", deep.String()})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := EncodeCLP(tc.in)
			got, err := DecodeCLPRecord(rec)
			if err != nil {
				t.Fatalf("DecodeCLPRecord error: %v", err)
			}
			if got != tc.in {
				t.Fatalf("roundtrip mismatch (len got=%d want=%d)", len(got), len(tc.in))
			}
			ct := compileCLPTemplate(rec.Template)
			if ct == nil {
				t.Fatalf("compileCLPTemplate returned nil")
			}
			var slab clpBodySlab
			got2, err := slab.allocString(ct, rec.Template, rec.SVars, rec.IVars, rec.IPVars, rec.HVars)
			if err != nil {
				t.Fatalf("compiled slab Decode error: %v", err)
			}
			if got2 != tc.in {
				t.Fatalf("compiled slab mismatch (len got=%d want=%d)", len(got2), len(tc.in))
			}
		})
	}
}

func TestCLPBackrefAndSpecialBytes(t *testing.T) {
	in := `{"id":"11112222-3333-4444-8555-666677778888","req":"req_0123456789abcdef","ts":1764583200000,"ip":"198.51.100.77","detail":{"eventID":"11112222-3333-4444-8555-666677778888","req2":"req_0123456789abcdef","xff":"198.51.100.77","ts2":1764583200000},"raw":"` + "\x14\x15\x16\x17\x18\x19\x1a" + `"}`
	rec := EncodeCLP(in)
	if len(rec.HVars) != 2 || len(rec.IPVars) != 1 || len(rec.IVars) != 1 {
		t.Fatalf("expected backrefs + HVars deduplication, got h=%d s=%d ip=%d i=%d", len(rec.HVars), len(rec.SVars), len(rec.IPVars), len(rec.IVars))
	}
	got, err := DecodeCLPRecord(rec)
	if err != nil || got != in {
		t.Fatalf("DecodeCLPRecord mismatch: got=%q err=%v", got, err)
	}
	ct := compileCLPTemplate(rec.Template)
	var slab clpBodySlab
	got2, err := slab.allocString(ct, rec.Template, rec.SVars, rec.IVars, rec.IPVars, rec.HVars)
	if err != nil || got2 != in {
		t.Fatalf("compiled Decode mismatch: got=%q err=%v", got2, err)
	}
}

func TestCLPClassificationInvariants(t *testing.T) {
	// Canonical int64 bounds.
	rec := EncodeCLP("a=" + strconv.FormatInt(math.MinInt64, 10) + " b=" + strconv.FormatInt(math.MaxInt64, 10) + " c=007 d=-0 e=+5 f=18446744073709551615")
	if len(rec.IVars) != 2 || rec.IVars[0] != math.MinInt64 || rec.IVars[1] != math.MaxInt64 {
		t.Fatalf("unexpected IVars: %+v", rec.IVars)
	}
	if len(rec.SVars) != 4 {
		t.Fatalf("expected 4 SVars (007, -0, +5, uint64 overflow), got %+v", rec.SVars)
	}

	// Canonical IPv4 vs leading zero + netip.AddrFrom4 exact match.
	recIP := EncodeCLP("ip1=10.0.1.250 ip2=010.0.1.250 ip3=0.0.0.0 ip4=255.255.255.255")
	if len(recIP.IPVars) != 3 {
		t.Fatalf("expected 3 IPVars, got %+v", recIP.IPVars)
	}
	wantAddrs := []string{"10.0.1.250", "0.0.0.0", "255.255.255.255"}
	for i, v := range recIP.IPVars {
		addr := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String()
		if addr != wantAddrs[i] {
			t.Fatalf("ip[%d] got %q want %q", i, addr, wantAddrs[i])
		}
	}
}

func FuzzCLPRoundTrip(f *testing.F) {
	seeds := []string{
		"",
		"{",
		"{}",
		`{"timestamp":1764583200000,"action":"BLOCK","httpRequest":{"clientIp":"198.51.100.1","headers":[{"name":"Host","value":"api.acme-shop.com"}]}}`,
		"2 123456789012 eni-0a1b 10.0.0.1 10.0.0.2 443 8080 6 10 1000 1764583200 1764583230 ACCEPT OK",
		"hello \x10\x11\x12\x13 world 007 -0 +1 18446744073709551615",
		`{"esc":"a\"b\\c","raw":"` + "\xff\xfe\x10\x11\x12\x13" + `"}`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		rec := EncodeCLP(in)
		out, err := DecodeCLPRecord(rec)
		if err != nil {
			t.Fatalf("DecodeCLPRecord(%q) failed: %v", in, err)
		}
		if out != in {
			t.Fatalf("FuzzCLPRoundTrip mismatch: len(in)=%d len(out)=%d", len(in), len(out))
		}
	})
}

func BenchmarkCLPWAFHeaderModes(b *testing.B) {
	rng := rand.New(rand.NewPCG(1, 2))
	samples := make([]string, 256)
	for i := range samples {
		samples[i] = `{"timestamp":1764583200000,"action":"ALLOW","httpRequest":{"clientIp":"198.51.100.` +
			strconv.Itoa(1+rng.IntN(250)) + `","country":"US","headers":[{"name":"Host","value":"api.acme-shop.com"},{"name":"User-Agent","value":"Mozilla/5.0"},{"name":"Accept","value":"*/*"},{"name":"Accept-Encoding","value":"gzip"},{"name":"Accept-Language","value":"en-US"},{"name":"X-Forwarded-For","value":"198.51.100.` +
			strconv.Itoa(1+rng.IntN(250)) + `"},{"name":"X-Forwarded-Proto","value":"https"},{"name":"X-Forwarded-Port","value":"443"},{"name":"X-Amzn-Trace-Id","value":"1-67543210-abcdef` +
			strconv.Itoa(i) + `"},{"name":"Connection","value":"keep-alive"}],"uri":"/v1/quotes","httpMethod":"POST","requestId":"req` +
			strconv.Itoa(i) + `"}}`
	}

	for _, staticHeaders := range []bool{true, false} {
		name := "StaticHeaderNames=true"
		if !staticHeaders {
			name = "StaticHeaderNames=false"
		}
		b.Run(name+"/Encode", func(b *testing.B) {
			var sc clpScratch
			var totalSVars int
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				rec := encodeCLPOpts(samples[i%len(samples)], staticHeaders, &sc)
				totalSVars = len(rec.SVars)
			}
			b.ReportMetric(float64(totalSVars), "s_vars")
		})
		b.Run(name+"/Decode", func(b *testing.B) {
			var sc clpScratch
			encoded := make([]CLPRecord, len(samples))
			for i, s := range samples {
				encoded[i] = encodeCLPOpts(s, staticHeaders, &sc)
			}
			var dst []byte
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r := &encoded[i%len(encoded)]
				var err error
				dst, err = appendDecodedCLP(dst[:0], r.Template, r.SVars, r.IVars, r.IPVars, r.HVars)
				if err != nil {
					b.Fatal(err)
				}
				if !bytes.Equal(dst, []byte(samples[i%len(encoded)])) {
					b.Fatal("mismatch")
				}
			}
		})
	}
}
