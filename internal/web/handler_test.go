package web

import (
	"strings"
	"testing"
)

func TestParseCloudflareTrace(t *testing.T) {
	sample := `fl=123f45
h=1.1.1.1
ip=104.28.200.15
ts=1798471234.123
visit_scheme=https
uag=Go-http-client/1.1
colo=NRT
sliver=none
http=http/1.1
loc=JP
tls=TLSv1.3
sni=off
warp=on
gateway=off
`
	trace := parseCloudflareTrace(strings.NewReader(sample))
	if trace["ip"] != "104.28.200.15" {
		t.Errorf("ip = %q, want 104.28.200.15", trace["ip"])
	}
	if trace["warp"] != "on" {
		t.Errorf("warp = %q, want on", trace["warp"])
	}
	if trace["loc"] != "JP" {
		t.Errorf("loc = %q, want JP", trace["loc"])
	}
	if trace["colo"] != "NRT" {
		t.Errorf("colo = %q, want NRT", trace["colo"])
	}
}
