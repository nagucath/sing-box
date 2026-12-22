package openconnect

import (
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-openconnect"
)

func TestBrowserRequest(t *testing.T) {
	names := []string{"one", "two"}
	early := []string{"early"}
	for _, test := range []struct {
		input openconnect.BrowserRequest
		want  adapter.VPNBrowserRequest
	}{
		{openconnect.BrowserRequest{CallbackURLPrefixes: names},
			adapter.VPNBrowserRequest{Callback: &adapter.VPNBrowserCallback{Prefixes: names}}},
		{openconnect.BrowserRequest{FinalURL: "callback", CookieNames: names, EarlyCookieNames: early},
			adapter.VPNBrowserRequest{Cookies: &adapter.VPNBrowserCookies{FinalURL: "callback", Names: names, EarlyNames: early}}},
		{openconnect.BrowserRequest{HeaderNames: names},
			adapter.VPNBrowserRequest{Headers: &adapter.VPNBrowserHeaders{Alternatives: names}}},
	} {
		test.input.URL = "https://example.com"
		test.want.URL, test.want.CacheID = test.input.URL, "cache"
		if got := browserRequest(&test.input, "cache"); !reflect.DeepEqual(got, &test.want) {
			t.Errorf("browser request = %+v, want %+v", got, &test.want)
		}
	}
}
