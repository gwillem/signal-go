package signalservice

import (
	"net/http"
	"testing"

	"github.com/gwillem/signal-go/internal/libsignal"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestStagingIsolation(t *testing.T) {
	for src, want := range map[string]string{"cdn.signal.org": "cdn-staging.signal.org", "storage.signal.org": "storage-staging.signal.org", "svr2.signal.org": "svr2.staging.signal.org", "chat.staging.signal.org": "chat.staging.signal.org"} {
		req, err := http.NewRequest("GET", "https://"+src+"/test", nil)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		tr := StagingTransport{Base: roundTripFunc(func(r *http.Request) (*http.Response, error) { got = r.URL.Host; return nil, nil })}
		if _, err = tr.RoundTrip(req); err != nil || got != want || req.URL.Host != src {
			t.Fatal(got, err)
		}
	}
	for _, stage := range []bool{false, true} {
		roots, err := loadTrustRoots(stage)
		if err != nil {
			t.Fatal(err)
		}
		for _, root := range roots {
			root.Destroy()
		}
		params, err := libsignal.NewServerPublicParamsFromBase64(groupServerParams(stage))
		if err != nil {
			t.Fatal(err)
		}
		params.Close()
	}
}
