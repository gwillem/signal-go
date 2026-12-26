package signalservice

import (
	"fmt"
	"net/http"

	"github.com/gwillem/signal-go/internal/libsignal"
)

// Staging uses independent trust roots, group parameters and SVR2 measurements.
// See Signal-Android app/build.gradle.kts and libsignal rust/net/src/env.rs.
const StagingAPI = "https://chat.staging.signal.org"
const stagingGroupParams = "ABSY21VckQcbSXVNCGRYJcfWHiAMZmpTtTELcDmxgdFbtp/bWsSxZdMKzfCp8rvIs8ocCU3B37fT3r4Mi5qAemeGeR2X+/YmOGR5ofui7tD5mDQfstAI9i+4WpMtIe8KC3wU5w3Inq3uNWVmoGtpKndsNfwJrCg0Hd9zmObhypUnSkfYn2ooMOOnBpfdanRtrvetZUayDMSC5iSRcXKpdlukrpzzsCIvEwjwQlJYVPOQPj4V0F4UXXBdHSLK05uoPBCQG8G9rYIGedYsClJXnbrgGYG3eMTG5hnx4X4ntARBgELuMWWUEEfSK0mjXg+/2lPmWcTZWR9nkqgQQP0tbzuiPm74H2wMO4u1Wafe+UwyIlIT9L7KLS19Aw8r4sPrXZSSsOZ6s7M1+rTJN0bI5CKY2PX29y5Ok3jSWufIKcgKOnWoP67d5b2du2ZVJjpjfibNIHbT/cegy/sBLoFwtHogVYUewANUAXIaMPyCLRArsKhfJ5wBtTminG/PAvuBdJ70Z/bXVPf8TVsR292zQ65xwvWTejROW6AZX6aqucUjlENAErBme1YHmOSpU6tr6doJ66dPzVAWIanmO/5mgjNEDeK7DDqQdB1xd03HT2Qs2TxY3kCK8aAb/0iM0HQiXjxZ9HIgYhbtvGEnDKW5ILSUydqH/KBhW4Pb0jZWnqN/YgbWDKeJxnDbYcUob5ZY5Lt5ZCMKuaGUvCJRrCtuugSMaqjowCGRempsDdJEt+cMaalhZ6gczklJB/IbdwENW9KeVFPoFNFzhxWUIS5ML9riVYhAtE6JE5jX0xiHNVIIPthb458cfA8daR0nYfYAUKogQArm0iBezOO+mPk5vCNWI+wwkyFCqNDXz/qxl1gAntuCJtSfq9OC3NkdhQlgYQ=="

var stagingTrustRoots = []string{"BbqY1DzohE4NUZoVF+L18oUPrK3kILllLEJh2UnPSsEx", "BYhU6tPjqP46KGZEzRs1OL4U39V5dlPJ/X09ha4rErkm"}

func groupServerParams(staging bool) string {
	if staging {
		return stagingGroupParams
	}
	return libsignal.SignalServerPublicParams
}

func (s *Service) staging() bool { return s.transport != nil && s.transport.baseURL == StagingAPI }
func (s *Service) enclaveMeasurements() []string {
	if s.staging() {
		return []string{"0ff2d7d4efbe7cfc24ac069a16fba898928dbe6c40d500c8b6da55733c727d6e"}
	}
	return svrEnclaves
}

// StagingTransport routes common CDN, storage and SVR URLs, including
// WebSocket upgrades, without modifying caller-owned requests.
type StagingTransport struct{ Base http.RoundTripper }

func (s StagingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var host string
	switch req.URL.Hostname() {
	case "chat.signal.org":
		return nil, fmt.Errorf("refusing live chat request in staging")
	case "cdn.signal.org":
		host = "cdn-staging.signal.org"
	case "cdn2.signal.org":
		host = "cdn2-staging.signal.org"
	case "cdn3.signal.org":
		host = "cdn3-staging.signal.org"
	case "storage.signal.org":
		host = "storage-staging.signal.org"
	case "svr2.signal.org":
		host = "svr2.staging.signal.org"
	default:
		return s.Base.RoundTrip(req)
	}
	copy := req.Clone(req.Context())
	copy.URL.Host = host
	copy.Host = host
	return s.Base.RoundTrip(copy)
}
