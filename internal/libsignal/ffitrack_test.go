//go:build ffitrack

package libsignal

import "testing"

func TestFFILeakDetection(t *testing.T) {
	before := FFIReportLeaks(nil)
	key, err := GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	if FFIReportLeaks(nil) != before+1 {
		t.Fatal("untracked key")
	}
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Destroy()
	if FFIReportLeaks(nil) != before+2 {
		t.Fatal("untracked accessor result")
	}
	pub.Destroy()
	key.Destroy()
	if FFIReportLeaks(nil) != before {
		t.Fatal("destroy did not release tracking")
	}
}
