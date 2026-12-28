package store

import (
	"testing"
	"time"

	"github.com/gwillem/signal-go/internal/libsignal"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// A peer keeps using its session until it hears from us. Its messages must
// stay readable after we reset the session, although the one-time key is gone.
func TestArchivedSessionStillDecrypts(t *testing.T) {
	const bobID = "bob-uuid"
	for name, reset := range map[string]func(*Store, *libsignal.Address) error{
		"stale device": func(s *Store, _ *libsignal.Address) error { return s.ArchiveSession(bobID, 1) },
		"end session":  func(s *Store, _ *libsignal.Address) error { return s.EndSessions(bobID) },
		"retry receipt": func(s *Store, bob *libsignal.Address) error {
			// Answer Bob, so that the session has a ratchet key to compare.
			local := must(libsignal.NewAddress("alice-uuid", 1))
			defer local.Destroy()
			msg := must(libsignal.Encrypt([]byte("hi"), bob, local, s, s, time.Now()))
			defer msg.Destroy()
			raw := must(msg.Serialize())
			// Signal message: version byte, then field 1 with the ratchet key.
			key := must(libsignal.DeserializePublicKey(raw[3 : 3+33]))
			defer key.Destroy()
			if !must(s.ArchiveMatchingSession(bobID, 1, key)) {
				t.Error("session not archived")
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := tempStore(t)
			aliceKey, bobKey := must(libsignal.GeneratePrivateKey()), must(libsignal.GeneratePrivateKey())
			defer aliceKey.Destroy()
			defer bobKey.Destroy()
			if err := s.SetIdentity(aliceKey, 1); err != nil {
				t.Fatal(err)
			}
			alicePub := must(aliceKey.PublicKey())
			defer alicePub.Destroy()
			alice, bob := must(libsignal.NewAddress("alice-uuid", 1)), must(libsignal.NewAddress(bobID, 1))
			defer alice.Destroy()
			defer bob.Destroy()

			// Alice publishes keys.
			pre, signed, kyber := must(libsignal.GeneratePrivateKey()), must(libsignal.GeneratePrivateKey()), must(libsignal.GenerateKyberKeyPair())
			defer pre.Destroy()
			defer signed.Destroy()
			defer kyber.Destroy()
			prePub, signedPub, kyberPub := must(pre.PublicKey()), must(signed.PublicKey()), must(kyber.PublicKey())
			defer prePub.Destroy()
			defer signedPub.Destroy()
			defer kyberPub.Destroy()
			signedSig := must(aliceKey.Sign(must(signedPub.Serialize())))
			kyberSig := must(aliceKey.Sign(must(kyberPub.Serialize())))
			preRec := must(libsignal.NewPreKeyRecord(7, prePub, pre))
			defer preRec.Destroy()
			signedRec := must(libsignal.NewSignedPreKeyRecord(8, 1, signedPub, signed, signedSig))
			defer signedRec.Destroy()
			kyberRec := must(libsignal.NewKyberPreKeyRecord(9, 1, kyber, kyberSig))
			defer kyberRec.Destroy()
			for _, err := range []error{
				s.StorePreKey(7, must(preRec.Serialize())),
				s.StoreSignedPreKey(8, must(signedRec.Serialize())),
				s.StoreKyberPreKey(9, must(kyberRec.Serialize())),
			} {
				if err != nil {
					t.Fatal(err)
				}
			}
			bundle := must(libsignal.NewPreKeyBundle(1, 1, 7, prePub, 8, signedPub, signedSig, alicePub, 9, kyberPub, kyberSig))
			defer bundle.Destroy()

			bobSessions, bobIdentity := libsignal.NewMemorySessionStore(), libsignal.NewMemoryIdentityKeyStore(bobKey, 2)
			if err := libsignal.ProcessPreKeyBundle(bundle, alice, bob, bobSessions, bobIdentity, time.Now()); err != nil {
				t.Fatal(err)
			}
			deliver := func(text string) {
				t.Helper()
				msg := must(libsignal.Encrypt([]byte(text), alice, bob, bobSessions, bobIdentity, time.Now()))
				defer msg.Destroy()
				pkm := must(libsignal.DeserializePreKeySignalMessage(must(msg.Serialize())))
				defer pkm.Destroy()
				got, err := libsignal.DecryptPreKeyMessage(pkm, bob, alice, s, s, s, s, s)
				if err != nil || string(got) != text {
					t.Fatalf("%q: got %q, %v", text, got, err)
				}
			}
			deliver("first")
			if rec, err := s.LoadPreKey(7); err == nil {
				rec.Destroy()
				t.Fatal("one-time key not used")
			}
			if err := reset(s, bob); err != nil {
				t.Fatal(err)
			}
			rec := must(s.LoadSession(bob))
			if rec == nil {
				t.Fatal("session deleted")
			}
			usable, err := rec.HasUsableSenderChain(time.Now())
			rec.Destroy()
			if err != nil || usable {
				t.Fatal("reset session is still used for sending", err)
			}
			deliver("second")
		})
	}
}

func TestEndSessionsRemovesUnreadableRecord(t *testing.T) {
	s := tempStore(t)
	addr := must(libsignal.NewAddress("bob-uuid", 1))
	defer addr.Destroy()
	if err := s.StoreSession(addr, []byte("garbage")); err != nil {
		t.Fatal(err)
	}
	if err := s.EndSessions("bob-uuid"); err != nil {
		t.Fatal(err)
	}
	if rec, err := s.LoadSession(addr); rec != nil || err != nil {
		t.Fatal("unreadable session kept", err)
	}
}
