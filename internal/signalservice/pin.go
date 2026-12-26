package signalservice

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto/svr2"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	pb "google.golang.org/protobuf/proto"
)

// Keep in sync with libsignal rust/net/src/env.rs production SVR2 endpoints.
var svrEnclaves = []string{
	"fdbbacdc0c043d0d53fe1440f62728de0386f45ab0a275bd8f99e03a02af355e",
	"ced8217b26228e4b210c985786999d095c4958a94faf37b14acaf25c4cbb02a4",
}
var errEnclaveRetired = errors.New("SVR2 enclave unavailable")

func (s *Service) svrRequest(ctx context.Context, auth BasicAuth, enclave []byte, req *svr2.Request) (*svr2.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client := *s.transport.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	headers := http.Header{}
	headers.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth.Username+":"+auth.Password)))
	conn, response, err := websocket.Dial(ctx, "wss://svr2.signal.org/v1/"+hex.EncodeToString(enclave), &websocket.DialOptions{HTTPClient: &client, HTTPHeader: headers})
	if err != nil {
		if response != nil && response.StatusCode == 404 {
			return nil, errEnclaveRetired
		}
		return nil, fmt.Errorf("SVR2 connect: %w", err)
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)
	read := func() ([]byte, error) {
		kind, data, err := conn.Read(ctx)
		if err != nil {
			return nil, err
		}
		if kind != websocket.MessageBinary {
			return nil, errors.New("unexpected SVR2 frame")
		}
		return data, nil
	}
	attestation, err := read()
	if err != nil {
		return nil, err
	}
	plain, err := pb.Marshal(req)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	reply, err := libsignal.SVR2Request(enclave, attestation, plain, func(frame []byte) ([]byte, error) {
		if err := conn.Write(ctx, websocket.MessageBinary, frame); err != nil {
			return nil, err
		}
		return read()
	})
	if err != nil {
		return nil, err
	}
	defer clear(reply)
	var out svr2.Response
	if err = pb.Unmarshal(reply, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type svrExchange func(*svr2.Request) (*svr2.Response, error)

func backupPIN(exchange svrExchange, access [32]byte, wrapped []byte) error {
	backup, err := exchange(&svr2.Request{Inner: &svr2.Request_Backup{Backup: &svr2.BackupRequest{Data: wrapped, Pin: access[:], MaxTries: 10}}})
	if err != nil {
		return err
	}
	if backup.GetBackup().GetStatus() != svr2.BackupResponse_OK {
		return errors.New("SVR2 backup rejected")
	}
	expose, err := exchange(&svr2.Request{Inner: &svr2.Request_Expose{Expose: &svr2.ExposeRequest{Data: wrapped}}})
	if err != nil {
		return fmt.Errorf("SVR2 backup saved but not exposed: %w", err)
	}
	if expose.GetExpose().GetStatus() != svr2.ExposeResponse_OK {
		return errors.New("SVR2 expose rejected")
	}
	return nil
}

func updateEnclave(exchange svrExchange, user string, enclave, pin, master []byte, remove bool) error {
	if remove {
		result, err := exchange(&svr2.Request{Inner: &svr2.Request_Delete{Delete: &svr2.DeleteRequest{}}})
		if err != nil {
			return err
		}
		if result.GetDelete() == nil {
			return errors.New("SVR2 delete not acknowledged")
		}
		return nil
	}
	if len(master) != 32 || len(pin) == 0 {
		return errors.New("PIN and account master key required")
	}
	access, key, err := libsignal.SVR2PINKeys(pin, user, enclave)
	if err != nil {
		return err
	}
	defer clear(access[:])
	defer clear(key[:])
	wrapped := signalcrypto.WrapSVRKey(key, [32]byte(master))
	defer clear(wrapped)
	return backupPIN(exchange, access, wrapped)
}

// ChangePIN updates recovery data before changing the registration lock.
// Never persist the user's PIN or send it to the account API.
func (s *Service) ChangePIN(ctx context.Context, value string, remove bool, lock func([]byte) error) error {
	if s.localDeviceID != 1 {
		return errors.New("registration PIN requires a primary account")
	}
	pin := signalcrypto.NormalizePIN(value)
	defer clear(pin)
	if !remove && len(pin) == 0 {
		return errors.New("PIN required")
	}
	acct, err := s.store.LoadAccount()
	if err != nil {
		return err
	}
	if acct == nil || acct.ACI != s.localACI || acct.DeviceID != 1 {
		return errors.New("primary account unavailable")
	}
	if !remove && len(acct.MasterKey) == 0 {
		if err = InitPrimarySecrets(acct); err != nil {
			return err
		}
		if err = s.store.SaveAccount(acct); err != nil {
			return err
		}
	}
	var auth BasicAuth
	status, err := s.transport.GetJSON(ctx, "/v2/svr/auth", &s.auth, &auth)
	if err != nil {
		return err
	}
	if status != 200 || auth.Username == "" || auth.Password == "" {
		return fmt.Errorf("SVR2 credentials unavailable (status %d)", status)
	}
	for i, measurement := range s.enclaveMeasurements() {
		enclave, err := hex.DecodeString(measurement)
		if err != nil {
			return err
		}
		err = updateEnclave(func(request *svr2.Request) (*svr2.Response, error) { return s.svrRequest(ctx, auth, enclave, request) }, auth.Username, enclave, pin, acct.MasterKey, remove)
		if i > 0 && errors.Is(err, errEnclaveRetired) {
			continue
		}
		if err != nil {
			return fmt.Errorf("registration lock unchanged, recovery update failed on enclave %d: %w", i+1, err)
		}
	}
	if err = lock(acct.MasterKey); err != nil {
		return fmt.Errorf("recovery data changed but registration lock update failed: %w", err)
	}
	return nil
}

// recoverRegistrationLock is called only after verified ownership and an
// explicit registration-lock challenge. An incorrect PIN ends the attempt.
func (s *Service) recoverRegistrationLock(ctx context.Context, challenge []byte, value string) (string, []byte, error) {
	var data struct{ SVR2Credentials BasicAuth }
	if err := json.Unmarshal(challenge, &data); err != nil {
		return "", nil, errors.New("invalid registration lock challenge")
	}
	pin := signalcrypto.NormalizePIN(value)
	defer clear(pin)
	if len(pin) == 0 {
		return "", nil, errors.New("registration lock PIN required")
	}
	auth := data.SVR2Credentials
	if auth.Username == "" || auth.Password == "" {
		return "", nil, errors.New("missing SVR2 credentials")
	}
	for _, measurement := range s.enclaveMeasurements() {
		enclave, err := hex.DecodeString(measurement)
		if err != nil {
			return "", nil, err
		}
		access, key, err := libsignal.SVR2PINKeys(pin, auth.Username, enclave)
		if err != nil {
			return "", nil, err
		}
		defer clear(access[:])
		defer clear(key[:])
		result, err := s.svrRequest(ctx, auth, enclave, &svr2.Request{Inner: &svr2.Request_Restore{Restore: &svr2.RestoreRequest{Pin: access[:]}}})
		if errors.Is(err, errEnclaveRetired) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		record := result.GetRestore()
		switch record.GetStatus() {
		case svr2.RestoreResponse_MISSING:
			continue
		case svr2.RestoreResponse_PIN_MISMATCH:
			return "", nil, fmt.Errorf("incorrect PIN, %d attempts remaining", record.Tries)
		case svr2.RestoreResponse_OK:
			master, err := signalcrypto.UnwrapSVRKey(key, record.Data)
			if err != nil {
				return "", nil, err
			}
			defer clear(master[:])
			token, err := libsignal.RegistrationLockToken(master)
			if err != nil {
				return "", nil, err
			}
			return hex.EncodeToString(token[:]), append([]byte(nil), master[:]...), nil
		default:
			return "", nil, errors.New("unexpected registration lock recovery response")
		}
	}
	return "", nil, errors.New("no registration lock recovery data")
}
