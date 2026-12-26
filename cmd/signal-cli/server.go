package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"
	client "github.com/gwillem/signal-go"
)

type event struct {
	id    string
	value object
}
type hub struct {
	mu      sync.Mutex
	history []event
	clients map[chan event]struct{}
}

func (h *hub) publish(v object) {
	ev := event{uuid.NewString(), v}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.history = append(h.history, ev)
	if len(h.history) > 1000 {
		h.history[0] = event{}
		h.history = h.history[1:]
	}
	for ch := range h.clients {
		select {
		case ch <- ev:
		default:
			delete(h.clients, ch)
			close(ch)
		}
	}
}

// Subscribe and snapshot under a single lock so a reconnect cannot lose events.
func (h *hub) subscribe(last string) ([]event, <-chan event, func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var replay []event
	if last != "" {
		start := 0
		for i, e := range h.history {
			if e.id == last {
				start = i + 1
				break
			}
		}
		replay = append(replay, h.history[start:]...)
	}
	ch := make(chan event, 64)
	if h.clients == nil {
		h.clients = map[chan event]struct{}{}
	}
	h.clients[ch] = struct{}{}
	return replay, ch, func() { h.mu.Lock(); delete(h.clients, ch); h.mu.Unlock() }
}

type server struct {
	stdio          bool
	ctx            context.Context
	app            *app
	opts           options
	mode           string
	output, stderr io.Writer
	outMu          sync.Mutex
	json           bool
	interval       time.Duration
	events         hub
	mu             sync.Mutex
	allReceivers   int
	workers        map[string]*receiveWorker
	linkMu         sync.Mutex
	links          map[string]*pendingLink
	linkWorkers    sync.WaitGroup
}

type receiveWorker struct {
	refs   int
	cancel context.CancelFunc
	done   chan struct{}
}

// acquire shares a single receiver per account. Empty scope denotes all
// accounts, including accounts linked while an automatic subscription is active.
func (s *server) acquire(scope string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if scope != "" {
		acc, err := s.app.open(scope)
		if err != nil {
			return "", err
		}
		id := identifier(acc.Number(), acc.ACI())
		if err := s.startReceiver(id, acc); err != nil {
			return "", err
		}
		s.workers[id].refs++
		return id, nil
	}
	accounts, err := client.ListAccounts(s.app.dir)
	if err != nil {
		return "", err
	}
	s.allReceivers++
	for _, info := range accounts {
		if err := s.startAccount(info.ACI); err != nil {
			fmt.Fprintln(s.stderr, err)
		}
	}
	return "", nil
}

// Caller holds s.mu.
func (s *server) startAccount(aci string) error {
	acc, err := s.app.open(aci)
	if err != nil {
		return err
	}
	return s.startReceiver(identifier(acc.Number(), acc.ACI()), acc)
}

func (s *server) startReceiver(id string, acc *account) error {
	if s.workers[id] != nil {
		return nil
	}
	acc.mu.Lock()
	if acc.deleted {
		acc.mu.Unlock()
		return errors.New("account was deleted")
	}
	acc.receivers++
	acc.mu.Unlock()
	ctx, cancel := context.WithCancel(s.ctx)
	if s.workers == nil {
		s.workers = make(map[string]*receiveWorker)
	}
	worker := &receiveWorker{cancel: cancel, done: make(chan struct{})}
	s.workers[id] = worker
	go func() {
		defer close(worker.done)
		defer func() { acc.mu.Lock(); acc.receivers--; acc.mu.Unlock() }()
		for ctx.Err() == nil {
			for m, err := range acc.ReceiveEvents(ctx) {
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					fmt.Fprintln(s.stderr, err)
					continue
				}
				r, err := processEvent(ctx, acc, s.opts, m)
				if err != nil {
					fmt.Fprintln(s.stderr, err)
				}
				if r.value == nil {
					continue
				}
				s.events.publish(r.value.(object))
				if s.output != nil {
					s.outMu.Lock()
					err = r.write(s.output, s.json)
					s.outMu.Unlock()
					if err != nil {
						fmt.Fprintln(s.stderr, err)
					}
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
	return nil
}

func (s *server) release(scope string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if scope == "" {
		s.allReceivers--
	} else {
		s.workers[scope].refs--
	}
	for id, w := range s.workers {
		if w.refs == 0 && s.allReceivers == 0 {
			w.cancel()
			<-w.done
			delete(s.workers, id)
		}
	}
}

type pendingLink struct {
	name chan string
	done chan linkResult
}
type linkResult struct {
	info object
	err  error
}

func (s *server) link(ctx context.Context, method string, params object) (object, error) {
	if method == "finishLink" {
		uri, _ := params["deviceLinkUri"].(string)
		s.linkMu.Lock()
		pending := s.links[uri]
		delete(s.links, uri)
		s.linkMu.Unlock()
		if pending == nil {
			return nil, errors.New("unknown or expired device link URI")
		}
		name, _ := params["deviceName"].(string)
		pending.name <- name
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-pending.done:
			return r.info, r.err
		}
	}
	pending := &pendingLink{name: make(chan string, 1), done: make(chan linkResult, 1)}
	uri := make(chan string, 1)
	linkCtx, cancel := context.WithTimeout(s.ctx, 5*time.Minute)
	s.linkWorkers.Go(func() {
		defer cancel()
		c := s.app.newClient()
		defer c.Close()
		var key string
		err := c.LinkWithName(linkCtx, func(value string) {
			key = value
			s.linkMu.Lock()
			if s.links == nil {
				s.links = map[string]*pendingLink{}
			}
			s.links[key] = pending
			s.linkMu.Unlock()
			uri <- value
		}, func() (string, error) {
			select {
			case <-linkCtx.Done():
				return "", linkCtx.Err()
			case name := <-pending.name:
				return name, nil
			}
		})
		s.linkMu.Lock()
		delete(s.links, key)
		s.linkMu.Unlock()
		if err == nil {
			s.mu.Lock()
			if s.allReceivers > 0 {
				if e := s.startAccount(c.ACI()); e != nil {
					fmt.Fprintln(s.stderr, e)
				}
			}
			s.mu.Unlock()
		}
		pending.done <- linkResult{object{"number": nullable(c.Number()), "aci": c.ACI()}, err}
	})
	select {
	case <-ctx.Done():
		cancel()
		return nil, ctx.Err()
	case value := <-uri:
		return object{"deviceLinkUri": value}, nil
	case r := <-pending.done:
		return nil, r.err
	}
}

const maxRequest = 16 << 20

func (s *server) stream(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	peer := &rpcPeer{server: s, subscriptions: map[int]string{}}
	_, events, unsub := s.events.subscribe("")
	defer unsub()
	if s.mode == "on-connection" || (s.mode == "on-start" && s.stdio) {
		scope, err := s.acquire(s.app.id)
		if err != nil {
			return err
		}
		defer s.release(scope)
	}
	defer func() {
		for _, scope := range peer.subscriptions {
			s.release(scope)
		}
	}()
	lines := make(chan []byte)
	done := make(chan error, 1)
	go func() {
		scan := bufio.NewScanner(in)
		scan.Buffer(make([]byte, 4096), maxRequest)
		for scan.Scan() {
			select {
			case lines <- []byte(scan.Text()):
			case <-ctx.Done():
				return
			}
		}
		done <- scan.Err()
	}()
	enc := json.NewEncoder(out)
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			return err
		case data := <-lines:
			if reply := peer.dispatch(ctx, data); reply != nil {
				if err := enc.Encode(reply); err != nil {
					return err
				}
			}
		case e, ok := <-events:
			if !ok {
				return errors.New("slow event subscriber")
			}
			notify := func(params any) error {
				return enc.Encode(object{"jsonrpc": "2.0", "method": "receive", "params": params})
			}
			if s.mode != "manual" {
				if err := notify(e.value); err != nil {
					return err
				}
				continue
			}
			for id, account := range peer.subscriptions {
				if account != "" && account != e.value["account"] {
					continue
				}
				if err := notify(object{"subscription": id, "result": e.value}); err != nil {
					return err
				}
			}
		}
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/check", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("POST /api/v1/rpc", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
		if err != nil {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		reply := (&rpcPeer{server: s}).dispatch(r.Context(), data)
		if reply == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(reply)
	})
	mux.HandleFunc("GET /api/v1/events", s.sse)
	return mux
}
func (s *server) sse(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unavailable", 500)
		return
	}
	replay, ch, unsub := s.events.subscribe(r.Header.Get("Last-Event-ID"))
	defer unsub()
	if s.mode == "on-connection" {
		scope, err := s.acquire(s.app.id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer s.release(scope)
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	flusher.Flush()
	write := func(e event) error {
		data, err := json.Marshal(e.value)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "id: %s\nevent: receive\ndata: %s\n\n", e.id, data)
		flusher.Flush()
		return err
	}
	for _, e := range replay {
		if write(e) != nil {
			return
		}
	}
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok || write(ev) != nil {
				return
			}
		case <-ticker.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (a *app) serve(ctx context.Context, cmd string, p options, in io.Reader, out, stderr io.Writer, asJSON bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	interval, err := p.integer("sse-keepalive-interval", 15)
	if err != nil || interval < 1 || interval > 86400 {
		return errors.New("invalid SSE keepalive interval")
	}
	s := &server{ctx: ctx, app: a, mode: p.get("receive-mode"), opts: p, stderr: stderr, json: asJSON, interval: time.Duration(interval) * time.Second}
	switch s.mode {
	case "":
		s.mode = "on-start"
	case "on-start", "manual":
	case "on-connection":
		if cmd == "jsonRpc" {
			return errors.New("invalid receive mode")
		}
	default:
		return errors.New("invalid receive mode")
	}
	if cmd == "daemon" && !p.yes("no-receive-stdout") {
		s.output = out
	}
	defer func() { cancel(); s.linkWorkers.Wait() }()
	s.stdio = cmd == "jsonRpc"
	if s.mode == "on-start" && !s.stdio {
		scope, err := s.acquire(s.app.id)
		if err != nil {
			return err
		}
		defer s.release(scope)
	}
	if cmd == "jsonRpc" {
		return s.stream(ctx, in, out)
	}
	type endpoint struct {
		net.Listener
		http bool
	}
	var listeners []endpoint
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()
	for _, key := range []string{"socket", "tcp", "http"} {
		if !p.has(key) {
			continue
		}
		network, addr := "tcp", p.get(key)
		if key == "socket" {
			network = "unix"
			if addr == "" {
				dir := os.Getenv("XDG_RUNTIME_DIR")
				if dir == "" {
					dir = a.dir
				}
				addr = filepath.Join(dir, "signal-cli", "socket")
			}
			if err := os.MkdirAll(filepath.Dir(addr), 0700); err != nil {
				return err
			}
		} else if addr == "" {
			addr = "localhost:7583"
			if key == "http" {
				addr = "localhost:8080"
			}
		}
		l, err := net.Listen(network, addr)
		if err != nil {
			return err
		}
		listeners = append(listeners, endpoint{l, key == "http"})
		if network == "unix" {
			if err := os.Chmod(addr, 0600); err != nil {
				return err
			}
		}
	}
	if len(listeners) == 0 {
		return errors.New("daemon requires --socket, --tcp or --http")
	}
	var serving sync.WaitGroup
	errs := make(chan error, len(listeners))
	for _, l := range listeners {
		serving.Go(func() {
			if l.http {
				srv := http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
				stop := context.AfterFunc(ctx, func() { srv.Close() })
				defer stop()
				err := srv.Serve(l.Listener)
				srv.Shutdown(context.Background())
				errs <- err
				return
			}
			var clients sync.WaitGroup
			defer clients.Wait()
			for {
				conn, err := l.Accept()
				if err != nil {
					errs <- err
					return
				}
				clients.Go(func() {
					defer conn.Close()
					stop := context.AfterFunc(ctx, func() { conn.Close() })
					defer stop()
					if err := s.stream(ctx, conn, conn); err != nil && ctx.Err() == nil {
						fmt.Fprintln(stderr, err)
					}
				})
			}
		})
	}
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	cancel()
	for _, l := range listeners {
		l.Close()
	}
	serving.Wait()
	return err
}
