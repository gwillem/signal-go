package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

type rpcPeer struct {
	server        *server
	subscriptions map[int]string
	next          int
}

func rpcError(id any, code int, message string) object {
	return object{"jsonrpc": "2.0", "id": id, "error": object{"code": code, "message": message, "data": nil}}
}

// A failed multi-recipient command may still have delivered some messages.
// Preserve the command output under error.data.response as in signal-cli.
func commandError(id any, r result, err error) object {
	code := -exitCode(err)
	if code == -2 {
		code = -32603
	}
	response := rpcError(id, code, err.Error())
	if value, ok := r.value.(object); ok && value["results"] != nil {
		response["error"].(object)["data"] = object{"response": r.value}
	}
	return response
}

func (peer *rpcPeer) dispatch(ctx context.Context, data []byte) any {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var input any
	if !json.Valid(data) || decoder.Decode(&input) != nil {
		return rpcError(nil, -32700, "Parse error")
	}
	if batch, ok := input.([]any); ok {
		if len(batch) == 0 {
			return rpcError(nil, -32600, "Invalid request")
		}
		var responses []object
		for _, req := range batch {
			if r := peer.call(ctx, req); r != nil {
				responses = append(responses, r)
			}
		}
		if len(responses) == 0 {
			return nil
		}
		return responses
	}
	if r := peer.call(ctx, input); r != nil {
		return r
	}
	return nil
}

func camel(k string) string {
	var b strings.Builder
	upper := false
	for _, r := range k {
		if r == '-' {
			upper = true
			continue
		}
		if upper {
			r = unicode.ToUpper(r)
			upper = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

func rpcOptions(method string, params object) (options, error) {
	defs := map[string]option{}
	for _, d := range schema(commands[method]) {
		key := camel(d.name)
		defs[key] = d
		if d.kind == '+' {
			defs[key+"s"] = d
		}
	}
	defs["recipient"] = option{"recipient", '+'}
	defs["recipients"] = defs["recipient"]
	if method == "startChangeNumber" || method == "finishChangeNumber" {
		defs["number"] = option{"recipient", '='}
		defs["newNumber"] = defs["number"]
	}
	if method == "setPin" {
		defs["registrationLockPin"] = option{"recipient", '='}
		defs["pin"] = defs["registrationLockPin"]
	}
	if method == "uploadStickerPack" {
		defs["path"] = option{"recipient", '='}
	}
	if method == "verify" {
		defs["verificationCode"] = option{"recipient", '='}
	}
	p := options{}
	for k, v := range params {
		if k == "account" || v == nil {
			continue
		}
		d, ok := defs[k]
		if !ok || p.has(d.name) {
			return nil, fmt.Errorf("unknown or repeated parameter %q", k)
		}
		values, isList := v.([]any)
		if isList && d.kind != '+' {
			return nil, fmt.Errorf("unexpected list for %s", k)
		}
		if !isList {
			values = []any{v}
		}
		for _, item := range values {
			if d.kind == '?' {
				if _, ok := item.(bool); !ok {
					return nil, fmt.Errorf("expected boolean for %s", k)
				}
			}
			switch value := item.(type) {
			case string, json.Number, bool:
				p[d.name] = append(p[d.name], fmt.Sprint(value))
			default:
				return nil, fmt.Errorf("invalid parameter %s", k)
			}
		}
	}
	if method == "uploadStickerPack" && !strings.HasPrefix(p.get("recipient"), "data:") {
		return nil, fmt.Errorf("use a zip data URI for RPC sticker packs")
	}
	if p.has("preview-image") && !strings.HasPrefix(p.get("preview-image"), "data:") {
		return nil, fmt.Errorf("use a data URI for RPC preview images")
	}
	for _, v := range p["quote-attachment"] {
		parts := strings.SplitN(v, ":", 3)
		if len(parts) == 3 && parts[2] != "" && !strings.HasPrefix(parts[2], "data:") {
			return nil, fmt.Errorf("use a data URI for RPC thumbnails")
		}
	}
	if p.has("avatar") && !strings.HasPrefix(p.get("avatar"), "data:") {
		return nil, fmt.Errorf("use a data URI for RPC avatar uploads")
	}
	for _, v := range p["attachment"] {
		if !strings.HasPrefix(v, "data:") {
			return nil, fmt.Errorf("use data URIs for RPC attachments")
		}
	}
	return p, validateArgs(method, p)
}

func (peer *rpcPeer) call(ctx context.Context, input any) (response object) {
	request, ok := input.(object)
	if !ok || request["jsonrpc"] != "2.0" {
		return rpcError(nil, -32600, "Invalid request")
	}
	id, hasID := request["id"]
	switch id.(type) {
	case nil, string, json.Number:
	default:
		return rpcError(nil, -32600, "Invalid id")
	}
	method, ok := request["method"].(string)
	if !ok || method == "" {
		return rpcError(id, -32600, "method field must be set")
	}
	defer func() {
		if !hasID {
			response = nil
		}
	}()
	params, ok := request["params"].(object)
	if !ok && request["params"] != nil {
		return rpcError(id, -32602, "Expected named parameters")
	}
	success := func(v any) object { return object{"jsonrpc": "2.0", "id": id, "result": v} }
	s := peer.server
	accountID := s.app.id
	if v, provided := params["account"]; provided {
		value, ok := v.(string)
		if !ok || value == "" || (accountID != "" && value != accountID) {
			return rpcError(id, -32602, "Invalid account")
		}
		accountID = value
	}
	switch method {
	case "subscribeReceive":
		if peer.subscriptions == nil || s.mode != "manual" {
			return rpcError(id, -1, "Manual stream required")
		}
		scope, err := s.acquire(accountID)
		if err != nil {
			return rpcError(id, -1, err.Error())
		}
		sub := peer.next
		peer.next++
		peer.subscriptions[sub] = scope
		return success(sub)
	case "unsubscribeReceive":
		n, err := strconv.Atoi(fmt.Sprint(params["subscription"]))
		if _, ok := peer.subscriptions[n]; !ok || err != nil {
			return rpcError(id, -1, "Unknown subscription id")
		}
		s.release(peer.subscriptions[n])
		delete(peer.subscriptions, n)
		return success(object{})
	case "startLink", "finishLink":
		if s.app.id != "" {
			return rpcError(id, -1, "Multi-account mode required")
		}
		result, err := s.link(ctx, method, params)
		if err != nil {
			return rpcError(id, -1, err.Error())
		}
		return success(result)
	case "link", "receive", "daemon", "jsonRpc":
		return rpcError(id, -32601, "Method not found")
	}
	if _, ok := commands[method]; !ok {
		return rpcError(id, -32601, "Method not found")
	}
	p, err := rpcOptions(method, params)
	if err != nil {
		return rpcError(id, -32602, err.Error())
	}
	if accountID == "" && method != "version" && method != "listAccounts" {
		return rpcError(id, -1, "Account parameter required in multi-account mode")
	}
	r, err := s.app.execute(ctx, accountID, method, p)
	if err != nil {
		return commandError(id, r, err)
	}
	if method == "verify" || method == "register" && p.has("recovery-key") {
		s.mu.Lock()
		if s.allReceivers > 0 {
			if err := s.startAccount(accountID); err != nil {
				fmt.Fprintln(s.stderr, err)
			}
		}
		s.mu.Unlock()
	}
	return success(r.value)
}
