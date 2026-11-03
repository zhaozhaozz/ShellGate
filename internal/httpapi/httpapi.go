// Package httpapi exposes the service as a REST API for the web UI (cookie
// auth) and for agents (bearer grant token), plus the WebSocket terminal, the
// SSE change feed and the embedded SPA.
package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/service"
	"github.com/self/shellgate/internal/store"
)

type ctxKey int

const principalKey ctxKey = 1

const cookieName = "sg_session"

func PrincipalFrom(r *http.Request) service.Principal {
	p, _ := r.Context().Value(principalKey).(service.Principal)
	return p
}

type API struct {
	svc    *service.Service
	logger *slog.Logger
	secure bool
}

// New builds the full handler: REST, WebSocket, SSE, MCP and the SPA.
func New(svc *service.Service, mcpHandler http.Handler, static fs.FS, logger *slog.Logger) http.Handler {
	cfg := svc.Config()
	a := &API{svc: svc, logger: logger, secure: cfg.TLSCert != "" && cfg.TLSKey != ""}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "version": svc.Version()})
	})
	mux.HandleFunc("GET /api/meta", a.meta)
	mux.HandleFunc("POST /api/login", a.login)
	mux.HandleFunc("POST /api/logout", a.logout)
	mux.HandleFunc("GET /api/me", a.me)

	human := http.NewServeMux()
	human.HandleFunc("GET /connections", a.listConnections)
	human.HandleFunc("POST /connections", a.createConnection)
	human.HandleFunc("PUT /connections/{id}", a.updateConnection)
	human.HandleFunc("DELETE /connections/{id}", a.deleteConnection)
	human.HandleFunc("POST /connections/{id}/duplicate", a.duplicateConnection)
	human.HandleFunc("POST /connections/{id}/sessions", a.openFromConnection)
	human.HandleFunc("GET /keys", a.listKeys)
	human.HandleFunc("POST /keys/generate", a.generateKey)
	human.HandleFunc("POST /keys/import", a.importKey)
	human.HandleFunc("GET /keys/browse", a.browseKeys)
	human.HandleFunc("GET /keys/{id}", a.getKey)
	human.HandleFunc("PATCH /keys/{id}", a.renameKey)
	human.HandleFunc("DELETE /keys/{id}", a.deleteKey)
	human.HandleFunc("GET /ssh-config/hosts", a.sshConfigHosts)
	human.HandleFunc("POST /ssh-config/sync", a.sshConfigSync)
	human.HandleFunc("POST /connect-attempts/{id}", a.answerAttempt)
	human.HandleFunc("GET /connect-attempts/{id}/log", a.attemptLog)
	human.HandleFunc("GET /sessions", a.listSessions)
	human.HandleFunc("POST /sessions", a.openLocal)
	human.HandleFunc("GET /sessions/{id}", a.getSession)
	human.HandleFunc("PATCH /sessions/{id}", a.renameSession)
	human.HandleFunc("POST /sessions/{id}/reconnect", a.reconnect)
	human.HandleFunc("POST /sessions/{id}/terminate", a.terminate)
	human.HandleFunc("POST /sessions/{id}/control", a.control)
	human.HandleFunc("POST /sessions/{id}/sensitive", a.sensitive)
	human.HandleFunc("POST /sessions/{id}/mode", a.mode)
	human.HandleFunc("POST /sessions/{id}/interrupt", a.humanInterrupt)
	human.HandleFunc("POST /sessions/{id}/input", a.humanInput)
	human.HandleFunc("GET /sessions/{id}/ops", a.sessionOps)
	human.HandleFunc("GET /sessions/{id}/output", a.humanOutput)
	human.HandleFunc("GET /sessions/{id}/history", a.terminalHistory)
	human.HandleFunc("GET /sessions/{id}/ws", a.terminalWS)
	human.HandleFunc("GET /approvals", a.approvals)
	human.HandleFunc("GET /ops/{id}", a.getOp)
	human.HandleFunc("GET /ops/{id}/output", a.opOutput)
	human.HandleFunc("POST /ops/{id}/approve", a.approve)
	human.HandleFunc("POST /ops/{id}/deny", a.deny)
	human.HandleFunc("POST /ops/{id}/cancel", a.cancelOp)
	human.HandleFunc("POST /ops/{id}/resolve", a.resolve)
	human.HandleFunc("GET /grants", a.listGrants)
	human.HandleFunc("POST /grants", a.createGrant)
	human.HandleFunc("GET /grants/{id}", a.getGrant)
	human.HandleFunc("GET /grants/{id}/ticket", a.grantTicket)
	human.HandleFunc("POST /grants/{id}/ticket/regenerate", a.regenerateGrantTicket)
	human.HandleFunc("PATCH /grants/{id}", a.updateGrant)
	human.HandleFunc("POST /grants/{id}/revoke", a.revokeGrant)
	human.HandleFunc("DELETE /grants/{id}", a.deleteGrant)
	human.HandleFunc("GET /proxies", a.listProxies)
	human.HandleFunc("POST /proxies", a.createProxy)
	human.HandleFunc("PUT /proxies/{id}", a.updateProxy)
	human.HandleFunc("DELETE /proxies/{id}", a.deleteProxy)
	human.HandleFunc("POST /proxies/{id}/test", a.testProxy)
	human.HandleFunc("GET /policy", a.getPolicy)
	human.HandleFunc("PUT /policy/categories", a.putCategories)
	human.HandleFunc("PUT /policy/rule-file", a.putRuleFile)
	human.HandleFunc("DELETE /policy/rule-file", a.resetRuleFile)
	human.HandleFunc("GET /policy/connections/{id}", a.getConnectionPolicy)
	human.HandleFunc("PUT /policy/connections/{id}", a.putConnectionPolicy)
	human.HandleFunc("PUT /policy/connections/{id}/own", a.putOwnPolicy)
	human.HandleFunc("GET /policy/guide", a.getPolicyGuide)
	human.HandleFunc("GET /policy/rules", a.listRules)
	human.HandleFunc("DELETE /policy/rules/{id}", a.deleteRule)
	human.HandleFunc("POST /policy/test", a.testPolicy)
	human.HandleFunc("GET /settings", a.getSettings)
	human.HandleFunc("PUT /settings", a.putSettings)
	human.HandleFunc("GET /audit", a.audit)
	human.HandleFunc("GET /events", a.events)
	mux.Handle("/api/agent/", http.StripPrefix("/api/agent", a.requireAgent(a.agentMux())))
	mux.Handle("/api/", http.StripPrefix("/api", a.requireHuman(human)))

	if mcpHandler != nil {
		mux.Handle("/mcp", a.requireAgent(mcpHandler))
		mux.Handle("/mcp/", a.requireAgent(mcpHandler))
	}
	mux.Handle("/", spaHandler(static))
	return a.logging(mux)
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	var se *service.Error
	switch {
	case errors.As(err, &se):
		body := map[string]any{"error": se.Message, "code": se.Code}
		for k, v := range se.Fields {
			body[k] = v
		}
		writeJSON(w, se.Status, body)
	case errors.Is(err, service.ErrNotFound), errors.Is(err, store.ErrNotFound):
		writeJSON(w, 404, map[string]any{"error": "not found", "code": "not_found"})
	default:
		writeJSON(w, 500, map[string]any{"error": err.Error(), "code": "internal"})
	}
}

func decode(r *http.Request, v any) error {
	if r.Body == nil {
		return nil
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 4<<20))
	if err != nil {
		return &service.Error{Code: "invalid", Status: 400, Message: "cannot read body: " + err.Error()}
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, v); err != nil {
		return &service.Error{Code: "invalid", Status: 400, Message: "invalid JSON body: " + err.Error()}
	}
	return nil
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func queryInt(r *http.Request, key string, def int) int {
	if v := r.URL.Query().Get(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func (a *API) logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasSuffix(r.URL.Path, "/events") {
			a.logger.Debug("http", "method", r.Method, "path", r.URL.Path, "ms", time.Since(start).Milliseconds())
		}
	})
}

// ---- auth ----

func (a *API) requireHuman(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil || !a.svc.CheckCookie(c.Value) {
			writeJSON(w, 401, map[string]any{"error": "login required", "code": "unauthorized"})
			return
		}
		ctx := context.WithValue(r.Context(), principalKey, service.Principal{Human: true})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *API) requireAgent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := ""
		if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
			tok = strings.TrimSpace(h[7:])
		}
		p, err := a.svc.AuthenticateAgent(tok)
		if err != nil {
			writeErr(w, err)
			return
		}
		ctx := context.WithValue(r.Context(), principalKey, p)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *API) setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: value, Path: "/", HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	tok, err := a.svc.Login(in.Password, remoteIP(r))
	if err != nil {
		writeErr(w, err)
		return
	}
	a.setCookie(w, tok, int(service.WebSessionTTL.Seconds()))
	writeJSON(w, 200, map[string]any{"role": "user"})
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.svc.Logout(c.Value)
	}
	a.setCookie(w, "", -1)
	w.WriteHeader(204)
}

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(cookieName)
	if err != nil || !a.svc.CheckCookie(c.Value) {
		writeJSON(w, 401, map[string]any{"error": "login required", "code": "unauthorized"})
		return
	}
	writeJSON(w, 200, map[string]any{"role": "user"})
}

func (a *API) meta(w http.ResponseWriter, r *http.Request) {
	cfg := a.svc.Config()
	writeJSON(w, 200, map[string]any{"version": a.svc.Version(), "public_url": cfg.PublicURL, "ssh_addr": cfg.SSHListen, "ssh_host_fingerprint": sshFingerprint})
}

// sshFingerprint is set by main once the ingress host key is loaded.
var sshFingerprint string

func SetSSHFingerprint(fp string) { sshFingerprint = fp }

// ---- connections ----

func (a *API) listConnections(w http.ResponseWriter, r *http.Request) {
	list, err := a.svc.ListConnections()
	if err != nil {
		writeErr(w, err)
		return
	}
	if list == nil {
		list = []model.Connection{}
	}
	writeJSON(w, 200, list)
}

func (a *API) createConnection(w http.ResponseWriter, r *http.Request) {
	var in service.ConnectionInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	c, err := a.svc.CreateConnection(in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, c)
}

func (a *API) updateConnection(w http.ResponseWriter, r *http.Request) {
	var in service.ConnectionInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	c, err := a.svc.UpdateConnection(r.PathValue("id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, c)
}

func (a *API) duplicateConnection(w http.ResponseWriter, r *http.Request) {
	var in struct {
		service.ConnectionInput
		CopyCredential bool `json:"copy_credential"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	c, err := a.svc.DuplicateConnection(r.PathValue("id"), in.ConnectionInput, in.CopyCredential)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, c)
}

func (a *API) deleteConnection(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteConnection(r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// ---- key pairs ----

func (a *API) listKeys(w http.ResponseWriter, r *http.Request) {
	list, err := a.svc.ListKeys()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, list)
}

func (a *API) generateKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	k, err := a.svc.GenerateKey(in.Name, in.Type)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, k)
}

func (a *API) importKey(w http.ResponseWriter, r *http.Request) {
	var in service.ImportKeyInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	k, err := a.svc.ImportKey(in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, k)
}

func (a *API) browseKeys(w http.ResponseWriter, r *http.Request) {
	res, err := a.svc.BrowseKeys(r.URL.Query().Get("dir"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (a *API) getKey(w http.ResponseWriter, r *http.Request) {
	k, err := a.svc.GetKey(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, k)
}

func (a *API) renameKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	k, err := a.svc.RenameKey(r.PathValue("id"), in.Name)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, k)
}

func (a *API) deleteKey(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteKey(r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (a *API) sshConfigHosts(w http.ResponseWriter, r *http.Request) {
	res, err := a.svc.ListSSHConfigHosts()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (a *API) sshConfigSync(w http.ResponseWriter, r *http.Request) {
	res, err := a.svc.SyncSSHConfig()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (a *API) openFromConnection(w http.ResponseWriter, r *http.Request) {
	var in service.OpenInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	res, err := a.svc.OpenFromConnection(r.PathValue("id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (a *API) attemptLog(w http.ResponseWriter, r *http.Request) {
	res, err := a.svc.AttemptLogSince(r.PathValue("id"), queryInt(r, "after", 0))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (a *API) answerAttempt(w http.ResponseWriter, r *http.Request) {
	var raw map[string]json.RawMessage
	if err := decode(r, &raw); err != nil {
		writeErr(w, err)
		return
	}
	var ans service.Answer
	hasAnswer := false
	if b, ok := raw["accept_hostkey"]; ok {
		_ = json.Unmarshal(b, &ans.AcceptHostKey)
		hasAnswer = true
	}
	if b, ok := raw["answers"]; ok {
		_ = json.Unmarshal(b, &ans.Answers)
		hasAnswer = true
	}
	if b, ok := raw["cancel"]; ok {
		_ = json.Unmarshal(b, &ans.Cancel)
	}
	res, err := a.svc.AnswerAttempt(r.PathValue("id"), ans, hasAnswer)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

// ---- sessions ----

func (a *API) listSessions(w http.ResponseWriter, r *http.Request) {
	list, err := a.svc.ListSessions(r.URL.Query().Get("all") == "1")
	if err != nil {
		writeErr(w, err)
		return
	}
	if list == nil {
		list = []model.Session{}
	}
	writeJSON(w, 200, list)
}

func (a *API) openLocal(w http.ResponseWriter, r *http.Request) {
	var in service.OpenInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if in.Kind != "" && in.Kind != model.KindLocal {
		writeErr(w, &service.Error{Code: "invalid", Status: 400, Message: "use /api/connections/{id}/sessions for SSH"})
		return
	}
	v, err := a.svc.OpenLocal(in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, service.ConnectResult{Session: &v})
}

func (a *API) getSession(w http.ResponseWriter, r *http.Request) {
	sess, err := a.svc.Session(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, sess.View())
}

func (a *API) renameSession(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	v, err := a.svc.RenameSession(r.PathValue("id"), in.Name)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (a *API) reconnect(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Credential *model.Credential `json:"credential"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	res, err := a.svc.Reconnect(r.PathValue("id"), in.Credential)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (a *API) terminate(w http.ResponseWriter, r *http.Request) {
	v, err := a.svc.TerminateSession(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (a *API) control(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Action string `json:"action"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	var c model.Controller
	switch in.Action {
	case "take":
		c = model.ControlHuman
	case "release":
		c = model.ControlAgent
	default:
		writeErr(w, &service.Error{Code: "invalid", Status: 400, Message: "action must be take or release"})
		return
	}
	v, err := a.svc.SetController(r.PathValue("id"), c)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (a *API) sensitive(w http.ResponseWriter, r *http.Request) {
	var in struct {
		On bool `json:"on"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	v, err := a.svc.SetSensitive(r.PathValue("id"), in.On)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (a *API) mode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mode     model.Mode `json:"mode"`
		Duration int        `json:"duration"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	v, err := a.svc.SetMode(r.PathValue("id"), in.Mode, in.Duration)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (a *API) humanInterrupt(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.HumanInterrupt(r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (a *API) humanInput(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Data string `json:"data"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if err := a.svc.HumanInput(r.PathValue("id"), []byte(in.Data)); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (a *API) sessionOps(w http.ResponseWriter, r *http.Request) {
	sess, err := a.svc.Session(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	ops := sess.Ops(queryInt(r, "limit", 100))
	if ops == nil {
		ops = []model.Op{}
	}
	writeJSON(w, 200, ops)
}

func (a *API) humanOutput(w http.ResponseWriter, r *http.Request) {
	sess, err := a.svc.Session(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	off, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	res := a.svc.ReadOutput(r.Context(), sess, off, queryInt(r, "max", 0), 0, r.URL.Query().Get("strip") == "1")
	writeJSON(w, 200, res)
}

// ---- ops & approvals ----

func (a *API) approvals(w http.ResponseWriter, r *http.Request) {
	ops := a.svc.PendingOps()
	if ops == nil {
		ops = []model.Op{}
	}
	writeJSON(w, 200, ops)
}

func (a *API) getOp(w http.ResponseWriter, r *http.Request) {
	op, err := a.svc.GetOp(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}

func (a *API) opOutput(w http.ResponseWriter, r *http.Request) {
	res, err := a.svc.HumanOpOutput(r.PathValue("id"), r.URL.Query().Get("strip") == "1")
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (a *API) approve(w http.ResponseWriter, r *http.Request) {
	var in service.ApproveInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if in.Scope == "" {
		in.Scope = "once"
	}
	op, err := a.svc.Approve(r.PathValue("id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}

func (a *API) deny(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	op, err := a.svc.Deny(r.PathValue("id"), in.Reason)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}

func (a *API) cancelOp(w http.ResponseWriter, r *http.Request) {
	op, err := a.svc.HumanCancel(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}

func (a *API) resolve(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Note string `json:"note"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	op, err := a.svc.Resolve(r.PathValue("id"), in.Note)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}

// ---- grants ----

func (a *API) listGrants(w http.ResponseWriter, r *http.Request) {
	list, err := a.svc.ListGrants(r.URL.Query().Get("session_id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	if list == nil {
		list = []model.Grant{}
	}
	writeJSON(w, 200, list)
}

func (a *API) createGrant(w http.ResponseWriter, r *http.Request) {
	var in service.GrantInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	res, err := a.svc.CreateGrant(in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, res)
}

func (a *API) getGrant(w http.ResponseWriter, r *http.Request) {
	g, err := a.svc.GetGrant(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, g)
}

func (a *API) grantTicket(w http.ResponseWriter, r *http.Request) {
	result, err := a.svc.GrantTicket(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, result)
}

func (a *API) regenerateGrantTicket(w http.ResponseWriter, r *http.Request) {
	result, err := a.svc.RegenerateGrantTicket(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, result)
}

func (a *API) updateGrant(w http.ResponseWriter, r *http.Request) {
	var in service.GrantUpdate
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	g, err := a.svc.UpdateGrant(r.PathValue("id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, g)
}

func (a *API) revokeGrant(w http.ResponseWriter, r *http.Request) {
	g, err := a.svc.RevokeGrant(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, g)
}

func (a *API) deleteGrant(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteGrant(r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

// ---- policy ----

func (a *API) listRules(w http.ResponseWriter, r *http.Request) {
	list, err := a.svc.ListRules()
	if err != nil {
		writeErr(w, err)
		return
	}
	if list == nil {
		list = []model.Rule{}
	}
	writeJSON(w, 200, list)
}

func (a *API) deleteRule(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteRule(r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (a *API) testPolicy(w http.ResponseWriter, r *http.Request) {
	var in service.PolicyTest
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := a.svc.TestPolicy(in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

// ---- proxies ----

func (a *API) listProxies(w http.ResponseWriter, r *http.Request) {
	out, err := a.svc.ListProxies()
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) createProxy(w http.ResponseWriter, r *http.Request) {
	var in service.ProxyInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := a.svc.CreateProxy(in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, out)
}

func (a *API) updateProxy(w http.ResponseWriter, r *http.Request) {
	var in service.ProxyInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := a.svc.UpdateProxy(r.PathValue("id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) deleteProxy(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteProxy(r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (a *API) testProxy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Target string `json:"target"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := a.svc.TestProxy(r.PathValue("id"), in.Target)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) getPolicy(w http.ResponseWriter, r *http.Request) {
	// ?connection_id= selects a connection's policy ("adhoc" for ad-hoc local shells).
	out, err := a.svc.GetPolicy(r.URL.Query().Get("connection_id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) putCategories(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Categories map[string]model.Action `json:"categories"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := a.svc.UpdateCategories(r.URL.Query().Get("connection_id"), in.Categories)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) putRuleFile(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RuleFile string `json:"rule_file"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := a.svc.UpdateRuleFile(r.URL.Query().Get("connection_id"), in.RuleFile)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) resetRuleFile(w http.ResponseWriter, r *http.Request) {
	out, err := a.svc.UpdateRuleFile(r.URL.Query().Get("connection_id"), "")
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) putOwnPolicy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Own bool `json:"own"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := a.svc.SetOwnPolicy(r.PathValue("id"), in.Own)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) getPolicyGuide(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]string{"markdown": a.svc.PolicyGuide()})
}

func (a *API) getConnectionPolicy(w http.ResponseWriter, r *http.Request) {
	out, err := a.svc.GetConnectionPolicy(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) putConnectionPolicy(w http.ResponseWriter, r *http.Request) {
	var in service.ConnectionPolicyInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := a.svc.UpdateConnectionPolicy(r.PathValue("id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *API) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, a.svc.Settings())
}

func (a *API) putSettings(w http.ResponseWriter, r *http.Request) {
	in := a.svc.Settings()
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	out, err := a.svc.UpdateSettings(in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

// ---- audit ----

func (a *API) audit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.AuditFilter{SessionID: q.Get("session_id"), Agent: q.Get("agent"), Type: q.Get("type"), Limit: queryInt(r, "limit", 200)}
	if v := q.Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			f.Since = &t
		}
	}
	if v := q.Get("until"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			f.Until = &t
		}
	}
	if v := q.Get("before_id"); v != "" {
		f.BeforeID, _ = strconv.ParseInt(v, 10, 64)
	}
	list, err := a.svc.ListAudit(r.Context(), f)
	if err != nil {
		writeErr(w, err)
		return
	}
	if list == nil {
		list = []model.AuditEvent{}
	}
	writeJSON(w, 200, list)
}

// ---- SSE ----

func (a *API) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(": connected\n\n"))
	fl.Flush()
	ch, cancel := a.svc.Subscribe()
	defer cancel()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			_, _ = w.Write([]byte(": ping\n\n"))
			fl.Flush()
		case ev := <-ch:
			b, _ := json.Marshal(ev)
			_, _ = w.Write([]byte("event: change\ndata: " + string(b) + "\n\n"))
			fl.Flush()
		}
	}
}

// ---- SPA ----

func spaHandler(static fs.FS) http.Handler {
	if static == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "UI not built", 404) })
	}
	fileServer := http.FileServer(http.FS(static))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		if f, err := static.Open(p); err == nil {
			f.Close()
			if strings.HasPrefix(p, "assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else if strings.HasPrefix(p, "fonts/") {
				w.Header().Set("Cache-Control", "public, max-age=604800")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			fileServer.ServeHTTP(w, r)
			return
		}
		// Client-side routes fall back to the SPA entry point.
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		w.Header().Set("Cache-Control", "no-cache")
		fileServer.ServeHTTP(w, r2)
	})
}
