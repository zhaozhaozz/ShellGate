package httpapi

import (
	"net/http"
	"strconv"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/service"
)

// agentMux mounts the agent-facing endpoints (bearer token = grant).
func (a *API) agentMux() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /me", a.agentMe)
	m.HandleFunc("GET /sessions", a.agentSessions)
	m.HandleFunc("GET /sessions/{id}", a.agentSession)
	m.HandleFunc("GET /sessions/{id}/output", a.agentOutput)
	m.HandleFunc("POST /sessions/{id}/exec", a.agentExec)
	m.HandleFunc("POST /sessions/{id}/interrupt", a.agentInterrupt)
	m.HandleFunc("POST /sessions/{id}/interact", a.agentInteract)
	m.HandleFunc("POST /sessions/{id}/interact/end", a.agentEndInteract)
	m.HandleFunc("POST /sessions/{id}/input", a.agentInput)
	m.HandleFunc("POST /sessions/{id}/assist", a.agentAssist)
	m.HandleFunc("GET /ops/{id}", a.agentOp)
	m.HandleFunc("GET /ops/{id}/output", a.agentOpOutput)
	m.HandleFunc("GET /ops/{id}/wait", a.agentWait)
	m.HandleFunc("POST /ops/{id}/cancel", a.agentCancel)
	return m
}

func (a *API) agentMe(w http.ResponseWriter, r *http.Request) {
	res, err := a.svc.AgentMe(PrincipalFrom(r))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (a *API) agentSessions(w http.ResponseWriter, r *http.Request) {
	v, err := a.svc.AgentSession(PrincipalFrom(r), "")
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, []model.Session{v})
}

func (a *API) agentSession(w http.ResponseWriter, r *http.Request) {
	v, err := a.svc.AgentSession(PrincipalFrom(r), r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (a *API) agentOutput(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	off, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
	wait := time.Duration(queryInt(r, "wait", 0)) * time.Second
	if wait > 5*time.Minute {
		wait = 5 * time.Minute
	}
	res, err := a.svc.AgentReadOutput(r.Context(), PrincipalFrom(r), r.PathValue("id"), off, queryInt(r, "max", 0), wait, q.Get("strip") == "1")
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (a *API) agentExec(w http.ResponseWriter, r *http.Request) {
	var in service.ExecInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	op, err := a.svc.AgentExec(PrincipalFrom(r), r.PathValue("id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}

func (a *API) agentInterrupt(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.AgentInterrupt(PrincipalFrom(r), r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (a *API) agentInteract(w http.ResponseWriter, r *http.Request) {
	var in service.InteractInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	op, err := a.svc.AgentInteract(PrincipalFrom(r), r.PathValue("id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}

func (a *API) agentEndInteract(w http.ResponseWriter, r *http.Request) {
	v, err := a.svc.AgentEndInteract(PrincipalFrom(r), r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, v)
}

func (a *API) agentInput(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Data string `json:"data"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	if err := a.svc.AgentInput(PrincipalFrom(r), r.PathValue("id"), []byte(in.Data)); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(204)
}

func (a *API) agentAssist(w http.ResponseWriter, r *http.Request) {
	var in service.AssistInput
	if err := decode(r, &in); err != nil {
		writeErr(w, err)
		return
	}
	op, err := a.svc.AgentAssist(PrincipalFrom(r), r.PathValue("id"), in)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}

func (a *API) agentOp(w http.ResponseWriter, r *http.Request) {
	op, err := a.svc.AgentOp(PrincipalFrom(r), r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}

func (a *API) agentOpOutput(w http.ResponseWriter, r *http.Request) {
	res, err := a.svc.AgentOpOutput(PrincipalFrom(r), r.PathValue("id"), r.URL.Query().Get("strip") == "1")
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, res)
}

func (a *API) agentWait(w http.ResponseWriter, r *http.Request) {
	timeout := time.Duration(queryInt(r, "timeout", 30)) * time.Second
	op, err := a.svc.AgentWaitOp(r.Context(), PrincipalFrom(r), r.PathValue("id"), timeout)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}

func (a *API) agentCancel(w http.ResponseWriter, r *http.Request) {
	op, err := a.svc.AgentCancelOp(PrincipalFrom(r), r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}
