package httpapi

import (
	"net/http"
	"strconv"
)

func (a *API) terminalHistory(w http.ResponseWriter, r *http.Request) {
	var before, after *int64
	q := r.URL.Query()
	for key, dest := range map[string]**int64{"before": &before, "after": &after} {
		if !q.Has(key) {
			continue
		}
		n, err := strconv.ParseInt(q.Get(key), 10, 64)
		if err != nil || n < 0 {
			http.Error(w, "invalid history cursor", http.StatusBadRequest)
			return
		}
		*dest = &n
	}
	if before != nil && after != nil {
		http.Error(w, "use either before or after", http.StatusBadRequest)
		return
	}
	p, err := a.svc.TerminalHistory(r.PathValue("id"), before, after)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, p)
}
