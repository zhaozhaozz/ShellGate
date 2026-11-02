package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/secret"
	"github.com/self/shellgate/internal/store"
	"github.com/self/shellgate/internal/term"
)

// ---- proxies (global; connections pick one by id) ----

func (s *Service) ListProxies() ([]model.Proxy, error) { return s.store.ListProxies() }

func (s *Service) GetProxy(id string) (model.Proxy, error) {
	p, err := s.store.GetProxy(id)
	if errors.Is(err, store.ErrNotFound) {
		return p, ErrNotFound
	}
	return p, err
}

// ProxyInput creates or edits a proxy. A password written into the URL is
// moved to the sealed password; Password empty keeps the saved one.
type ProxyInput struct {
	Name          string `json:"name"`
	URL           string `json:"url"`
	Password      string `json:"password,omitempty"`
	ClearPassword bool   `json:"clear_password"`
	IsDefault     *bool  `json:"is_default,omitempty"`
}

func (in *ProxyInput) normalize() (*term.Proxy, error) {
	p, err := term.ParseProxy(in.URL)
	if err != nil {
		return nil, errf(400, "invalid", "%v", err)
	}
	if p.Password != "" && in.Password == "" {
		in.Password = p.Password
	}
	in.URL = p.String()
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		in.Name = p.Addr
	}
	return p, nil
}

func (s *Service) CreateProxy(in ProxyInput) (model.Proxy, error) {
	if _, err := in.normalize(); err != nil {
		return model.Proxy{}, err
	}
	now := time.Now()
	p := model.Proxy{ID: secret.RandomID("prx_"), Name: in.Name, URL: in.URL, Source: "user", CreatedAt: now, UpdatedAt: now}
	if err := s.store.PutProxy(p); err != nil {
		return p, err
	}
	return s.finishProxyWrite(p, in, "proxy.create")
}

func (s *Service) UpdateProxy(id string, in ProxyInput) (model.Proxy, error) {
	p, err := s.GetProxy(id)
	if err != nil {
		return p, err
	}
	if _, err := in.normalize(); err != nil {
		return p, err
	}
	p.Name, p.URL = in.Name, in.URL
	if err := s.store.PutProxy(p); err != nil {
		return p, err
	}
	return s.finishProxyWrite(p, in, "proxy.update")
}

// finishProxyWrite applies the password and default flag of a create / update.
func (s *Service) finishProxyWrite(p model.Proxy, in ProxyInput, event string) (model.Proxy, error) {
	switch {
	case in.ClearPassword:
		if err := s.store.SetProxyPassword(p.ID, nil); err != nil {
			return p, err
		}
	case in.Password != "":
		b, err := s.box.Seal([]byte(in.Password))
		if err != nil {
			return p, err
		}
		if err := s.store.SetProxyPassword(p.ID, b); err != nil {
			return p, err
		}
	}
	if in.IsDefault != nil {
		cur, err := s.store.DefaultProxy()
		switch {
		case *in.IsDefault:
			err = s.store.SetDefaultProxy(p.ID)
		case err == nil && cur.ID == p.ID:
			err = s.store.SetDefaultProxy("")
		case errors.Is(err, store.ErrNotFound):
			err = nil
		}
		if err != nil {
			return p, err
		}
	}
	out, err := s.GetProxy(p.ID)
	if err != nil {
		return out, err
	}
	s.Audit(model.AuditEvent{Type: event, Agent: "human", Detail: map[string]any{"id": out.ID, "name": out.Name, "url": out.URL, "default": out.IsDefault, "password_saved": out.HasPassword}})
	s.publish(Event{Kind: "proxy", ID: out.ID})
	return out, nil
}

// DeleteProxy removes a proxy no connection picks explicitly. Connections
// that follow the default connect directly once the default is deleted.
func (s *Service) DeleteProxy(id string) error {
	p, err := s.GetProxy(id)
	if err != nil {
		return err
	}
	if p.UsedBy > 0 {
		return errf(409, "in_use", "代理「%s」仍被 %d 个连接使用，请先让这些连接改用其他代理", p.Name, p.UsedBy)
	}
	if err := s.store.DeleteProxy(id); err != nil {
		return err
	}
	s.Audit(model.AuditEvent{Type: "proxy.delete", Agent: "human", Detail: map[string]any{"id": id, "name": p.Name, "url": p.URL, "was_default": p.IsDefault}})
	s.publish(Event{Kind: "proxy", ID: id})
	return nil
}

// ProxyTestResult reports the two stages of a proxy test separately: the
// proxy accepting the request (ProxyOK) and the target answering through it
// (TargetStatus). Many proxies accept before they have reached the target,
// so only data from the target proves the path works.
type ProxyTestResult struct {
	Target  string `json:"target"`
	ProxyOK bool   `json:"proxy_ok"`
	Error   string `json:"error,omitempty"` // why the proxy stage failed
	ProxyMs int64  `json:"proxy_ms"`
	// TargetStatus: "responded" (data arrived), "closed" (the proxy closed
	// the tunnel without data: it could not reach the target) or "silent"
	// (nothing within the wait; normal for services where the client speaks
	// first, such as HTTP or TLS).
	TargetStatus string `json:"target_status,omitempty"`
	TargetMs     int64  `json:"target_ms,omitempty"`
	Banner       string `json:"banner,omitempty"` // first line the target sent
}

// proxyTestWait bounds how long a test waits for the target's first bytes.
const proxyTestWait = 12 * time.Second

// TestProxy opens a tunnel through the proxy to target (host:port), waits
// for the target's first bytes and closes it, so the human can check the
// address, the password and whether the proxy can reach the target.
func (s *Service) TestProxy(id, target string) (ProxyTestResult, error) {
	target = strings.TrimSpace(target)
	if _, _, err := net.SplitHostPort(target); err != nil {
		return ProxyTestResult{}, errf(400, "invalid", "目标需要写成 host:port，例如 github.com:22")
	}
	tp, mp, err := s.termProxy(id)
	if err != nil {
		return ProxyTestResult{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := tp.DialContext(ctx, &net.Dialer{Timeout: 10 * time.Second}, target)
	res := ProxyTestResult{Target: target, ProxyOK: err == nil, ProxyMs: time.Since(start).Milliseconds()}
	if err != nil {
		res.Error = err.Error()
	} else {
		t1 := time.Now()
		_ = conn.SetReadDeadline(t1.Add(proxyTestWait))
		buf := make([]byte, 512)
		n, rerr := conn.Read(buf)
		res.TargetMs = time.Since(t1).Milliseconds()
		var ne net.Error
		switch {
		case n > 0:
			res.TargetStatus = "responded"
			line, _, _ := strings.Cut(string(buf[:n]), "\n")
			res.Banner = strings.TrimSpace(strings.ToValidUTF8(line, "?"))
			if len(res.Banner) > 120 {
				res.Banner = res.Banner[:120]
			}
		case errors.As(rerr, &ne) && ne.Timeout():
			res.TargetStatus = "silent"
		default:
			res.TargetStatus = "closed"
		}
		conn.Close()
	}
	s.Audit(model.AuditEvent{Type: "proxy.test", Agent: "human", Detail: map[string]any{"id": mp.ID, "target": target, "proxy_ok": res.ProxyOK, "target_status": res.TargetStatus, "error": res.Error}})
	return res, nil
}

// termProxy loads a proxy with its unsealed password.
func (s *Service) termProxy(id string) (*term.Proxy, model.Proxy, error) {
	mp, err := s.GetProxy(id)
	if err != nil {
		return nil, mp, err
	}
	tp, err := term.ParseProxy(mp.URL)
	if err != nil {
		return nil, mp, err
	}
	if mp.HasPassword {
		b, err := s.store.GetProxyPassword(id)
		if err != nil {
			return nil, mp, err
		}
		plain, err := s.box.Unseal(b)
		if err != nil {
			return nil, mp, fmt.Errorf("decrypt proxy password: %w", err)
		}
		tp.Password = string(plain)
	}
	return tp, mp, nil
}

// proxyFor resolves the proxy a connection uses: its own choice, the
// default for an empty choice, or none. via describes it for the connect log.
func (s *Service) proxyFor(c model.Connection) (p *term.Proxy, via string, err error) {
	if c.SSH == nil {
		return nil, "", nil
	}
	id := c.SSH.ProxyID
	switch id {
	case model.ProxyDirect:
		return nil, "", nil
	case "":
		d, err := s.store.DefaultProxy()
		if errors.Is(err, store.ErrNotFound) {
			return nil, "", nil
		}
		if err != nil {
			return nil, "", err
		}
		p, mp, err := s.termProxy(d.ID)
		return p, "默认代理" + proxyLabel(mp), err
	}
	p, mp, err := s.termProxy(id)
	if errors.Is(err, ErrNotFound) {
		return nil, "", fmt.Errorf("连接选择的代理 %s 已不存在，请编辑连接重新选择", id)
	}
	return p, "代理" + proxyLabel(mp), err
}

// proxyLabel is 「name」url, or just the URL when the name is the URL.
func proxyLabel(p model.Proxy) string {
	if p.Name == p.URL {
		return " " + p.URL
	}
	return "「" + p.Name + "」" + p.URL
}

// checkProxyRef validates a connection's proxy choice.
func (s *Service) checkProxyRef(id string) error {
	if id == "" || id == model.ProxyDirect {
		return nil
	}
	if _, err := s.store.GetProxy(id); err != nil {
		return errf(400, "invalid", "代理 %s 不存在", id)
	}
	return nil
}

// configProxy returns the proxy for a URL found in an ssh_config
// ProxyCommand: an existing proxy with that URL, or a new one.
func (s *Service) configProxy(url, alias string) (string, error) {
	p, err := s.store.FindProxyByURL(url)
	if err == nil {
		return p.ID, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	tp, err := term.ParseProxy(url)
	if err != nil {
		return "", err
	}
	now := time.Now()
	p = model.Proxy{ID: secret.RandomID("prx_"), Name: "ssh_config " + tp.Addr, URL: url, Source: "ssh_config", CreatedAt: now, UpdatedAt: now}
	if err := s.store.PutProxy(p); err != nil {
		return "", err
	}
	s.Audit(model.AuditEvent{Type: "proxy.create", Agent: "system", Detail: map[string]any{"id": p.ID, "url": url, "from_alias": alias}})
	s.publish(Event{Kind: "proxy", ID: p.ID})
	return p.ID, nil
}
