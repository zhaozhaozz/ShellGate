package sshconfig

import (
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
)

// ProxyFromCommand recognizes a ProxyCommand that only relays the connection
// through an HTTP CONNECT or SOCKS5 proxy and returns that proxy as a URL
// (socks5://[user@]host:port or http://[user@]host:port). The command must
// end in the target "%h %p". Recognized forms:
//
//	nc [-X 5|connect] -x proxy[:port] [-P user] %h %p   (OpenBSD netcat; default SOCKS5)
//	ncat --proxy proxy[:port] [--proxy-type socks5|http] [--proxy-auth user] %h %p
//	connect -S|-H [user@]proxy[:port] %h %p             (ssh-connect)
//	corkscrew proxy port %h %p                          (HTTP)
//
// Anything else (SOCKS4, socat, ssh -W, extra options) returns ok=false and
// the host stays unsupported. Passwords are never taken from the file.
func ProxyFromCommand(cmd string) (string, bool) {
	args := splitWords(cmd)
	if len(args) > 0 && args[0] == "exec" {
		args = args[1:]
	}
	if len(args) < 3 || args[len(args)-2] != "%h" || args[len(args)-1] != "%p" {
		return "", false
	}
	prog, opts := filepath.Base(args[0]), args[1:len(args)-2]
	switch prog {
	case "nc", "netcat", "nc.openbsd":
		return fromNC(opts)
	case "ncat":
		return fromNcat(opts)
	case "connect", "connect-proxy":
		return fromConnect(opts)
	case "corkscrew":
		if len(opts) != 2 {
			return "", false
		}
		return proxyURL("http", "", opts[0]+":"+opts[1], "")
	}
	return "", false
}

func fromNC(opts []string) (string, bool) {
	scheme, addr, user := "socks5", "", ""
	for i := 0; i < len(opts); i++ {
		o := opts[i]
		val := func() (string, bool) {
			if len(o) > 2 {
				return o[2:], true
			}
			if i+1 < len(opts) {
				i++
				return opts[i], true
			}
			return "", false
		}
		var ok bool
		switch {
		case strings.HasPrefix(o, "-X"):
			var v string
			if v, ok = val(); !ok {
				return "", false
			}
			switch strings.ToLower(v) {
			case "5":
				scheme = "socks5"
			case "connect":
				scheme = "http"
			default:
				return "", false // SOCKS4 is not supported
			}
		case strings.HasPrefix(o, "-x"):
			if addr, ok = val(); !ok {
				return "", false
			}
		case strings.HasPrefix(o, "-P"):
			if user, ok = val(); !ok {
				return "", false
			}
		default:
			return "", false
		}
	}
	if addr == "" {
		return "", false // plain nc without a proxy
	}
	return proxyURL(scheme, user, addr, defaultPort(scheme))
}

func fromNcat(opts []string) (string, bool) {
	scheme, addr, user := "http", "", ""
	for i := 0; i < len(opts); i++ {
		name, val, inline := strings.Cut(opts[i], "=")
		if !inline {
			if i+1 >= len(opts) {
				return "", false
			}
			i++
			val = opts[i]
		}
		switch name {
		case "--proxy":
			addr = val
		case "--proxy-type":
			switch val {
			case "socks5":
				scheme = "socks5"
			case "http":
				scheme = "http"
			default:
				return "", false
			}
		case "--proxy-auth":
			u, _, hasPass := strings.Cut(val, ":")
			if hasPass {
				return "", false // keep passwords out of the synced config
			}
			user = u
		default:
			return "", false
		}
	}
	if addr == "" {
		return "", false
	}
	return proxyURL(scheme, user, addr, defaultPort(scheme))
}

func fromConnect(opts []string) (string, bool) {
	if len(opts) != 2 {
		return "", false
	}
	scheme := map[string]string{"-S": "socks5", "-H": "http"}[opts[0]]
	if scheme == "" {
		return "", false
	}
	user, addr := "", opts[1]
	if u, a, ok := strings.Cut(addr, "@"); ok {
		user, addr = u, a
	}
	return proxyURL(scheme, user, addr, defaultPort(scheme))
}

func defaultPort(scheme string) string {
	if scheme == "http" {
		return "3128"
	}
	return "1080"
}

// proxyURL builds scheme://[user@]host:port, adding defPort when addr has
// none.
func proxyURL(scheme, user, addr, defPort string) (string, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		if defPort == "" || strings.Contains(addr, "%") {
			return "", false
		}
		host, port = strings.Trim(addr, "[]"), defPort
	}
	if host == "" || strings.ContainsAny(host, "%/@ ") {
		return "", false
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", false
	}
	u := url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port)}
	if user != "" {
		u.User = url.User(user)
	}
	return u.String(), true
}

// splitWords splits a command line on blanks, honouring simple quotes.
func splitWords(s string) []string {
	var out []string
	var cur strings.Builder
	quote, has := rune(0), false
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, has = r, true
		case r == ' ' || r == '\t':
			if has || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
		}
	}
	if has || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
