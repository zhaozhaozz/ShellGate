package service

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/secret"
	"github.com/self/shellgate/internal/store"
)

// ---- managed key pairs ----

func (s *Service) keyUsage() (map[string]int, error) {
	conns, err := s.store.ListConnections()
	if err != nil {
		return nil, err
	}
	used := map[string]int{}
	for _, c := range conns {
		if c.SSH != nil && c.SSH.KeyID != "" {
			used[c.SSH.KeyID]++
		}
	}
	return used, nil
}

func (s *Service) ListKeys() ([]model.KeyPair, error) {
	keys, err := s.store.ListKeys()
	if err != nil {
		return nil, err
	}
	used, err := s.keyUsage()
	if err != nil {
		return nil, err
	}
	for i := range keys {
		keys[i].UsedBy = used[keys[i].ID]
	}
	if keys == nil {
		keys = []model.KeyPair{}
	}
	return keys, nil
}

func (s *Service) GetKey(id string) (model.KeyPair, error) {
	k, err := s.store.GetKey(id)
	if errors.Is(err, store.ErrNotFound) {
		return k, ErrNotFound
	}
	if err != nil {
		return k, err
	}
	used, err := s.keyUsage()
	if err != nil {
		return k, err
	}
	k.UsedBy = used[id]
	return k, nil
}

func (s *Service) saveKey(k model.KeyPair, mat model.KeyMaterial) (model.KeyPair, error) {
	b, _ := json.Marshal(mat)
	sealed, err := s.box.Seal(b)
	if err != nil {
		return k, err
	}
	if err := s.store.CreateKey(k, sealed); err != nil {
		return k, err
	}
	s.Audit(model.AuditEvent{Type: "key.create", Agent: "human", Detail: map[string]any{"id": k.ID, "name": k.Name, "type": k.Type, "fingerprint": k.Fingerprint, "source": k.Source, "path": k.Path}})
	s.publish(Event{Kind: "key", ID: k.ID})
	return s.GetKey(k.ID)
}

// GenerateKey creates a new ed25519 (default) or RSA-4096 key pair.
func (s *Service) GenerateKey(name, kind string) (model.KeyPair, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return model.KeyPair{}, errf(400, "invalid", "name is required")
	}
	comment := "shellgate:" + name
	var blk *pem.Block
	var pub ssh.PublicKey
	switch kind {
	case "", "ed25519":
		pubk, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return model.KeyPair{}, err
		}
		if blk, err = ssh.MarshalPrivateKey(priv, comment); err != nil {
			return model.KeyPair{}, err
		}
		if pub, err = ssh.NewPublicKey(pubk); err != nil {
			return model.KeyPair{}, err
		}
	case "rsa":
		priv, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return model.KeyPair{}, err
		}
		if blk, err = ssh.MarshalPrivateKey(priv, comment); err != nil {
			return model.KeyPair{}, err
		}
		if pub, err = ssh.NewPublicKey(&priv.PublicKey); err != nil {
			return model.KeyPair{}, err
		}
	default:
		return model.KeyPair{}, errf(400, "invalid", "type must be ed25519 or rsa")
	}
	k := model.KeyPair{
		ID: secret.RandomID("key_"), Name: name, Type: pub.Type(), PublicKey: authorizedLine(pub, comment),
		Fingerprint: ssh.FingerprintSHA256(pub), Source: "generated", CreatedAt: time.Now(),
	}
	return s.saveKey(k, model.KeyMaterial{PrivateKey: string(pem.EncodeToMemory(blk))})
}

func authorizedLine(pub ssh.PublicKey, comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		line += " " + comment
	}
	return line
}

type ImportKeyInput struct {
	Name           string `json:"name"`
	Path           string `json:"path"`
	PrivateKey     string `json:"private_key"`
	Passphrase     string `json:"passphrase"`
	SavePassphrase *bool  `json:"save_passphrase"`
}

// ImportKey stores an existing private key, read from a file on this host or
// pasted as PEM. Encrypted keys need their passphrase to derive the public
// key; it is saved with the key unless save_passphrase is false.
func (s *Service) ImportKey(in ImportKeyInput) (model.KeyPair, error) {
	in.Name = strings.TrimSpace(in.Name)
	pemText := strings.TrimSpace(in.PrivateKey)
	path := expandHome(strings.TrimSpace(in.Path))
	source := "pasted"
	if (pemText == "") == (path == "") {
		return model.KeyPair{}, errf(400, "invalid", "provide exactly one of path or private_key")
	}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return model.KeyPair{}, errf(400, "invalid", "read key file: %v", err)
		}
		pemText = strings.TrimSpace(string(b))
		source = "file"
		if in.Name == "" {
			in.Name = filepath.Base(path)
		}
	}
	if in.Name == "" {
		return model.KeyPair{}, errf(400, "invalid", "name is required")
	}
	signer, encrypted, err := parseKey(pemText, in.Passphrase)
	if err != nil {
		var pe *ssh.PassphraseMissingError
		if errors.As(err, &pe) {
			return model.KeyPair{}, errf(400, "passphrase_required", "该私钥已加密，请输入口令")
		}
		return model.KeyPair{}, errf(400, "invalid", "private key: %v", err)
	}
	pub := signer.PublicKey()
	comment := in.Name
	if path != "" {
		if pb, err := os.ReadFile(path + ".pub"); err == nil {
			if f := strings.Fields(string(pb)); len(f) >= 3 {
				comment = strings.Join(f[2:], " ")
			}
		}
	}
	save := in.SavePassphrase == nil || *in.SavePassphrase
	k := model.KeyPair{
		ID: secret.RandomID("key_"), Name: in.Name, Type: pub.Type(), PublicKey: authorizedLine(pub, comment),
		Fingerprint: ssh.FingerprintSHA256(pub), Source: source, Path: path, HasPassphrase: encrypted,
		PassphraseSaved: encrypted && save, CreatedAt: time.Now(),
	}
	mat := model.KeyMaterial{PrivateKey: pemText}
	if encrypted && save {
		mat.Passphrase = in.Passphrase
	}
	return s.saveKey(k, mat)
}

// parseKey parses a PEM private key, reporting whether it was encrypted.
func parseKey(pemText, passphrase string) (ssh.Signer, bool, error) {
	signer, err := ssh.ParsePrivateKey([]byte(pemText))
	if err == nil {
		return signer, false, nil
	}
	var pe *ssh.PassphraseMissingError
	if !errors.As(err, &pe) {
		return nil, false, err
	}
	if passphrase == "" {
		return nil, true, err
	}
	signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(pemText), []byte(passphrase))
	if err != nil {
		return nil, true, err
	}
	return signer, true, nil
}

func (s *Service) RenameKey(id, name string) (model.KeyPair, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return model.KeyPair{}, errf(400, "invalid", "name is required")
	}
	if _, err := s.GetKey(id); err != nil {
		return model.KeyPair{}, err
	}
	if err := s.store.RenameKey(id, name); err != nil {
		return model.KeyPair{}, err
	}
	s.publish(Event{Kind: "key", ID: id})
	return s.GetKey(id)
}

func (s *Service) DeleteKey(id string) error {
	k, err := s.GetKey(id)
	if err != nil {
		return err
	}
	if k.UsedBy > 0 {
		return errf(409, "in_use", "该密钥仍被 %d 个连接使用", k.UsedBy)
	}
	if err := s.store.DeleteKey(id); err != nil {
		return err
	}
	s.Audit(model.AuditEvent{Type: "key.delete", Agent: "human", Detail: map[string]any{"id": id, "name": k.Name, "fingerprint": k.Fingerprint}})
	s.publish(Event{Kind: "key", ID: id})
	return nil
}

// keyMaterial unseals a key for the SSH connector. Never exposed over the API.
func (s *Service) keyMaterial(id string) (model.KeyMaterial, error) {
	var m model.KeyMaterial
	b, err := s.store.GetKeyMaterial(id)
	if errors.Is(err, store.ErrNotFound) {
		return m, errf(400, "invalid", "密钥 %s 不存在", id)
	}
	if err != nil {
		return m, err
	}
	plain, err := s.box.Unseal(b)
	if err != nil {
		return m, fmt.Errorf("decrypt key: %w", err)
	}
	err = json.Unmarshal(plain, &m)
	return m, err
}

// ---- browsing key files on this host ----

type BrowseEntry struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	IsDir     bool      `json:"is_dir"`
	Size      int64     `json:"size"`
	Modified  time.Time `json:"modified"`
	IsKey     bool      `json:"is_key"`
	Encrypted bool      `json:"encrypted"`
	PublicKey string    `json:"public_key,omitempty"`
}

type BrowseResult struct {
	Dir     string        `json:"dir"`
	Parent  string        `json:"parent"`
	Entries []BrowseEntry `json:"entries"`
}

// BrowseKeys lists a directory on the ShellGate host and marks private key
// files (deriving their public key when possible) so the UI can offer a picker.
func (s *Service) BrowseKeys(dir string) (BrowseResult, error) {
	dir = expandHome(strings.TrimSpace(dir))
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".ssh")
	}
	dir, _ = filepath.Abs(dir)
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return BrowseResult{}, errf(400, "invalid", "目录不存在: %s", dir)
	}
	res := BrowseResult{Dir: dir, Entries: []BrowseEntry{}}
	if parent := filepath.Dir(dir); parent != dir {
		res.Parent = parent
	}
	items, err := os.ReadDir(dir)
	if err != nil {
		return res, errf(400, "invalid", "读取目录失败: %v", err)
	}
	for _, it := range items {
		e := BrowseEntry{Name: it.Name(), Path: filepath.Join(dir, it.Name()), IsDir: it.IsDir()}
		if info, err := it.Info(); err == nil {
			e.Size = info.Size()
			e.Modified = info.ModTime()
		}
		if !e.IsDir && e.Size > 0 && e.Size <= 64<<10 {
			if b, err := os.ReadFile(e.Path); err == nil && looksLikeKey(b) {
				e.IsKey = true
				if signer, enc, err := parseKey(strings.TrimSpace(string(b)), ""); err == nil {
					e.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
				} else if enc {
					e.Encrypted = true
				}
				if e.PublicKey == "" {
					if pb, err := os.ReadFile(e.Path + ".pub"); err == nil {
						e.PublicKey = strings.TrimSpace(string(pb))
					}
				}
			}
		}
		res.Entries = append(res.Entries, e)
		if len(res.Entries) >= 500 {
			break
		}
	}
	sort.SliceStable(res.Entries, func(i, j int) bool {
		if res.Entries[i].IsDir != res.Entries[j].IsDir {
			return res.Entries[i].IsDir
		}
		return res.Entries[i].Name < res.Entries[j].Name
	})
	return res, nil
}

func looksLikeKey(b []byte) bool {
	head := b
	if len(head) > 80 {
		head = head[:80]
	}
	line := strings.TrimSpace(strings.SplitN(string(head), "\n", 2)[0])
	return strings.HasPrefix(line, "-----BEGIN ") && strings.HasSuffix(line, "PRIVATE KEY-----")
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}
