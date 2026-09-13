package service

import (
	"context"
	"time"

	"github.com/self/shellgate/internal/model"
)

// ServiceIface is the agent-facing subset used by the MCP and SSH adapters.
type ServiceIface interface {
	AgentMe(p Principal) (MeResult, error)
	AgentReadOutput(ctx context.Context, p Principal, id string, offset int64, max int, wait time.Duration, strip bool) (OutputResult, error)
	AgentExec(p Principal, id string, in ExecInput) (model.Op, error)
	AgentOp(p Principal, opID string) (model.Op, error)
	AgentOpOutput(p Principal, opID string, strip bool) (OpOutputResult, error)
	AgentWaitOp(ctx context.Context, p Principal, opID string, timeout time.Duration) (model.Op, error)
	AgentCancelOp(p Principal, opID string) (model.Op, error)
	AgentInterrupt(p Principal, id string) error
	AgentInteract(p Principal, id string, in InteractInput) (model.Op, error)
	AgentEndInteract(p Principal, id string) (model.Session, error)
	AgentInput(p Principal, id string, data []byte) error
	AgentAssist(p Principal, id string, in AssistInput) (model.Op, error)
}

var _ ServiceIface = (*Service)(nil)

// PrincipalForGrant rebuilds an agent principal from a grant id (used by the
// SSH ingress after the handshake) and re-checks that it is still usable.
func (s *Service) PrincipalForGrant(id string) (Principal, error) {
	g, err := s.GetGrant(id)
	if err != nil {
		return Principal{}, err
	}
	switch g.Status {
	case "revoked":
		return Principal{}, errf(401, "grant_revoked", "该授权已被撤销")
	case "expired":
		return Principal{}, errf(401, "grant_expired", "该授权已过期")
	}
	return Principal{Grant: &g}, nil
}
