package derp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type NodeKeySource interface {
	HasNodeKey(key.NodePublic) bool
}

type AdmissionURL struct {
	URL    string
	Client *http.Client
}

type Admission struct {
	Keys    []key.NodePublic
	Sources []NodeKeySource
	URLs    []AdmissionURL
}

func (a *Admission) verify(ctx context.Context, peer key.NodePublic, source netip.Addr) error {
	if len(a.Keys)+len(a.Sources)+len(a.URLs) == 0 {
		return nil
	}
	if slices.Contains(a.Keys, peer) {
		return nil
	}
	for _, keys := range a.Sources {
		if keys.HasNodeKey(peer) {
			return nil
		}
	}
	if len(a.URLs) == 0 {
		return E.New("DERP client ", peer, " not authorized")
	}
	content, err := json.Marshal(struct {
		NodePublic key.NodePublic
		Source     netip.Addr
	}{peer, source})
	if err != nil {
		return err
	}
	var errors []error
	for _, controller := range a.URLs {
		err = controller.verify(ctx, content)
		if err == nil {
			return nil
		}
		errors = append(errors, E.Cause(err, "admission controller ", controller.URL))
	}
	return E.Errors(errors...)
}

func (u AdmissionURL) verify(ctx context.Context, content []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, u.URL, bytes.NewReader(content))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	client := u.Client
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return E.New("unexpected status: ", response.Status)
	}
	var result struct{ Allow bool }
	err = json.NewDecoder(io.LimitReader(response.Body, 4<<10)).Decode(&result)
	if err != nil {
		return err
	}
	if !result.Allow {
		return E.New("client not allowed")
	}
	return nil
}
