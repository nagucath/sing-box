package derp

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

func LoadServerKey(ctx context.Context, path string) (key.NodePrivate, error) {
	var config struct{ PrivateKey key.NodePrivate }
	content, err := filemanager.ReadFile(ctx, path)
	if err == nil {
		err = json.Unmarshal(content, &config)
		if err != nil {
			return key.NodePrivate{}, E.Cause(err, "decode DERP server config")
		}
		if config.PrivateKey.IsZero() {
			return key.NodePrivate{}, E.New("missing DERP private key")
		}
		return config.PrivateKey, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return key.NodePrivate{}, err
	}
	err = filemanager.MkdirAll(ctx, filepath.Dir(path), 0o700)
	if err != nil {
		return key.NodePrivate{}, err
	}
	config.PrivateKey = key.NewNode()
	content, err = json.Marshal(config)
	if err != nil {
		return key.NodePrivate{}, err
	}
	return config.PrivateKey, filemanager.WriteFileAtomic(ctx, path, content, 0o600)
}
