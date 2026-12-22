package wireguard

import (
	"encoding/base64"

	E "github.com/sagernet/sing/common/exceptions"
)

func ParseKey(key string) ([32]byte, error) {
	keyBytes, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return [32]byte{}, E.Cause(err, "decode key")
	}
	if len(keyBytes) != 32 {
		return [32]byte{}, E.New("invalid key length: required 32 bytes, got ", len(keyBytes))
	}
	return [32]byte(keyBytes), nil
}
