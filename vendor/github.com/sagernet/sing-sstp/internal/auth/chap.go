package auth

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	chapChallenge = 1
	chapResponse  = 2
	chapSuccess   = 3
	chapFailure   = 4

	chapMD5      = 0x05
	chapMSCHAP   = 0x80
	chapMSCHAPv2 = 0x81
)

type chap struct {
	config     *Config
	algorithm  byte
	identifier byte
	challenge  []byte
	proof      *chapProof
}

type chapProof struct {
	value         []byte
	authenticator []byte
	result        Result
}

func (c *chap) start(identifier byte) []byte {
	c.identifier = identifier
	size := 16
	if c.algorithm == chapMSCHAP {
		size = 8
	}
	c.challenge = make([]byte, size)
	rand.Read(c.challenge)
	data := append([]byte{byte(size)}, c.challenge...)
	return packet(chapChallenge, identifier, append(data, "SSTP"...))
}

func (c *chap) generateProof(name, password string, peerChallenge []byte) *chapProof {
	proof := new(chapProof)
	switch c.algorithm {
	case chapMD5:
		hash := md5.New()
		hash.Write([]byte{c.identifier})
		hash.Write([]byte(password))
		hash.Write(c.challenge)
		proof.value = hash.Sum(nil)
		proof.result.Method = "chap"
	case chapMSCHAP:
		proof.msCHAP(password, c.challenge, c.config.Server)
	case chapMSCHAPv2:
		proof.msCHAPv2(name, password, c.challenge, peerChallenge, c.config.Server)
	}
	return proof
}

func parseCHAPValue(data []byte) ([]byte, string, error) {
	if len(data) == 0 || data[0] == 0 || int(data[0])+1 > len(data) {
		return nil, "", E.New("invalid CHAP value length")
	}
	end := int(data[0]) + 1
	return data[1:end], string(data[end:]), nil
}

func (c *chap) respond(identifier byte, data []byte) ([]byte, error) {
	challenge, _, err := parseCHAPValue(data)
	if err != nil {
		return nil, err
	}
	if c.algorithm == chapMSCHAP && len(challenge) != 8 || c.algorithm == chapMSCHAPv2 && len(challenge) != 16 {
		return nil, E.New("invalid MS-CHAP challenge length: ", len(challenge))
	}
	c.identifier = identifier
	c.challenge = challenge
	var peerChallenge [16]byte
	name := c.config.Username
	if c.algorithm == chapMSCHAPv2 {
		rand.Read(peerChallenge[:])
		name = name[strings.LastIndexByte(name, '\\')+1:]
	}
	c.proof = c.generateProof(name, c.config.Password, peerChallenge[:])
	c.proof.result.Username = c.config.Username
	response := append([]byte{byte(len(c.proof.value))}, c.proof.value...)
	return append(response, c.config.Username...), nil
}

func (c *chap) verify(data []byte) (*Result, error) {
	value, name, err := parseCHAPValue(data)
	if err != nil {
		return nil, err
	}
	if c.algorithm == chapMD5 && len(value) != md5.Size || c.algorithm != chapMD5 && len(value) != 49 {
		return nil, E.New("invalid CHAP response size: ", len(value))
	}
	username, passwords := c.config.credentials(name)
	start, end := 0, md5.Size
	names := []string{name}
	if c.algorithm != chapMD5 {
		passwords = msCHAPPasswords(passwords)
		start, end = 24, 48
		if c.algorithm == chapMSCHAP && value[48] == 0 {
			start, end = 0, 24
		}
		if index := strings.LastIndexByte(name, '\\'); index >= 0 && c.algorithm == chapMSCHAPv2 {
			// Open SSTP Client includes the domain in the challenge hash.
			names = []string{name[index+1:], name}
		}
	}
	for _, challengeName := range names {
		for _, password := range passwords {
			proof := c.generateProof(challengeName, password, value[:16])
			if subtle.ConstantTimeCompare(proof.value[start:end], value[start:end]) == 1 {
				c.proof = proof
				proof.result.Username = username
				return &proof.result, nil
			}
		}
	}
	return nil, ErrAuthenticationFailed
}

func (c *chap) successMessage() []byte {
	if c.algorithm == chapMSCHAPv2 {
		return append(c.proof.authenticator, " M=Access granted"...)
	}
	return []byte("Access granted")
}

func (c *chap) failureMessage() []byte {
	switch c.algorithm {
	case chapMSCHAPv2:
		return append(hex.AppendEncode([]byte("E=691 R=0 C="), c.challenge), " V=3 M=Authentication failed"...)
	case chapMSCHAP:
		return append(hex.AppendEncode([]byte("E=691 R=0 C="), c.challenge), " V=2"...)
	default:
		return []byte("Authentication failed")
	}
}

func (c *chap) process(code, identifier byte, data []byte) ([]byte, *Result, error) {
	if c.config.Server {
		if code != chapResponse || identifier != c.identifier {
			return nil, nil, nil
		}
		result, err := c.verify(data)
		if err != nil {
			return packet(chapFailure, identifier, c.failureMessage()), nil, err
		}
		return packet(chapSuccess, identifier, c.successMessage()), result, nil
	}
	if code == chapChallenge {
		response, err := c.respond(identifier, data)
		if err != nil {
			return nil, nil, err
		}
		return packet(chapResponse, identifier, response), nil, nil
	}
	if c.proof == nil || identifier != c.identifier {
		return nil, nil, nil
	}
	switch code {
	case chapFailure:
		if len(data) > 0 {
			return nil, nil, E.Extend(ErrAuthenticationFailed, string(data))
		}
		return nil, nil, ErrAuthenticationFailed
	case chapSuccess:
		if c.algorithm == chapMSCHAPv2 && (len(data) < 42 || !bytes.EqualFold(data[:42], c.proof.authenticator)) {
			return nil, nil, E.Extend(ErrAuthenticationFailed, "incorrect MS-CHAPv2 authenticator response")
		}
		return nil, &c.proof.result, nil
	}
	return nil, nil, nil
}
