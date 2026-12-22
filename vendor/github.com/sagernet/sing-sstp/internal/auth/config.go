package auth

import (
	"crypto/tls"
	"crypto/x509"
	"slices"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

type User struct {
	Username string
	Password string
}

type Config struct {
	Server   bool
	Username string
	Password string
	Identity string
	Users    []User
	Methods  []string
	EAPTLS   *tls.Config

	passwords map[string][]string
	options   [][]byte
	eapTypes  []byte
	peapTypes []byte
}

const (
	optionPAP      = "\xc0\x23"
	optionCHAP     = "\xc2\x23\x05"
	optionMSCHAP   = "\xc2\x23\x80"
	optionMSCHAPv2 = "\xc2\x23\x81"
	optionEAP      = "\xc2\x27"
)

func (c *Config) Validate() error {
	var hasPassword, hasCertificate, hasPEAP bool
	if c.Server {
		hasPassword = len(c.Users) > 0
		hasPEAP = true
		hasCertificate = c.EAPTLS.ClientCAs != nil
		c.passwords = make(map[string][]string, len(c.Users))
		for _, user := range c.Users {
			c.passwords[user.Username] = append(c.passwords[user.Username], user.Password)
		}
	} else {
		hasPassword = c.Username != "" || c.Password != ""
		hasPEAP = c.EAPTLS != nil
		hasCertificate = hasPEAP && (len(c.EAPTLS.Certificates) != 0 || c.EAPTLS.GetClientCertificate != nil)
		if c.Identity == "" {
			c.Identity = c.Username
		}
		if c.Identity == "" && hasPEAP && len(c.EAPTLS.Certificates) != 0 {
			certificate := &c.EAPTLS.Certificates[0]
			leaf := certificate.Leaf
			if leaf == nil {
				var err error
				leaf, err = x509.ParseCertificate(certificate.Certificate[0])
				if err != nil {
					return E.Cause(err, "parse EAP client certificate")
				}
			}
			c.Identity = certificateIdentity(leaf)
		}
	}

	methods := c.Methods
	if len(methods) == 0 {
		if hasCertificate {
			methods = append(methods, "eap-tls")
		}
		if hasPassword {
			methods = append(methods, "mschapv2", "eap-mschapv2")
		}
		if hasPEAP && (hasPassword || hasCertificate) {
			methods = append(methods, "peap")
		}
		if hasPassword {
			methods = append(methods, "eap-md5", "mschap", "chap", "pap")
		}
	}
	c.options = nil
	c.eapTypes = nil
	c.peapTypes = nil
	if hasPassword {
		c.peapTypes = append(c.peapTypes, eapMSCHAPv2)
	}
	if hasCertificate {
		c.peapTypes = append(c.peapTypes, eapTLS)
	}
	for _, method := range methods {
		var option string
		var eapType byte
		switch method {
		case "pap":
			if !c.Server && (len(c.Username) > 255 || len(c.Password) > 255) {
				if len(c.Methods) == 0 {
					continue
				}
				return E.New("PAP username or password exceeds 255 bytes")
			}
			option = optionPAP
		case "chap":
			option = optionCHAP
		case "mschap":
			option = optionMSCHAP
		case "mschapv2":
			option = optionMSCHAPv2
		case "eap-md5":
			eapType = eapMD5
		case "eap-mschapv2":
			eapType = eapMSCHAPv2
		case "eap-tls":
			if !hasCertificate {
				return E.New("missing EAP-TLS certificate configuration")
			}
			eapType = eapTLS
		case "peap":
			if !hasPEAP || (!hasCertificate && !hasPassword) {
				return E.New("missing PEAP credentials or TLS configuration")
			}
			eapType = eapPEAP
		default:
			return E.New("unknown PPP authentication method: ", method)
		}
		if !hasPassword && eapType != eapTLS && eapType != eapPEAP {
			return E.New("missing credentials for ", method)
		}
		if eapType != 0 {
			if !slices.Contains(c.eapTypes, eapType) {
				c.eapTypes = append(c.eapTypes, eapType)
			}
			option = optionEAP
		}
		if !slices.ContainsFunc(c.options, func(value []byte) bool { return string(value) == option }) {
			c.options = append(c.options, []byte(option))
		}
	}
	return nil
}

func (c *Config) Options() [][]byte {
	return c.options
}

func (c *Config) credentials(username string) (string, []string) {
	if passwords, found := c.passwords[username]; found {
		return username, passwords
	}
	if _, name, qualified := strings.Cut(username, "\\"); qualified {
		username = name
	}
	return username, c.passwords[username]
}
