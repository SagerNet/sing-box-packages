package main

import (
	"bytes"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
)

type signer struct {
	entity *openpgp.Entity
}

func newSigner(key string, passphrase string) (*signer, error) {
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(key))
	if err != nil {
		return nil, err
	}
	err = entities[0].DecryptPrivateKeys([]byte(passphrase))
	if err != nil {
		return nil, err
	}
	return &signer{entities[0]}, nil
}

func (s *signer) Detach(message []byte) ([]byte, error) {
	var output bytes.Buffer
	err := openpgp.DetachSign(&output, s.entity, bytes.NewReader(message), nil)
	return output.Bytes(), err
}

func (s *signer) DetachArmored(message []byte) ([]byte, error) {
	var output bytes.Buffer
	err := openpgp.ArmoredDetachSign(&output, s.entity, bytes.NewReader(message), nil)
	return output.Bytes(), err
}

func (s *signer) Clear(message []byte) ([]byte, error) {
	var output bytes.Buffer
	writer, err := clearsign.Encode(&output, s.entity.PrivateKey, nil)
	if err != nil {
		return nil, err
	}
	_, err = writer.Write(message)
	if err != nil {
		return nil, err
	}
	err = writer.Close()
	return output.Bytes(), err
}
