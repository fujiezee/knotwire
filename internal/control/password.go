package control

import (
	"errors"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	minPassword = 10
	maxPassword = 72 // bcrypt reads no more bytes than this
)

var errPasswordLength = errors.New("a password has at least 10 characters and at most 72 bytes")

// hashing lets only a few passwords be hashed at once, so sign-ins cannot take up the processor.
var hashing = make(chan struct{}, 2)

// dummy is compared when there is no password to compare with, so that takes as long.
var dummy, _ = bcrypt.GenerateFromPassword([]byte("no account"), bcrypt.DefaultCost)

// slowHash is for passwords that people choose. Random secrets use hash.
func slowHash(password string) (string, error) {
	if utf8.RuneCountInString(password) < minPassword || len(password) > maxPassword {
		return "", errPasswordLength
	}
	hashing <- struct{}{}
	defer func() { <-hashing }()
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(b), err
}

// checkPassword takes the same time whether the account has a chosen, a random or no password.
func checkPassword(stored, password string) bool {
	chosen := strings.HasPrefix(stored, "$2")
	against := dummy
	if chosen {
		against = []byte(stored)
	}
	hashing <- struct{}{}
	err := bcrypt.CompareHashAndPassword(against, []byte(password))
	<-hashing
	if chosen {
		return err == nil
	}
	return stored != "" && sameHash(stored, hash(password))
}

// changePassword replaces a password that must still be the current one. Sessions end.
func (s *Store) changePassword(current, password string) error {
	var stored string
	if err := s.view(func(st *state) error { stored = st.Admin; return nil }); err != nil {
		return err
	}
	if !checkPassword(stored, current) {
		return errPassword
	}
	h, err := slowHash(password)
	if err != nil {
		return err
	}
	return s.update(func(st *state) error {
		if st.Admin != stored {
			return errPassword // changed by someone else in the meantime
		}
		st.Admin = h
		return nil
	})
}
