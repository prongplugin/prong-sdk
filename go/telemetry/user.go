package telemetry

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"unicode/utf8"
)

const minUserSalt = 16

// UserHash is the user reports carry for userID, the agent's own stable id for a user: the first 22 characters of
// base64url(HMAC-SHA256(salt, userID)), unpadded. Prong can't tell who it is, and another salt makes another user. It
// fails for a salt shorter than 16 characters or an empty userID.
func UserHash(salt, userID string) (string, error) {
	if utf8.RuneCountInString(salt) < minUserSalt {
		return "", errors.New("telemetry: a user salt needs at least 16 characters; make one with NewUserSalt")
	}
	if userID == "" {
		return "", errors.New("telemetry: an empty user id")
	}
	m := hmac.New(sha256.New, []byte(salt))
	m.Write([]byte(userID))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))[:22], nil
}

// NewUserSalt is a new random salt for UserHash and Options.UserSalt: 32 bytes, base64url, unpadded.
func NewUserSalt() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// userHash is the user a report carries for a PluginUse's User, or "" for none. The caller has checked the salt.
func (t *Telemetry) userHash(user string) string {
	if user == "" {
		return ""
	}
	h, _ := UserHash(t.userSalt, user)
	return h
}

// checkUser panics for a User Telemetry can't hash: a programming error, like the rest of Options' misuse.
func (t *Telemetry) checkUser(use PluginUse) {
	if use.User != "" && t.userSalt == "" {
		panic("telemetry: a PluginUse with a User needs Options.UserSalt")
	}
}
