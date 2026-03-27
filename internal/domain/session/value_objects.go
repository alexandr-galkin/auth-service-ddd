package session

import (
	"errors"
	"time"
)

// SessionID - идентификатор сессии (Value Object)
type SessionID struct {
	value uint64
}

func NewSessionID(value uint64) (SessionID, error) {
	if value == 0 {
		return SessionID{}, errors.New("session id cannot be zero")
	}
	return SessionID{value: value}, nil
}

func GenerateSessionID() SessionID {
	return SessionID{value: 0} // ID будет присвоен БД
}

func (id SessionID) Value() uint64 {
	return id.value
}

func (id SessionID) IsZero() bool {
	return id.value == 0
}

// SessionStatus - статус сессии (Value Object)
type SessionStatus struct {
	value string
}

var validStatuses = map[string]bool{
	"active":  true,
	"expired": true,
	"revoked": true,
	"closed":  true,
}

func NewSessionStatus(status string) (SessionStatus, error) {
	if !validStatuses[status] {
		return SessionStatus{}, errors.New("invalid session status")
	}
	return SessionStatus{value: status}, nil
}

func SessionStatusActive() SessionStatus {
	s, _ := NewSessionStatus("active")
	return s
}

func SessionStatusExpired() SessionStatus {
	s, _ := NewSessionStatus("expired")
	return s
}

func SessionStatusRevoked() SessionStatus {
	s, _ := NewSessionStatus("revoked")
	return s
}

func SessionStatusClosed() SessionStatus {
	s, _ := NewSessionStatus("closed")
	return s
}

func (s SessionStatus) Value() string {
	return s.value
}

func (s SessionStatus) IsActive() bool {
	return s.value == "active"
}

func (s SessionStatus) CanBeUsed() bool {
	return s.value == "active"
}

// UserAgent - информация о браузере/устройстве (Value Object)
type UserAgent struct {
	value string
}

func NewUserAgent(value string) UserAgent {
	// Ограничиваем длину для безопасности
	if len(value) > 512 {
		value = value[:512]
	}
	return UserAgent{value: value}
}

func (ua UserAgent) Value() string {
	return ua.value
}

func (ua UserAgent) IsEmpty() bool {
	return ua.value == ""
}

// IPAddress - IP адрес (Value Object)
type IPAddress struct {
	value string
}

func NewIPAddress(value string) IPAddress {
	// Базовая валидация IP
	if len(value) > 45 { // IPv6 максимальная длина
		value = value[:45]
	}
	return IPAddress{value: value}
}

func (ip IPAddress) Value() string {
	return ip.value
}

// SessionExpiry - информация об истечении сессии (Value Object)
type SessionExpiry struct {
	expiresAt time.Time
}

func NewSessionExpiry(duration time.Duration) SessionExpiry {
	return SessionExpiry{
		expiresAt: time.Now().Add(duration),
	}
}

func NewSessionExpiryFromTime(expiresAt time.Time) SessionExpiry {
	return SessionExpiry{
		expiresAt: expiresAt,
	}
}

func (e SessionExpiry) ExpiresAt() time.Time {
	return e.expiresAt
}

func (e SessionExpiry) IsExpired() bool {
	return time.Now().After(e.expiresAt)
}

func (e SessionExpiry) TimeToLive() time.Duration {
	if e.IsExpired() {
		return 0
	}
	return time.Until(e.expiresAt)
}

func (e SessionExpiry) Extend(duration time.Duration) SessionExpiry {
	return SessionExpiry{
		expiresAt: e.expiresAt.Add(duration),
	}
}
