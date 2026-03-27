package session

import "errors"

// Доменные ошибки сессий
var (
	// Общие ошибки
	ErrSessionNotFound      = errors.New("session not found")
	ErrSessionAlreadyClosed = errors.New("session already closed")
	ErrSessionInactive      = errors.New("session is inactive")
	ErrSessionExpired       = errors.New("session has expired")

	// Ошибки валидации
	ErrInvalidSessionID = errors.New("invalid session id")
	ErrInvalidUserID    = errors.New("invalid user id")
	ErrInvalidDuration  = errors.New("invalid session duration")
	ErrInvalidStatus    = errors.New("invalid session status")

	// Ошибки операций
	ErrCannotExtendExpired = errors.New("cannot extend expired session")
	ErrCannotRevokeClosed  = errors.New("cannot revoke already closed session")
	ErrCannotTouchInactive = errors.New("cannot touch inactive session")

	// Ошибки бизнес-правил
	ErrMaxSessionsExceeded = errors.New("maximum number of active sessions exceeded")
	ErrSessionLimitReached = errors.New("session limit reached for this user")

	ErrUserNotFound = errors.New("user not found")
)
