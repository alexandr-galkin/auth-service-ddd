package session

import (
	"errors"
	"time"
)

// Session - агрегат сессии пользователя
type Session struct {
	id           SessionID
	userID       uint64
	status       SessionStatus
	userAgent    UserAgent
	ipAddress    IPAddress
	expiry       SessionExpiry
	lastActivity time.Time
	createdAt    time.Time
	updatedAt    time.Time
	closedAt     *time.Time
	closedReason string // ← изменили на string

	// Domain Events
	events []DomainEvent
}

// NewSession - создание новой сессии (конструктор)
func NewSession(
	userID uint64,
	userAgent string,
	ipAddress string,
	sessionDuration time.Duration,
) (*Session, error) {
	// Валидация
	if userID == 0 {
		return nil, errors.New("user id cannot be zero")
	}

	if sessionDuration <= 0 {
		return nil, errors.New("session duration must be positive")
	}

	now := time.Now()

	session := &Session{
		id:           GenerateSessionID(),
		userID:       userID,
		status:       SessionStatusActive(),
		userAgent:    NewUserAgent(userAgent),
		ipAddress:    NewIPAddress(ipAddress),
		expiry:       NewSessionExpiry(sessionDuration),
		lastActivity: now,
		createdAt:    now,
		updatedAt:    now,
		closedAt:     nil,
		closedReason: "",
		events:       []DomainEvent{},
	}

	// Добавляем событие создания
	session.addEvent(NewSessionCreatedEvent(session))

	return session, nil
}

// NewSessionWithID - создание сессии с указанным ID (для восстановления)
func NewSessionWithID(
	id uint64,
	userID uint64,
	status string,
	userAgent string,
	ipAddress string,
	expiresAt time.Time,
	lastActivity time.Time,
	createdAt time.Time,
	updatedAt time.Time,
	closedAt *time.Time,
	closedReason string,
) (*Session, error) {
	sessionID, err := NewSessionID(id)
	if err != nil {
		return nil, err
	}

	statusVO, err := NewSessionStatus(status)
	if err != nil {
		return nil, err
	}

	return &Session{
		id:           sessionID,
		userID:       userID,
		status:       statusVO,
		userAgent:    NewUserAgent(userAgent),
		ipAddress:    NewIPAddress(ipAddress),
		expiry:       NewSessionExpiryFromTime(expiresAt),
		lastActivity: lastActivity,
		createdAt:    createdAt,
		updatedAt:    updatedAt,
		closedAt:     closedAt,
		closedReason: closedReason,
		events:       []DomainEvent{},
	}, nil
}

// ReconstructSession - восстановление сессии из БД (для репозитория)
func ReconstructSession(
	id uint64,
	userID uint64,
	status string,
	userAgent string,
	ipAddress string,
	expiresAt time.Time,
	lastActivity time.Time,
	createdAt time.Time,
	updatedAt time.Time,
	closedAt *time.Time,
	closedReason string,
) (*Session, error) {
	return NewSessionWithID(
		id, userID, status, userAgent, ipAddress,
		expiresAt, lastActivity, createdAt, updatedAt,
		closedAt, closedReason,
	)
}

// Getters
func (s *Session) ID() uint64 {
	return s.id.value
}

func (s *Session) UserID() uint64 {
	return s.userID
}

func (s *Session) Status() string {
	return s.status.value
}

func (s *Session) UserAgent() string {
	return s.userAgent.Value()
}

func (s *Session) IPAddress() string {
	return s.ipAddress.Value()
}

func (s *Session) ExpiresAt() time.Time {
	return s.expiry.ExpiresAt()
}

func (s *Session) LastActivity() time.Time {
	return s.lastActivity
}

func (s *Session) CreatedAt() time.Time {
	return s.createdAt
}

func (s *Session) UpdatedAt() time.Time {
	return s.updatedAt
}

func (s *Session) ClosedAt() *time.Time {
	return s.closedAt
}

func (s *Session) ClosedReason() string {
	return s.closedReason
}

func (s *Session) IsActive() bool {
	return s.status.IsActive() && !s.expiry.IsExpired()
}

func (s *Session) IsExpired() bool {
	return s.expiry.IsExpired()
}

// Business Methods

// Touch - обновление времени последней активности
func (s *Session) Touch() error {
	if !s.IsActive() {
		return ErrSessionInactive
	}

	if s.expiry.IsExpired() {
		s.status = SessionStatusExpired()
		s.addEvent(NewSessionExpiredEvent(s))
		return ErrSessionExpired
	}

	s.lastActivity = time.Now()
	s.updatedAt = time.Now()

	s.addEvent(NewSessionActivityEvent(s))

	return nil
}

// Extend - продление сессии
func (s *Session) Extend(duration time.Duration) error {
	if !s.IsActive() {
		return ErrSessionInactive
	}

	if duration <= 0 {
		return errors.New("extension duration must be positive")
	}

	oldExpiry := s.expiry.ExpiresAt()
	s.expiry = s.expiry.Extend(duration)
	s.updatedAt = time.Now()

	s.addEvent(NewSessionExtendedEvent(s, oldExpiry, s.expiry.ExpiresAt()))

	return nil
}

// Revoke - отзыв сессии (принудительное завершение)
func (s *Session) Revoke(reason string) error {
	if s.closedAt != nil {
		return ErrSessionAlreadyClosed
	}

	if reason == "" {
		reason = "revoked_by_user"
	}

	now := time.Now()
	s.status = SessionStatusRevoked()
	s.closedAt = &now
	s.closedReason = reason
	s.updatedAt = now

	s.addEvent(NewSessionRevokedEvent(s, reason))

	return nil
}

// Close - закрытие сессии (нормальное завершение, например logout)
func (s *Session) Close(reason string) error {
	if s.closedAt != nil {
		return ErrSessionAlreadyClosed
	}

	if reason == "" {
		reason = "user_logout"
	}

	now := time.Now()
	s.status = SessionStatusClosed()
	s.closedAt = &now
	s.closedReason = reason
	s.updatedAt = now

	s.addEvent(NewSessionClosedEvent(s, reason))

	return nil
}

// Expire - принудительное истечение сессии (по таймауту)
func (s *Session) Expire() error {
	if s.closedAt != nil {
		return ErrSessionAlreadyClosed
	}

	now := time.Now()
	s.status = SessionStatusExpired()
	s.closedAt = &now
	s.closedReason = "session_expired"
	s.updatedAt = now

	s.addEvent(NewSessionExpiredEvent(s))

	return nil
}

// CheckExpiry - проверка и автоматическое истечение сессии
func (s *Session) CheckExpiry() error {
	if s.closedAt != nil {
		return ErrSessionAlreadyClosed
	}

	if s.expiry.IsExpired() {
		return s.Expire()
	}

	return nil
}

// ValidateForUse - проверка, можно ли использовать сессию
func (s *Session) ValidateForUse() error {
	if s.closedAt != nil {
		return ErrSessionAlreadyClosed
	}

	if !s.status.IsActive() {
		return ErrSessionInactive
	}

	if s.expiry.IsExpired() {
		s.Expire()
		return ErrSessionExpired
	}

	return nil
}

// CanBeRefreshed - можно ли обновить сессию (получить новый токен)
func (s *Session) CanBeRefreshed() bool {
	return s.IsActive() && !s.expiry.IsExpired()
}

// SessionDuration - длительность сессии
func (s *Session) SessionDuration() time.Duration {
	return s.expiry.TimeToLive()
}

// IsFromSameDevice - проверка, с того же ли устройства
func (s *Session) IsFromSameDevice(userAgent, ipAddress string) bool {
	return s.userAgent.Value() == userAgent && s.ipAddress.Value() == ipAddress
}

// Domain Events
func (s *Session) addEvent(event DomainEvent) {
	s.events = append(s.events, event)
}

func (s *Session) Events() []DomainEvent {
	return s.events
}

func (s *Session) ClearEvents() {
	s.events = []DomainEvent{}
}
