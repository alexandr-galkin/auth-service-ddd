package session

import "time"

// DomainEvent - интерфейс доменного события
type DomainEvent interface {
	EventName() string
	OccurredAt() time.Time
	AggregateID() uint64
}

// BaseEvent - базовая структура для событий
type BaseEvent struct {
	aggregateID uint64
	Timestamp   time.Time
}

func (e BaseEvent) OccurredAt() time.Time {
	return e.Timestamp
}

func (e BaseEvent) AggregateID() uint64 {
	return e.aggregateID
}

// SessionCreatedEvent - событие создания сессии
type SessionCreatedEvent struct {
	BaseEvent
	UserID    uint64
	UserAgent string
	IPAddress string
	ExpiresAt time.Time
}

func NewSessionCreatedEvent(session *Session) SessionCreatedEvent {
	return SessionCreatedEvent{
		BaseEvent: BaseEvent{
			aggregateID: session.ID(),
			Timestamp:   time.Now(),
		},
		UserID:    session.UserID(),
		UserAgent: session.UserAgent(),
		IPAddress: session.IPAddress(),
		ExpiresAt: session.ExpiresAt(),
	}
}

func (e SessionCreatedEvent) EventName() string {
	return "session.created"
}

// SessionActivityEvent - событие активности сессии
type SessionActivityEvent struct {
	BaseEvent
	UserID       uint64
	LastActivity time.Time
}

func NewSessionActivityEvent(session *Session) SessionActivityEvent {
	return SessionActivityEvent{
		BaseEvent: BaseEvent{
			aggregateID: session.ID(),
			Timestamp:   time.Now(),
		},
		UserID:       session.UserID(),
		LastActivity: session.LastActivity(),
	}
}

func (e SessionActivityEvent) EventName() string {
	return "session.activity"
}

// SessionExtendedEvent - событие продления сессии
type SessionExtendedEvent struct {
	BaseEvent
	UserID    uint64
	OldExpiry time.Time
	NewExpiry time.Time
}

func NewSessionExtendedEvent(session *Session, oldExpiry, newExpiry time.Time) SessionExtendedEvent {
	return SessionExtendedEvent{
		BaseEvent: BaseEvent{
			aggregateID: session.ID(),
			Timestamp:   time.Now(),
		},
		UserID:    session.UserID(),
		OldExpiry: oldExpiry,
		NewExpiry: newExpiry,
	}
}

func (e SessionExtendedEvent) EventName() string {
	return "session.extended"
}

// SessionRevokedEvent - событие отзыва сессии
type SessionRevokedEvent struct {
	BaseEvent
	UserID uint64
	Reason string
}

func NewSessionRevokedEvent(session *Session, reason string) SessionRevokedEvent {
	return SessionRevokedEvent{
		BaseEvent: BaseEvent{
			aggregateID: session.ID(),
			Timestamp:   time.Now(),
		},
		UserID: session.UserID(),
		Reason: reason,
	}
}

func (e SessionRevokedEvent) EventName() string {
	return "session.revoked"
}

// SessionClosedEvent - событие закрытия сессии (logout)
type SessionClosedEvent struct {
	BaseEvent
	UserID uint64
	Reason string
}

func NewSessionClosedEvent(session *Session, reason string) SessionClosedEvent {
	return SessionClosedEvent{
		BaseEvent: BaseEvent{
			aggregateID: session.ID(),
			Timestamp:   time.Now(),
		},
		UserID: session.UserID(),
		Reason: reason,
	}
}

func (e SessionClosedEvent) EventName() string {
	return "session.closed"
}

// SessionExpiredEvent - событие истечения сессии
type SessionExpiredEvent struct {
	BaseEvent
	UserID    uint64
	ExpiredAt time.Time
}

func NewSessionExpiredEvent(session *Session) SessionExpiredEvent {
	return SessionExpiredEvent{
		BaseEvent: BaseEvent{
			aggregateID: session.ID(),
			Timestamp:   time.Now(),
		},
		UserID:    session.UserID(),
		ExpiredAt: session.ExpiresAt(),
	}
}

func (e SessionExpiredEvent) EventName() string {
	return "session.expired"
}
