package user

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

// UserCreatedEvent - событие создания пользователя
type UserCreatedEvent struct {
	BaseEvent
	UserEmail string
	UserRole  string
}

func NewUserCreatedEvent(user *User) UserCreatedEvent {
	return UserCreatedEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
		UserEmail: user.Email(),
		UserRole:  user.Role(),
	}
}

func (e UserCreatedEvent) EventName() string {
	return "user.created"
}

// UserEmailChangedEvent - событие изменения email
type UserEmailChangedEvent struct {
	BaseEvent
	OldEmail string
	NewEmail string
}

func NewUserEmailChangedEvent(user *User, oldEmail, newEmail string) UserEmailChangedEvent {
	return UserEmailChangedEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
		OldEmail: oldEmail,
		NewEmail: newEmail,
	}
}

func (e UserEmailChangedEvent) EventName() string {
	return "user.email.changed"
}

// UserPasswordChangedEvent - событие изменения пароля
type UserPasswordChangedEvent struct {
	BaseEvent
}

func NewUserPasswordChangedEvent(user *User) UserPasswordChangedEvent {
	return UserPasswordChangedEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
	}
}

func (e UserPasswordChangedEvent) EventName() string {
	return "user.password.changed"
}

// UserPasswordResetEvent - событие сброса пароля
type UserPasswordResetEvent struct {
	BaseEvent
}

func NewUserPasswordResetEvent(user *User) UserPasswordResetEvent {
	return UserPasswordResetEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
	}
}

func (e UserPasswordResetEvent) EventName() string {
	return "user.password.reset"
}

// UserVerifiedEvent - событие подтверждения email
type UserVerifiedEvent struct {
	BaseEvent
}

func NewUserVerifiedEvent(user *User) UserVerifiedEvent {
	return UserVerifiedEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
	}
}

func (e UserVerifiedEvent) EventName() string {
	return "user.verified"
}

// UserDisabledEvent - событие отключения пользователя
type UserDisabledEvent struct {
	BaseEvent
}

func NewUserDisabledEvent(user *User) UserDisabledEvent {
	return UserDisabledEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
	}
}

func (e UserDisabledEvent) EventName() string {
	return "user.disabled"
}

// UserEnabledEvent - событие включения пользователя
type UserEnabledEvent struct {
	BaseEvent
}

func NewUserEnabledEvent(user *User) UserEnabledEvent {
	return UserEnabledEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
	}
}

func (e UserEnabledEvent) EventName() string {
	return "user.enabled"
}

// UserBannedEvent - событие блокировки пользователя
type UserBannedEvent struct {
	BaseEvent
	Reason   string
	BannedBy uint64
}

func NewUserBannedEvent(user *User, reason string, bannedBy UserID) UserBannedEvent {
	return UserBannedEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
		Reason:   reason,
		BannedBy: bannedBy.Value(),
	}
}

func (e UserBannedEvent) EventName() string {
	return "user.banned"
}

// UserUnbannedEvent - событие разблокировки пользователя
type UserUnbannedEvent struct {
	BaseEvent
}

func NewUserUnbannedEvent(user *User) UserUnbannedEvent {
	return UserUnbannedEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
	}
}

func (e UserUnbannedEvent) EventName() string {
	return "user.unbanned"
}

// UserRoleChangedEvent - событие изменения роли
type UserRoleChangedEvent struct {
	BaseEvent
	OldRole     string
	NewRole     string
	PerformedBy uint64
}

func NewUserRoleChangedEvent(user *User, oldRole, newRole string, performedBy UserID) UserRoleChangedEvent {
	return UserRoleChangedEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
		OldRole:     oldRole,
		NewRole:     newRole,
		PerformedBy: performedBy.Value(),
	}
}

func (e UserRoleChangedEvent) EventName() string {
	return "user.role.changed"
}

// UserLoggedInEvent - событие входа пользователя
type UserLoggedInEvent struct {
	BaseEvent
	LoginTime time.Time
}

func NewUserLoggedInEvent(user *User) UserLoggedInEvent {
	return UserLoggedInEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
		LoginTime: time.Now(),
	}
}

func (e UserLoggedInEvent) EventName() string {
	return "user.logged.in"
}

// UserDeletedEvent - событие удаления пользователя
type UserDeletedEvent struct {
	BaseEvent
	DeletedAt time.Time
}

func NewUserDeletedEvent(user *User) UserDeletedEvent {
	return UserDeletedEvent{
		BaseEvent: BaseEvent{
			aggregateID: user.ID(),
			Timestamp:   time.Now(),
		},
		DeletedAt: *user.deletedAt,
	}
}

func (e UserDeletedEvent) EventName() string {
	return "user.deleted"
}

// UserPasswordResetRequestedEvent - событие запроса сброса пароля
type UserPasswordResetRequestedEvent struct {
	BaseEvent
	ResetToken string
}

func NewPasswordResetRequestedEvent(u *User, resetToken string) UserPasswordResetRequestedEvent {
	return UserPasswordResetRequestedEvent{
		BaseEvent: BaseEvent{
			aggregateID: u.ID(),
			Timestamp:   time.Now(),
		},
		ResetToken: resetToken,
	}
}

func (e UserPasswordResetRequestedEvent) EventName() string {
	return "user.password.reset.requested"
}
