package session

import (
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/session"
	"auth-service/internal/domain/user"
)

// CreateSessionUseCase - сценарий создания новой сессии
type CreateSessionUseCase struct {
	sessionRepo   session.Repository
	userRepo      user.Repository
	sessionConfig SessionConfig
	eventBus      EventBus
}

// SessionConfig - интерфейс конфигурации
type SessionConfig interface {
	DefaultDuration() time.Duration
	MaxDuration() time.Duration
	MaxSessionsPerUser() int
	IdleTimeout() time.Duration
	ExtendOnActivity() bool
}

// EventBus - интерфейс шины событий
type EventBus interface {
	Publish(ctx context.Context, event interface{}) error
}

func NewCreateSessionUseCase(
	sessionRepo session.Repository,
	userRepo user.Repository,
	sessionConfig SessionConfig,
	eventBus EventBus,
) *CreateSessionUseCase {
	return &CreateSessionUseCase{
		sessionRepo:   sessionRepo,
		userRepo:      userRepo,
		sessionConfig: sessionConfig,
		eventBus:      eventBus,
	}
}

// CreateSessionCommand - команда для создания сессии
type CreateSessionCommand struct {
	UserID    uint64
	UserAgent string
	IPAddress string
	Duration  *time.Duration
}

// CreateSessionResult - результат создания сессии
type CreateSessionResult struct {
	SessionID uint64
	UserID    uint64
	ExpiresAt time.Time
}

func (uc *CreateSessionUseCase) Execute(ctx context.Context, cmd CreateSessionCommand) (*CreateSessionResult, error) {
	// Проверяем существование пользователя
	u, err := uc.userRepo.FindByID(ctx, cmd.UserID)
	if err != nil {
		if err == user.ErrUserNotFound {
			return nil, user.ErrUserNotFound
		}
		return nil, fmt.Errorf("finding user: %w", err)
	}

	// Проверяем, активен ли пользователь
	if u.Status() != "active" {
		return nil, fmt.Errorf("user is not active: status=%s", u.Status())
	}

	// Проверяем лимит активных сессий
	activeSessions, err := uc.sessionRepo.FindActiveByUserID(ctx, cmd.UserID)
	if err != nil {
		return nil, fmt.Errorf("finding active sessions: %w", err)
	}

	maxSessions := uc.sessionConfig.MaxSessionsPerUser()
	if len(activeSessions) >= maxSessions {
		return nil, session.ErrMaxSessionsExceeded
	}

	// Определяем длительность сессии
	duration := uc.sessionConfig.DefaultDuration()
	if cmd.Duration != nil {
		if *cmd.Duration > uc.sessionConfig.MaxDuration() {
			duration = uc.sessionConfig.MaxDuration()
		} else if *cmd.Duration > 0 {
			duration = *cmd.Duration
		}
	}

	// Создаем новую сессию
	newSession, err := session.NewSession(
		cmd.UserID,
		cmd.UserAgent,
		cmd.IPAddress,
		duration,
	)
	if err != nil {
		return nil, fmt.Errorf("creating session: %w", err)
	}

	// Сохраняем сессию
	sessionID, err := uc.sessionRepo.Save(ctx, newSession)
	if err != nil {
		return nil, fmt.Errorf("saving session: %w", err)
	}

	// Публикуем события
	for _, event := range newSession.Events() {
		uc.eventBus.Publish(ctx, event)
	}
	newSession.ClearEvents()

	return &CreateSessionResult{
		SessionID: sessionID,
		UserID:    cmd.UserID,
		ExpiresAt: newSession.ExpiresAt(),
	}, nil
}
