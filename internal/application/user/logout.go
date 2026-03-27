package user

import (
	"context"
	"fmt"

	"auth-service/internal/domain/session"
)

// LogoutUseCase - сценарий выхода из системы
type LogoutUseCase struct {
	sessionRepo session.Repository
	eventBus    EventBus
}

func NewLogoutUseCase(
	sessionRepo session.Repository,
	eventBus EventBus,
) *LogoutUseCase {
	return &LogoutUseCase{
		sessionRepo: sessionRepo,
		eventBus:    eventBus,
	}
}

// LogoutCommand - команда для выхода
type LogoutCommand struct {
	UserID    uint64
	SessionID uint64
	Reason    string // "user_logout", "session_expired", etc.
}

// LogoutResult - результат выхода
type LogoutResult struct {
	Success bool
	Message string
}

func (uc *LogoutUseCase) Execute(ctx context.Context, cmd LogoutCommand) (*LogoutResult, error) {
	// 1. Находим сессию
	session, err := uc.sessionRepo.FindByID(ctx, cmd.SessionID)
	if err != nil {
		return nil, fmt.Errorf("finding session: %w", err)
	}

	// 2. Проверяем, что сессия принадлежит пользователю
	if session.UserID() != cmd.UserID {
		return &LogoutResult{
			Success: false,
			Message: "session does not belong to user",
		}, nil
	}

	// 3. Закрываем сессию
	if err := session.Close(cmd.Reason); err != nil {
		return nil, fmt.Errorf("closing session: %w", err)
	}

	// 4. Сохраняем изменения
	if err := uc.sessionRepo.Update(ctx, session); err != nil {
		return nil, fmt.Errorf("updating session: %w", err)
	}

	// 5. Публикуем события
	for _, event := range session.Events() {
		if err := uc.eventBus.Publish(ctx, event); err != nil {
			fmt.Printf("failed to publish event %s: %v\n", event.EventName(), err)
		}
	}
	session.ClearEvents()

	return &LogoutResult{
		Success: true,
		Message: "logged out successfully",
	}, nil
}
