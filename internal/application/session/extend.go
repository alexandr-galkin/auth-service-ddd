package session

import (
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/session"
)

// ExtendSessionUseCase - сценарий продления сессии
type ExtendSessionUseCase struct {
	sessionRepo   session.Repository
	sessionConfig SessionConfig
	eventBus      EventBus
}

func NewExtendSessionUseCase(
	sessionRepo session.Repository,
	sessionConfig SessionConfig,
	eventBus EventBus,
) *ExtendSessionUseCase {
	return &ExtendSessionUseCase{
		sessionRepo:   sessionRepo,
		sessionConfig: sessionConfig,
		eventBus:      eventBus,
	}
}

// ExtendSessionCommand - команда для продления сессии
type ExtendSessionCommand struct {
	SessionID uint64
	UserID    uint64
	Duration  *time.Duration // опционально
}

// ExtendSessionResult - результат продления
type ExtendSessionResult struct {
	Success      bool
	Message      string
	NewExpiresAt time.Time
}

func (uc *ExtendSessionUseCase) Execute(ctx context.Context, cmd ExtendSessionCommand) (*ExtendSessionResult, error) {
	// 1. Находим сессию
	sess, err := uc.sessionRepo.FindByID(ctx, cmd.SessionID)
	if err != nil {
		if err == session.ErrSessionNotFound {
			return &ExtendSessionResult{
				Success: false,
				Message: "session not found",
			}, nil
		}
		return nil, fmt.Errorf("finding session: %w", err)
	}

	// 2. Проверяем, принадлежит ли сессия пользователю
	if sess.UserID() != cmd.UserID {
		return &ExtendSessionResult{
			Success: false,
			Message: "session does not belong to user",
		}, nil
	}

	// 3. Проверяем, активна ли сессия
	if !sess.IsActive() {
		return &ExtendSessionResult{
			Success: false,
			Message: "session is not active",
		}, nil
	}

	// 4. Определяем длительность продления
	duration := uc.sessionConfig.DefaultDuration()
	if cmd.Duration != nil {
		if *cmd.Duration > uc.sessionConfig.MaxDuration() {
			duration = uc.sessionConfig.MaxDuration()
		} else if *cmd.Duration > 0 {
			duration = *cmd.Duration
		}
	}

	// 5. Продлеваем сессию (доменная логика)
	if err := sess.Extend(duration); err != nil {
		return &ExtendSessionResult{
			Success: false,
			Message: err.Error(),
		}, nil
	}

	// 6. Сохраняем изменения
	if err := uc.sessionRepo.Update(ctx, sess); err != nil {
		return nil, fmt.Errorf("updating session: %w", err)
	}

	// 7. Публикуем события
	for _, event := range sess.Events() {
		if err := uc.eventBus.Publish(ctx, event); err != nil {
			fmt.Printf("failed to publish event %s: %v\n", event.EventName(), err)
		}
	}
	sess.ClearEvents()

	return &ExtendSessionResult{
		Success:      true,
		Message:      "session extended successfully",
		NewExpiresAt: sess.ExpiresAt(),
	}, nil
}
