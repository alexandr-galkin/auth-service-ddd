package user

import (
	"auth-service/internal/shared"
	"context"
	"fmt"

	"auth-service/internal/domain/session"

	"go.uber.org/zap"
)

// LogoutUseCase - сценарий выхода из системы
type LogoutUseCase struct {
	sessionRepo session.Repository
	eventBus    shared.EventBus
	logger      *zap.Logger
}

func NewLogoutUseCase(
	sessionRepo session.Repository,
	eventBus shared.EventBus,
	logger *zap.Logger,
) *LogoutUseCase {
	return &LogoutUseCase{
		sessionRepo: sessionRepo,
		eventBus:    eventBus,
		logger:      logger,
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
	uc.logger.Info("processing logout",
		zap.Uint64("user_id", cmd.UserID),
		zap.Uint64("session_id", cmd.SessionID))

	// Находим сессию
	sess, err := uc.sessionRepo.FindByID(ctx, cmd.SessionID)
	if err != nil {
		uc.logger.Error("failed to find session",
			zap.Error(err),
			zap.Uint64("session_id", cmd.SessionID))
		if err == session.ErrSessionNotFound {
			return &LogoutResult{
				Success: false,
				Message: "session not found",
			}, nil
		}
		return nil, fmt.Errorf("finding session: %w", err)
	}

	uc.logger.Info("session found",
		zap.Uint64("session_id", sess.ID()),
		zap.Uint64("user_id", sess.UserID()),
		zap.String("status", sess.Status()))

	// Проверяем, что сессия принадлежит пользователю
	if sess.UserID() != cmd.UserID {
		uc.logger.Warn("session does not belong to user",
			zap.Uint64("session_user_id", sess.UserID()),
			zap.Uint64("request_user_id", cmd.UserID))
		return &LogoutResult{
			Success: false,
			Message: "session does not belong to user",
		}, nil
	}

	// Проверяем, не закрыта ли уже сессия
	if sess.ClosedAt() != nil {
		uc.logger.Warn("session already closed",
			zap.Uint64("session_id", cmd.SessionID))
		return &LogoutResult{
			Success: false,
			Message: "session already closed",
		}, nil
	}

	// Закрываем сессию
	reason := cmd.Reason
	if reason == "" {
		reason = "user_logout"
	}

	if err := sess.Close(reason); err != nil {
		uc.logger.Error("failed to close session", zap.Error(err))
		return nil, fmt.Errorf("closing session: %w", err)
	}

	// Сохраняем изменения
	if err := uc.sessionRepo.Update(ctx, sess); err != nil {
		uc.logger.Error("failed to update session", zap.Error(err))
		return nil, fmt.Errorf("updating session: %w", err)
	}

	uc.logger.Info("session closed successfully",
		zap.Uint64("session_id", cmd.SessionID))

	// Публикуем события
	for _, event := range sess.Events() {
		if err := uc.eventBus.Publish(ctx, event); err != nil {
			uc.logger.Error("failed to publish event",
				zap.Error(err),
				zap.String("event", event.EventName()))
		}
	}
	sess.ClearEvents()

	return &LogoutResult{
		Success: true,
		Message: "logged out successfully",
	}, nil
}
