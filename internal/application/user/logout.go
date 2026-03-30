package user

import (
	"auth-service/internal/infrastructure/persistence/redis"
	"auth-service/internal/shared"
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/session"

	"go.uber.org/zap"
)

// LogoutUseCase - сценарий выхода из системы
type LogoutUseCase struct {
	sessionRepo    session.Repository
	tokenBlacklist *redis.TokenBlacklist
	eventBus       shared.EventBus
	logger         *zap.Logger
}

func NewLogoutUseCase(
	sessionRepo session.Repository,
	tokenBlacklist *redis.TokenBlacklist,
	eventBus shared.EventBus,
	logger *zap.Logger,
) *LogoutUseCase {
	return &LogoutUseCase{
		sessionRepo:    sessionRepo,
		tokenBlacklist: tokenBlacklist,
		eventBus:       eventBus,
		logger:         logger,
	}
}

// LogoutCommand - команда для выхода
type LogoutCommand struct {
	UserID    uint64
	SessionID uint64
	TokenID   string
	ExpiresAt time.Time
	Reason    string
}

// LogoutResult - результат выхода
type LogoutResult struct {
	Success bool
	Message string
}

func (uc *LogoutUseCase) Execute(ctx context.Context, cmd LogoutCommand) (*LogoutResult, error) {
	uc.logger.Info("processing logout",
		zap.Uint64("user_id", cmd.UserID),
		zap.Uint64("session_id", cmd.SessionID),
		zap.String("token_id", cmd.TokenID))

	// 1. Добавляем токен в blacklist
	if uc.tokenBlacklist != nil && cmd.TokenID != "" {
		if err := uc.tokenBlacklist.AddToken(ctx, cmd.TokenID, cmd.ExpiresAt); err != nil {
			uc.logger.Warn("failed to blacklist token", zap.Error(err))
		} else {
			uc.logger.Info("token added to blacklist", zap.String("token_id", cmd.TokenID))
		}
	}

	// 2. Находим и закрываем сессию
	sess, err := uc.sessionRepo.FindByID(ctx, cmd.SessionID)
	if err != nil {
		if err == session.ErrSessionNotFound {
			uc.logger.Info("session not found, but token blacklisted")
			return &LogoutResult{
				Success: true,
				Message: "logged out successfully",
			}, nil
		}
		uc.logger.Error("failed to find session", zap.Error(err))
		return nil, fmt.Errorf("finding session: %w", err)
	}

	if sess.UserID() != cmd.UserID {
		uc.logger.Warn("session does not belong to user",
			zap.Uint64("session_user_id", sess.UserID()),
			zap.Uint64("request_user_id", cmd.UserID))
		return &LogoutResult{
			Success: false,
			Message: "session does not belong to user",
		}, nil
	}

	if sess.ClosedAt() == nil {
		reason := cmd.Reason
		if reason == "" {
			reason = "user_logout"
		}

		if err := sess.Close(reason); err != nil {
			uc.logger.Error("failed to close session", zap.Error(err))
			return nil, fmt.Errorf("closing session: %w", err)
		}

		if err := uc.sessionRepo.Update(ctx, sess); err != nil {
			uc.logger.Error("failed to update session", zap.Error(err))
			return nil, fmt.Errorf("updating session: %w", err)
		}
	}

	// Публикуем события
	for _, event := range sess.Events() {
		uc.eventBus.Publish(ctx, event)
	}
	sess.ClearEvents()

	uc.logger.Info("logout completed successfully",
		zap.Uint64("user_id", cmd.UserID),
		zap.Uint64("session_id", cmd.SessionID))

	return &LogoutResult{
		Success: true,
		Message: "logged out successfully",
	}, nil
}
