package session

import (
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/session"
)

// ValidateSessionUseCase - сценарий валидации сессии
type ValidateSessionUseCase struct {
	sessionRepo   session.Repository
	sessionConfig SessionConfig
}

func NewValidateSessionUseCase(
	sessionRepo session.Repository,
	sessionConfig SessionConfig,
) *ValidateSessionUseCase {
	return &ValidateSessionUseCase{
		sessionRepo:   sessionRepo,
		sessionConfig: sessionConfig,
	}
}

// ValidateSessionCommand - команда для валидации сессии
type ValidateSessionCommand struct {
	SessionID uint64
	UserAgent string
	IPAddress string
	Touch     bool // обновлять ли время последней активности
}

// ValidateSessionResult - результат валидации
type ValidateSessionResult struct {
	Valid        bool
	UserID       uint64
	SessionID    uint64
	ExpiresAt    time.Time
	LastActivity time.Time
	Reason       string
}

func (uc *ValidateSessionUseCase) Execute(ctx context.Context, cmd ValidateSessionCommand) (*ValidateSessionResult, error) {
	// 1. Находим сессию
	sess, err := uc.sessionRepo.FindByID(ctx, cmd.SessionID)
	if err != nil {
		if err == session.ErrSessionNotFound {
			return &ValidateSessionResult{
				Valid:  false,
				Reason: "session not found",
			}, nil
		}
		return nil, fmt.Errorf("finding session: %w", err)
	}

	// 2. Проверяем, активна ли сессия
	if err := sess.ValidateForUse(); err != nil {
		reason := "session invalid"
		if err == session.ErrSessionExpired {
			reason = "session expired"
		} else if err == session.ErrSessionInactive {
			reason = "session inactive"
		}

		return &ValidateSessionResult{
			Valid:  false,
			Reason: reason,
		}, nil
	}

	// 3. Проверяем IP и User-Agent (если требуется)
	if cmd.IPAddress != "" && sess.IPAddress() != cmd.IPAddress {
		return &ValidateSessionResult{
			Valid:  false,
			Reason: "ip address mismatch",
		}, nil
	}

	if cmd.UserAgent != "" && sess.UserAgent() != cmd.UserAgent {
		return &ValidateSessionResult{
			Valid:  false,
			Reason: "user agent mismatch",
		}, nil
	}

	// 4. Обновляем активность (если требуется)
	if cmd.Touch {
		if err := sess.Touch(); err != nil {
			return nil, fmt.Errorf("touching session: %w", err)
		}

		// Если настроено продление при активности
		if uc.sessionConfig.ExtendOnActivity() {
			if err := sess.Extend(uc.sessionConfig.IdleTimeout()); err != nil {
				// Логируем, но не блокируем
				fmt.Printf("failed to extend session: %v\n", err)
			}
		}

		// Сохраняем изменения
		if err := uc.sessionRepo.Update(ctx, sess); err != nil {
			return nil, fmt.Errorf("updating session: %w", err)
		}
	}

	return &ValidateSessionResult{
		Valid:        true,
		UserID:       sess.UserID(),
		SessionID:    sess.ID(),
		ExpiresAt:    sess.ExpiresAt(),
		LastActivity: sess.LastActivity(),
		Reason:       "valid",
	}, nil
}
