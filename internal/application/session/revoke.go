package session

import (
	"context"
	"fmt"

	"auth-service/internal/domain/session"
	"auth-service/internal/domain/user"
)

// RevokeSessionUseCase - сценарий отзыва сессии
type RevokeSessionUseCase struct {
	sessionRepo session.Repository
	userRepo    user.Repository
	eventBus    EventBus
}

func NewRevokeSessionUseCase(
	sessionRepo session.Repository,
	userRepo user.Repository,
	eventBus EventBus,
) *RevokeSessionUseCase {
	return &RevokeSessionUseCase{
		sessionRepo: sessionRepo,
		userRepo:    userRepo,
		eventBus:    eventBus,
	}
}

// RevokeSessionCommand - команда для отзыва сессии
type RevokeSessionCommand struct {
	SessionID   uint64
	UserID      uint64 // ID пользователя, выполняющего операцию
	PerformedBy uint64 // ID администратора (если отзывает другой пользователь)
	Reason      string // причина отзыва
	RevokeAll   bool   // отозвать все сессии пользователя
}

// RevokeSessionResult - результат отзыва сессии
type RevokeSessionResult struct {
	Success      bool
	Message      string
	RevokedCount int // количество отозванных сессий
}

func (uc *RevokeSessionUseCase) Execute(ctx context.Context, cmd RevokeSessionCommand) (*RevokeSessionResult, error) {
	// 1. Если нужно отозвать все сессии
	if cmd.RevokeAll {
		return uc.revokeAllSessions(ctx, cmd)
	}

	// 2. Отзываем конкретную сессию
	return uc.revokeSingleSession(ctx, cmd)
}

// revokeSingleSession - отзыв одной сессии
func (uc *RevokeSessionUseCase) revokeSingleSession(ctx context.Context, cmd RevokeSessionCommand) (*RevokeSessionResult, error) {
	// 1. Находим сессию
	sess, err := uc.sessionRepo.FindByID(ctx, cmd.SessionID)
	if err != nil {
		if err == session.ErrSessionNotFound {
			return &RevokeSessionResult{
				Success: false,
				Message: "session not found",
			}, nil
		}
		return nil, fmt.Errorf("finding session: %w", err)
	}

	// 2. Проверяем права на отзыв
	if err := uc.checkRevokePermission(ctx, sess, cmd); err != nil {
		return &RevokeSessionResult{
			Success: false,
			Message: err.Error(),
		}, nil
	}

	// 3. Проверяем, не закрыта ли уже сессия
	if sess.ClosedAt() != nil {
		return &RevokeSessionResult{
			Success: false,
			Message: "session already closed",
		}, nil
	}

	// 4. Отзываем сессию (доменная логика)
	reason := cmd.Reason
	if reason == "" {
		reason = "revoked_by_user"
	}

	if err := sess.Revoke(reason); err != nil {
		return nil, fmt.Errorf("revoking session: %w", err)
	}

	// 5. Сохраняем изменения
	if err := uc.sessionRepo.Update(ctx, sess); err != nil {
		return nil, fmt.Errorf("updating session: %w", err)
	}

	// 6. Публикуем события
	for _, event := range sess.Events() {
		if err := uc.eventBus.Publish(ctx, event); err != nil {
			fmt.Printf("failed to publish event %s: %v\n", event.EventName(), err)
		}
	}
	sess.ClearEvents()

	return &RevokeSessionResult{
		Success:      true,
		Message:      "session revoked successfully",
		RevokedCount: 1,
	}, nil
}

// revokeAllSessions - отзыв всех сессий пользователя
func (uc *RevokeSessionUseCase) revokeAllSessions(ctx context.Context, cmd RevokeSessionCommand) (*RevokeSessionResult, error) {
	// Проверяем, существует ли пользователь
	_, err := uc.userRepo.FindByID(ctx, cmd.UserID)
	if err != nil {
		if err == user.ErrUserNotFound {
			return &RevokeSessionResult{
				Success: false,
				Message: "user not found",
			}, nil
		}
		return nil, fmt.Errorf("finding user: %w", err)
	}

	// Находим все активные сессии
	sessions, err := uc.sessionRepo.FindActiveByUserID(ctx, cmd.UserID)
	if err != nil {
		return nil, fmt.Errorf("finding active sessions: %w", err)
	}

	if len(sessions) == 0 {
		return &RevokeSessionResult{
			Success:      true,
			Message:      "no active sessions found",
			RevokedCount: 0,
		}, nil
	}

	// Отзываем каждую сессию
	revokedCount := 0
	reason := cmd.Reason
	if reason == "" {
		reason = "all_sessions_revoked"
	}

	for _, sess := range sessions {
		if sess.ClosedAt() == nil {
			if err := sess.Revoke(reason); err != nil {
				continue
			}
			if err := uc.sessionRepo.Update(ctx, sess); err != nil {
				continue
			}
			revokedCount++
		}
	}

	return &RevokeSessionResult{
		Success:      true,
		Message:      fmt.Sprintf("%d sessions revoked", revokedCount),
		RevokedCount: revokedCount,
	}, nil
}

// checkRevokePermission - проверка прав на отзыв сессии
func (uc *RevokeSessionUseCase) checkRevokePermission(ctx context.Context, sess *session.Session, cmd RevokeSessionCommand) error {
	// Пользователь может отозвать только свою сессию
	if cmd.PerformedBy == 0 {
		// Если PerformedBy не указан, считаем, что отзывает владелец
		if sess.UserID() != cmd.UserID {
			return fmt.Errorf("cannot revoke another user's session")
		}
		return nil
	}

	// Если указан PerformedBy, проверяем права
	if cmd.PerformedBy == sess.UserID() {
		// Владелец сессии
		return nil
	}

	// Проверяем, является ли выполняющий операцию администратором
	performer, err := uc.userRepo.FindByID(ctx, cmd.PerformedBy)
	if err != nil {
		return fmt.Errorf("finding performer: %w", err)
	}

	if performer.Role() != "admin" {
		return fmt.Errorf("only admin can revoke another user's session")
	}

	return nil
}

// checkRevokeAllPermission - проверка прав на отзыв всех сессий
func (uc *RevokeSessionUseCase) checkRevokeAllPermission(ctx context.Context, user *user.User, cmd RevokeSessionCommand) error {
	// Пользователь может отозвать только свои сессии
	if cmd.PerformedBy == 0 || cmd.PerformedBy == cmd.UserID {
		return nil
	}

	// Администратор может отозвать сессии любого пользователя
	performer, err := uc.userRepo.FindByID(ctx, cmd.PerformedBy)
	if err != nil {
		return fmt.Errorf("finding performer: %w", err)
	}

	if performer.Role() != "admin" {
		return fmt.Errorf("only admin can revoke another user's sessions")
	}

	return nil
}
