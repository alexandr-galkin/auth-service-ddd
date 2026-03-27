package session

import (
	"context"
	"fmt"
	"time"

	"auth-service/internal/domain/session"
)

// GetUserSessionsUseCase - сценарий получения сессий пользователя
type GetUserSessionsUseCase struct {
	sessionRepo session.Repository
}

func NewGetUserSessionsUseCase(sessionRepo session.Repository) *GetUserSessionsUseCase {
	return &GetUserSessionsUseCase{
		sessionRepo: sessionRepo,
	}
}

// GetUserSessionsCommand - команда для получения сессий
type GetUserSessionsCommand struct {
	UserID     uint64
	OnlyActive bool
	Limit      int
	Offset     int
}

// SessionInfo - информация о сессии для ответа
type SessionInfo struct {
	ID           uint64     `json:"id"`
	UserID       uint64     `json:"userId"`
	Status       string     `json:"status"`
	UserAgent    string     `json:"userAgent"`
	IPAddress    string     `json:"ipAddress"`
	ExpiresAt    time.Time  `json:"expiresAt"`
	LastActivity time.Time  `json:"lastActivity"`
	CreatedAt    time.Time  `json:"createdAt"`
	ClosedAt     *time.Time `json:"closedAt,omitempty"`
	ClosedReason string     `json:"closedReason,omitempty"`
	IsActive     bool       `json:"isActive"`
}

// GetUserSessionsResult - результат получения сессий
type GetUserSessionsResult struct {
	Sessions    []SessionInfo `json:"sessions"`
	TotalCount  int64         `json:"totalCount"`
	ActiveCount int           `json:"activeCount"`
}

func (uc *GetUserSessionsUseCase) Execute(ctx context.Context, cmd GetUserSessionsCommand) (*GetUserSessionsResult, error) {
	var sessions []*session.Session
	var err error

	if cmd.OnlyActive {
		sessions, err = uc.sessionRepo.FindActiveByUserID(ctx, cmd.UserID)
	} else {
		sessions, err = uc.sessionRepo.FindByUserID(ctx, cmd.UserID)
	}

	if err != nil {
		return nil, fmt.Errorf("finding sessions: %w", err)
	}

	// Применяем пагинацию в памяти (в реальном проекте лучше в БД)
	total := len(sessions)
	start := cmd.Offset
	end := cmd.Offset + cmd.Limit

	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	if cmd.Limit == 0 {
		end = total
	}

	paginatedSessions := sessions[start:end]

	// Формируем результат
	result := &GetUserSessionsResult{
		Sessions:    make([]SessionInfo, 0, len(paginatedSessions)),
		TotalCount:  int64(total),
		ActiveCount: 0,
	}

	for _, sess := range paginatedSessions {
		info := SessionInfo{
			ID:           sess.ID(),
			UserID:       sess.UserID(),
			Status:       sess.Status(),
			UserAgent:    sess.UserAgent(),
			IPAddress:    sess.IPAddress(),
			ExpiresAt:    sess.ExpiresAt(),
			LastActivity: sess.LastActivity(),
			CreatedAt:    sess.CreatedAt(),
			ClosedAt:     sess.ClosedAt(),
			ClosedReason: sess.ClosedReason(),
			IsActive:     sess.IsActive(),
		}

		if sess.IsActive() {
			result.ActiveCount++
		}

		result.Sessions = append(result.Sessions, info)
	}

	return result, nil
}

// GetSessionDetailsUseCase - сценарий получения деталей сессии
type GetSessionDetailsUseCase struct {
	sessionRepo session.Repository
}

func NewGetSessionDetailsUseCase(sessionRepo session.Repository) *GetSessionDetailsUseCase {
	return &GetSessionDetailsUseCase{
		sessionRepo: sessionRepo,
	}
}

// GetSessionDetailsCommand - команда для получения деталей сессии
type GetSessionDetailsCommand struct {
	SessionID uint64
	UserID    uint64 // для проверки прав
}

func (uc *GetSessionDetailsUseCase) Execute(ctx context.Context, cmd GetSessionDetailsCommand) (*SessionInfo, error) {
	// 1. Находим сессию
	sess, err := uc.sessionRepo.FindByID(ctx, cmd.SessionID)
	if err != nil {
		if err == session.ErrSessionNotFound {
			return nil, session.ErrSessionNotFound
		}
		return nil, fmt.Errorf("finding session: %w", err)
	}

	// 2. Проверяем права (пользователь может видеть только свои сессии)
	if sess.UserID() != cmd.UserID {
		return nil, fmt.Errorf("access denied: session belongs to another user")
	}

	// 3. Формируем результат
	return &SessionInfo{
		ID:           sess.ID(),
		UserID:       sess.UserID(),
		Status:       sess.Status(),
		UserAgent:    sess.UserAgent(),
		IPAddress:    sess.IPAddress(),
		ExpiresAt:    sess.ExpiresAt(),
		LastActivity: sess.LastActivity(),
		CreatedAt:    sess.CreatedAt(),
		ClosedAt:     sess.ClosedAt(),
		ClosedReason: sess.ClosedReason(),
		IsActive:     sess.IsActive(),
	}, nil
}
