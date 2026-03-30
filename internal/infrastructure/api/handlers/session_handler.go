package handlers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	app "auth-service/internal/application/session"
	dom "auth-service/internal/domain/session"
	"auth-service/internal/infrastructure/api/dto"
	"auth-service/internal/infrastructure/auth/middleware"
)

type SessionHandler struct {
	getUserSessionsUC   *app.GetUserSessionsUseCase
	getSessionDetailsUC *app.GetSessionDetailsUseCase
	revokeSessionUC     *app.RevokeSessionUseCase
	extendSessionUC     *app.ExtendSessionUseCase
	logger              *zap.Logger
}

func NewSessionHandler(
	getUserSessionsUC *app.GetUserSessionsUseCase,
	getSessionDetailsUC *app.GetSessionDetailsUseCase,
	revokeSessionUC *app.RevokeSessionUseCase,
	extendSessionUC *app.ExtendSessionUseCase,
	logger *zap.Logger,
) *SessionHandler {
	return &SessionHandler{
		getUserSessionsUC:   getUserSessionsUC,
		getSessionDetailsUC: getSessionDetailsUC,
		revokeSessionUC:     revokeSessionUC,
		extendSessionUC:     extendSessionUC,
		logger:              logger,
	}
}

// GetMySessions - получение моих сессий
// @Summary Получение списка моих сессий
// @Tags Sessions
// @Security BearerAuth
// @Produce json
// @Param only_active query bool false "Только активные"
// @Success 200 {object} dto.SessionListResponse
// @Failure 401 {object} dto.ErrorResponse
// @Router /sessions [get]
func (h *SessionHandler) GetMySessions(c *gin.Context) {
	userID, ok := middleware.GetUserIDFromContext(c.Request.Context())
	if !ok {
		h.logger.Error("user_id not found in context")
		c.JSON(http.StatusUnauthorized, dto.ErrorResponse{
			Error: "unauthorized",
		})
		return
	}

	h.logger.Info("getting user sessions", zap.Uint64("user_id", userID))

	onlyActive := c.Query("only_active") == "true"

	result, err := h.getUserSessionsUC.Execute(c.Request.Context(), app.GetUserSessionsCommand{
		UserID:     userID,
		OnlyActive: onlyActive,
		Limit:      100,
		Offset:     0,
	})
	if err != nil {
		h.logger.Error("failed to get user sessions", zap.Error(err), zap.Uint64("user_id", userID))
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	h.logger.Info("sessions retrieved",
		zap.Uint64("user_id", userID),
		zap.Int("count", len(result.Sessions)))

	response := make([]dto.SessionInfo, len(result.Sessions))
	for i, s := range result.Sessions {
		response[i] = dto.SessionInfo{
			ID:           s.ID,
			UserID:       s.UserID,
			Status:       s.Status,
			UserAgent:    s.UserAgent,
			IPAddress:    s.IPAddress,
			ExpiresAt:    s.ExpiresAt,
			LastActivity: s.LastActivity,
			CreatedAt:    s.CreatedAt,
			IsActive:     s.IsActive,
			ClosedAt:     s.ClosedAt,
			ClosedReason: s.ClosedReason,
		}
	}

	c.JSON(http.StatusOK, dto.SessionListResponse{
		Sessions:    response,
		ActiveCount: result.ActiveCount,
		TotalCount:  result.TotalCount,
	})
}

// GetSessionByID - получение сессии по ID
// @Summary Получение сессии по ID
// @Tags Sessions
// @Security BearerAuth
// @Produce json
// @Param id path int true "ID сессии"
// @Success 200 {object} dto.SessionInfo
// @Failure 401 {object} dto.ErrorResponse
// @Failure 403 {object} dto.ErrorResponse
// @Failure 404 {object} dto.ErrorResponse
// @Router /sessions/{id} [get]
func (h *SessionHandler) GetSessionByID(c *gin.Context) {
	userID, _ := middleware.GetUserIDFromContext(c.Request.Context())
	userRole, _ := middleware.GetUserRoleFromContext(c.Request.Context())

	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error: "invalid session id",
		})
		return
	}

	result, err := h.getSessionDetailsUC.Execute(c.Request.Context(), app.GetSessionDetailsCommand{
		SessionID: id,
		UserID:    userID,
	})
	if err != nil {
		if err == dom.ErrSessionNotFound {
			c.JSON(http.StatusNotFound, dto.ErrorResponse{
				Error: "session not found",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	// Проверяем доступ (админ может видеть любую сессию)
	if result.UserID != userID && userRole != "admin" {
		c.JSON(http.StatusForbidden, dto.ErrorResponse{
			Error: "access denied",
		})
		return
	}

	c.JSON(http.StatusOK, dto.SessionInfo{
		ID:           result.ID,
		UserID:       result.UserID,
		Status:       result.Status,
		UserAgent:    result.UserAgent,
		IPAddress:    result.IPAddress,
		ExpiresAt:    result.ExpiresAt,
		LastActivity: result.LastActivity,
		CreatedAt:    result.CreatedAt,
		IsActive:     result.IsActive,
		ClosedAt:     result.ClosedAt,
		ClosedReason: result.ClosedReason,
	})
}

// RevokeSession - отзыв сессии
// @Summary Отзыв сессии
// @Tags Sessions
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body dto.RevokeSessionRequest true "Данные для отзыва"
// @Success 200 {object} dto.RevokeSessionResponse
// @Failure 400 {object} dto.ErrorResponse
// @Failure 401 {object} dto.ErrorResponse
// @Router /sessions/revoke [post]
func (h *SessionHandler) RevokeSession(c *gin.Context) {
	userID, ok := middleware.GetUserIDFromContext(c.Request.Context())
	if !ok {
		c.JSON(http.StatusUnauthorized, dto.ErrorResponse{
			Error: "unauthorized",
		})
		return
	}

	userRole, _ := middleware.GetUserRoleFromContext(c.Request.Context())

	var req dto.RevokeSessionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid request",
			Details: err.Error(),
		})
		return
	}

	var performedBy uint64
	if userRole == "admin" {
		performedBy = userID
	}

	result, err := h.revokeSessionUC.Execute(c.Request.Context(), app.RevokeSessionCommand{
		SessionID:   req.SessionID,
		UserID:      userID,
		PerformedBy: performedBy,
		RevokeAll:   req.RevokeAll,
		Reason:      "user_requested",
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	c.JSON(http.StatusOK, dto.RevokeSessionResponse{
		Success:      result.Success,
		Message:      result.Message,
		RevokedCount: result.RevokedCount,
	})
}

// ExtendSession - продление сессии
// @Summary Продление сессии
// @Tags Sessions
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body dto.ExtendSessionRequest true "Данные для продления"
// @Success 200 {object} dto.SuccessResponse
// @Failure 400 {object} dto.ErrorResponse
// @Failure 401 {object} dto.ErrorResponse
// @Router /sessions/extend [post]
func (h *SessionHandler) ExtendSession(c *gin.Context) {
	userID, ok := middleware.GetUserIDFromContext(c.Request.Context())
	if !ok {
		c.JSON(http.StatusUnauthorized, dto.ErrorResponse{
			Error: "unauthorized",
		})
		return
	}

	sessionID, _ := middleware.GetSessionIDFromContext(c.Request.Context())

	var req dto.ExtendSessionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid request",
			Details: err.Error(),
		})
		return
	}

	var duration *time.Duration
	if req.Duration > 0 {
		d := time.Duration(req.Duration) * time.Second
		duration = &d
	}

	result, err := h.extendSessionUC.Execute(c.Request.Context(), app.ExtendSessionCommand{
		SessionID: sessionID,
		UserID:    userID,
		Duration:  duration,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	if !result.Success {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error: result.Message,
		})
		return
	}

	c.JSON(http.StatusOK, dto.SuccessResponse{
		Success: true,
		Message: result.Message,
		Data: gin.H{
			"new_expires_at": result.NewExpiresAt,
		},
	})
}
