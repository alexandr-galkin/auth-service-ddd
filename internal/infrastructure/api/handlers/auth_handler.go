package handlers

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	app "auth-service/internal/application/user"
	dom "auth-service/internal/domain/user"
	"auth-service/internal/infrastructure/api/dto"
	"auth-service/internal/infrastructure/auth/middleware"
)

type AuthHandler struct {
	registerUC       *app.RegisterUserUseCase
	loginUC          *app.LoginUserUseCase
	refreshTokenUC   *app.RefreshTokenUseCase
	changePasswordUC *app.ChangePasswordUseCase
	resetPasswordUC  *app.ResetPasswordUseCase
	forgotPasswordUC *app.RequestPasswordResetUseCase
	verifyEmailUC    *app.VerifyEmailUseCase
	logoutUC         *app.LogoutUseCase
}

func NewAuthHandler(
	registerUC *app.RegisterUserUseCase,
	loginUC *app.LoginUserUseCase,
	refreshTokenUC *app.RefreshTokenUseCase,
	changePasswordUC *app.ChangePasswordUseCase,
	resetPasswordUC *app.ResetPasswordUseCase,
	forgotPasswordUC *app.RequestPasswordResetUseCase,
	verifyEmailUC *app.VerifyEmailUseCase,
	logoutUC *app.LogoutUseCase,
) *AuthHandler {
	return &AuthHandler{
		registerUC:       registerUC,
		loginUC:          loginUC,
		refreshTokenUC:   refreshTokenUC,
		changePasswordUC: changePasswordUC,
		resetPasswordUC:  resetPasswordUC,
		forgotPasswordUC: forgotPasswordUC,
		verifyEmailUC:    verifyEmailUC,
		logoutUC:         logoutUC,
	}
}

// Register - регистрация нового пользователя
// @Summary Регистрация пользователя
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.RegisterRequest true "Данные регистрации"
// @Success 201 {object} dto.RegisterResponse
// @Failure 400 {object} dto.ErrorResponse
// @Failure 409 {object} dto.ErrorResponse
// @Router /auth/register [post]
func (h *AuthHandler) Register(c *gin.Context) {
	var req dto.RegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid request",
			Details: err.Error(),
		})
		return
	}

	result, err := h.registerUC.Execute(c.Request.Context(), app.RegisterUserCommand{
		Email:    req.Email,
		Password: req.Password,
		Name:     req.Name,
	})
	if err != nil {
		switch err {
		case dom.ErrUserAlreadyExists:
			c.JSON(http.StatusConflict, dto.ErrorResponse{
				Error: "user already exists",
			})
		default:
			c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
				Error: "internal server error",
			})
		}
		return
	}

	c.JSON(http.StatusCreated, dto.RegisterResponse{
		UserID:    result.UserID,
		Email:     result.Email,
		CreatedAt: result.CreatedAt,
	})
}

// Login - вход в систему
// @Summary Вход пользователя
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.LoginRequest true "Учетные данные"
// @Success 200 {object} dto.LoginResponse
// @Failure 400 {object} dto.ErrorResponse
// @Failure 401 {object} dto.ErrorResponse
// @Router /auth/login [post]
func (h *AuthHandler) Login(c *gin.Context) {
	var req dto.LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid request",
			Details: err.Error(),
		})
		return
	}

	result, err := h.loginUC.Execute(c.Request.Context(), app.LoginUserCommand{
		Email:     req.Email,
		Password:  req.Password,
		UserAgent: c.GetHeader("User-Agent"),
		IPAddress: c.ClientIP(),
	})
	if err != nil {
		if err == dom.ErrInvalidCredentials {
			c.JSON(http.StatusUnauthorized, dto.ErrorResponse{
				Error: "invalid credentials",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	c.JSON(http.StatusOK, dto.LoginResponse{
		AccessToken:  result.AccessToken,
		RefreshToken: result.RefreshToken,
		ExpiresAt:    result.ExpiresAt,
		User: dto.UserInfo{
			ID:          result.UserID,
			Email:       result.Email,
			Name:        result.Name,
			Role:        result.Role,
			Status:      result.Status,
			LastLoginAt: result.LastLoginAt,
			CreatedAt:   result.CreatedAt,
			UpdatedAt:   result.UpdatedAt,
		},
	})
}

// RefreshToken - обновление access токена
// @Summary Обновление токена
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.RefreshTokenRequest true "Refresh token"
// @Success 200 {object} dto.RefreshTokenResponse
// @Failure 400 {object} dto.ErrorResponse
// @Failure 401 {object} dto.ErrorResponse
// @Router /auth/refresh [post]
func (h *AuthHandler) RefreshToken(c *gin.Context) {
	var req dto.RefreshTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid request",
			Details: err.Error(),
		})
		return
	}

	result, err := h.refreshTokenUC.Execute(c.Request.Context(), app.RefreshTokenCommand{
		RefreshToken: req.RefreshToken,
	})
	if err != nil {
		c.JSON(http.StatusUnauthorized, dto.ErrorResponse{
			Error: "invalid refresh token",
		})
		return
	}

	c.JSON(http.StatusOK, dto.RefreshTokenResponse{
		AccessToken:  result.AccessToken,
		RefreshToken: result.RefreshToken,
		ExpiresAt:    result.ExpiresAt,
	})
}

// Logout - выход из системы
// @Summary Выход из системы
// @Tags Auth
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body dto.RevokeSessionRequest false "Данные для выхода"
// @Success 200 {object} dto.SuccessResponse
// @Failure 401 {object} dto.ErrorResponse
// @Router /auth/logout [post]
func (h *AuthHandler) Logout(c *gin.Context) {
	userID, ok := middleware.GetUserIDFromContext(c.Request.Context())
	if !ok {
		c.JSON(http.StatusUnauthorized, dto.ErrorResponse{Error: "unauthorized"})
		return
	}

	sessionID, ok := middleware.GetSessionIDFromContext(c.Request.Context())
	if !ok {
		c.JSON(http.StatusUnauthorized, dto.ErrorResponse{Error: "session not found"})
		return
	}

	// Получаем token ID из контекста
	tokenID, ok := middleware.GetTokenIDFromContext(c.Request.Context())

	expiresAt := time.Now().Add(15 * time.Minute)

	result, err := h.logoutUC.Execute(c.Request.Context(), app.LogoutCommand{
		UserID:    userID,
		SessionID: sessionID,
		TokenID:   tokenID,
		ExpiresAt: expiresAt,
		Reason:    "user_logout",
	})

	if err != nil {
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{Error: "internal server error"})
		return
	}

	if !result.Success {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{Error: result.Message})
		return
	}

	c.JSON(http.StatusOK, dto.SuccessResponse{
		Success: true,
		Message: result.Message,
	})
}

// ChangePassword - изменение пароля
// @Summary Изменение пароля
// @Tags Auth
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body dto.ChangePasswordRequest true "Пароли"
// @Success 200 {object} dto.SuccessResponse
// @Failure 400 {object} dto.ErrorResponse
// @Failure 401 {object} dto.ErrorResponse
// @Router /auth/change-password [post]
func (h *AuthHandler) ChangePassword(c *gin.Context) {
	userID, ok := middleware.GetUserIDFromContext(c.Request.Context())
	if !ok {
		c.JSON(http.StatusUnauthorized, dto.ErrorResponse{
			Error: "unauthorized",
		})
		return
	}

	var req dto.ChangePasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid request",
			Details: err.Error(),
		})
		return
	}

	result, err := h.changePasswordUC.Execute(c.Request.Context(), app.ChangePasswordCommand{
		UserID:      userID,
		OldPassword: req.OldPassword,
		NewPassword: req.NewPassword,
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
		Message: "password changed successfully",
	})
}

// ForgotPassword - запрос сброса пароля
// @Summary Запрос сброса пароля
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.ForgotPasswordRequest true "Email"
// @Success 200 {object} dto.SuccessResponse
// @Failure 400 {object} dto.ErrorResponse
// @Router /auth/forgot-password [post]
func (h *AuthHandler) ForgotPassword(c *gin.Context) {
	var req dto.ForgotPasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid request",
			Details: err.Error(),
		})
		return
	}

	result, err := h.forgotPasswordUC.Execute(c.Request.Context(), app.RequestPasswordResetCommand{
		Email: req.Email,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	c.JSON(http.StatusOK, dto.SuccessResponse{
		Success: result.Success,
		Message: result.Message,
	})
}

// ResetPassword - сброс пароля
// @Summary Сброс пароля
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.ResetPasswordRequest true "Токен и новый пароль"
// @Success 200 {object} dto.SuccessResponse
// @Failure 400 {object} dto.ErrorResponse
// @Router /auth/reset-password [post]
func (h *AuthHandler) ResetPassword(c *gin.Context) {
	var req dto.ResetPasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid request",
			Details: err.Error(),
		})
		return
	}

	result, err := h.resetPasswordUC.Execute(c.Request.Context(), app.ResetPasswordCommand{
		Token:       req.Token,
		NewPassword: req.NewPassword,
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
		Message: "password reset successfully",
	})
}

// VerifyEmail - подтверждение email
// @Summary Подтверждение email
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.VerifyEmailRequest true "Токен подтверждения"
// @Success 200 {object} dto.SuccessResponse
// @Failure 400 {object} dto.ErrorResponse
// @Router /auth/verify-email [post]
func (h *AuthHandler) VerifyEmail(c *gin.Context) {
	var req dto.VerifyEmailRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid request",
			Details: err.Error(),
		})
		return
	}

	// В реальном проекте нужно извлечь user_id из токена
	// Для простоты используем временное решение
	userID, _ := middleware.GetUserIDFromContext(c.Request.Context())

	result, err := h.verifyEmailUC.Execute(c.Request.Context(), app.VerifyEmailCommand{
		UserID:            userID,
		VerificationToken: req.Token,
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
		Message: "email verified successfully",
	})
}
