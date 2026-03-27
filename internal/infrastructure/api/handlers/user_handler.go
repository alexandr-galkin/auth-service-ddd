package handlers

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"auth-service/internal/application/user"
	"auth-service/internal/domain/user"
	"auth-service/internal/infrastructure/api/dto"
	"auth-service/internal/infrastructure/auth/middleware"
)

type UserHandler struct {
	getUserUC    *user.GetUserUseCase
	updateUserUC *user.UpdateUserUseCase
	getUsersUC   *user.GetUsersUseCase
}

func NewUserHandler(
	getUserUC *user.GetUserUseCase,
	updateUserUC *user.UpdateUserUseCase,
	getUsersUC *user.GetUsersUseCase,
) *UserHandler {
	return &UserHandler{
		getUserUC:    getUserUC,
		updateUserUC: updateUserUC,
		getUsersUC:   getUsersUC,
	}
}

// GetCurrentUser - получение текущего пользователя
// @Summary Получение текущего пользователя
// @Tags Users
// @Security BearerAuth
// @Produce json
// @Success 200 {object} dto.UserInfo
// @Failure 401 {object} dto.ErrorResponse
// @Router /users/me [get]
func (h *UserHandler) GetCurrentUser(c *gin.Context) {
	userID, ok := middleware.GetUserIDFromContext(c.Request.Context())
	if !ok {
		c.JSON(http.StatusUnauthorized, dto.ErrorResponse{
			Error: "unauthorized",
		})
		return
	}

	result, err := h.getUserUC.Execute(c.Request.Context(), user.GetUserCommand{
		UserID: userID,
	})
	if err != nil {
		if err == user.ErrUserNotFound {
			c.JSON(http.StatusNotFound, dto.ErrorResponse{
				Error: "user not found",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	c.JSON(http.StatusOK, dto.UserInfo{
		ID:          result.ID,
		Email:       result.Email,
		Name:        result.Name,
		Role:        result.Role,
		Status:      result.Status,
		LastLoginAt: result.LastLoginAt,
		CreatedAt:   result.CreatedAt,
		UpdatedAt:   result.UpdatedAt,
	})
}

// GetUserByID - получение пользователя по ID
// @Summary Получение пользователя по ID
// @Tags Users
// @Security BearerAuth
// @Produce json
// @Param id path int true "ID пользователя"
// @Success 200 {object} dto.UserInfo
// @Failure 401 {object} dto.ErrorResponse
// @Failure 403 {object} dto.ErrorResponse
// @Failure 404 {object} dto.ErrorResponse
// @Router /users/{id} [get]
func (h *UserHandler) GetUserByID(c *gin.Context) {
	// Проверяем права (админ или свой профиль)
	currentUserID, _ := middleware.GetUserIDFromContext(c.Request.Context())
	currentRole, _ := middleware.GetUserRoleFromContext(c.Request.Context())

	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error: "invalid user id",
		})
		return
	}

	// Проверяем доступ
	if currentUserID != id && currentRole != "admin" {
		c.JSON(http.StatusForbidden, dto.ErrorResponse{
			Error: "access denied",
		})
		return
	}

	result, err := h.getUserUC.Execute(c.Request.Context(), user.GetUserCommand{
		UserID: id,
	})
	if err != nil {
		if err == user.ErrUserNotFound {
			c.JSON(http.StatusNotFound, dto.ErrorResponse{
				Error: "user not found",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	c.JSON(http.StatusOK, dto.UserInfo{
		ID:          result.ID,
		Email:       result.Email,
		Name:        result.Name,
		Role:        result.Role,
		Status:      result.Status,
		LastLoginAt: result.LastLoginAt,
		CreatedAt:   result.CreatedAt,
		UpdatedAt:   result.UpdatedAt,
	})
}

// UpdateCurrentUser - обновление текущего пользователя
// @Summary Обновление текущего пользователя
// @Tags Users
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body dto.UpdateUserRequest true "Данные для обновления"
// @Success 200 {object} dto.UserInfo
// @Failure 400 {object} dto.ErrorResponse
// @Failure 401 {object} dto.ErrorResponse
// @Router /users/me [put]
func (h *UserHandler) UpdateCurrentUser(c *gin.Context) {
	userID, ok := middleware.GetUserIDFromContext(c.Request.Context())
	if !ok {
		c.JSON(http.StatusUnauthorized, dto.ErrorResponse{
			Error: "unauthorized",
		})
		return
	}

	var req dto.UpdateUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid request",
			Details: err.Error(),
		})
		return
	}

	cmd := user.UpdateUserCommand{
		UserID:      userID,
		PerformedBy: userID,
	}
	if req.Name != "" {
		cmd.Name = &req.Name
	}
	if req.Email != "" {
		cmd.Email = &req.Email
	}

	result, err := h.updateUserUC.Execute(c.Request.Context(), cmd)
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

	c.JSON(http.StatusOK, result.User)
}

// GetUsers - получение списка пользователей (только для админов)
// @Summary Получение списка пользователей
// @Tags Users
// @Security BearerAuth
// @Produce json
// @Param limit query int false "Лимит" default(20)
// @Param offset query int false "Смещение" default(0)
// @Param status query string false "Фильтр по статусу"
// @Param role query string false "Фильтр по роли"
// @Success 200 {object} dto.UserListResponse
// @Failure 401 {object} dto.ErrorResponse
// @Failure 403 {object} dto.ErrorResponse
// @Router /users [get]
func (h *UserHandler) GetUsers(c *gin.Context) {
	// Проверяем права (только админ)
	currentRole, _ := middleware.GetUserRoleFromContext(c.Request.Context())
	if currentRole != "admin" {
		c.JSON(http.StatusForbidden, dto.ErrorResponse{
			Error: "admin access required",
		})
		return
	}

	var pagination dto.PaginationRequest
	if err := c.ShouldBindQuery(&pagination); err != nil {
		c.JSON(http.StatusBadRequest, dto.ErrorResponse{
			Error:   "invalid pagination",
			Details: err.Error(),
		})
		return
	}

	// Здесь можно добавить фильтрацию по статусу и роли
	users, err := h.getUsersUC.Execute(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, dto.ErrorResponse{
			Error: "internal server error",
		})
		return
	}

	// Пагинация в памяти (в реальном проекте пагинация в БД)
	total := len(users)
	start := pagination.Offset
	end := pagination.Offset + pagination.GetLimit()

	if start > total {
		start = total
	}
	if end > total {
		end = total
	}

	paginatedUsers := users[start:end]

	response := make([]dto.UserInfo, len(paginatedUsers))
	for i, u := range paginatedUsers {
		response[i] = dto.UserInfo{
			ID:          u.ID,
			Email:       u.Email,
			Name:        u.Name,
			Role:        u.Role,
			Status:      u.Status,
			LastLoginAt: u.LastLoginAt,
			CreatedAt:   u.CreatedAt,
			UpdatedAt:   u.UpdatedAt,
		}
	}

	c.JSON(http.StatusOK, dto.UserListResponse{
		Users: response,
		Total: int64(total),
	})
}
