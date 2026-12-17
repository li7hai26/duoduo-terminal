package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"duoduo-terminal/internal/model"
)

func TestGenerateAndParseToken(t *testing.T) {
	svc := NewService("test-jwt-secret", time.Hour)
	user := &model.User{
		ID:       "user-123",
		Username: "alice",
		Role:     model.RoleAdmin,
	}

	token, err := svc.GenerateToken(user)
	require.NoError(t, err)
	assert.Equal(t, 3, len(strings.Split(token, ".")))

	claims, err := svc.ParseToken(token)
	require.NoError(t, err)
	assert.Equal(t, "user-123", claims.UserID)
	assert.Equal(t, "alice", claims.Username)
	assert.Equal(t, model.RoleAdmin, claims.Role)
	assert.Greater(t, claims.Exp, claims.Iat)
}

func TestParseTokenErrors(t *testing.T) {
	svc := NewService("secret-1", time.Hour)
	otherSvc := NewService("secret-2", time.Hour)

	user := &model.User{ID: "u1", Username: "bob", Role: model.RoleOperator}
	token, err := svc.GenerateToken(user)
	require.NoError(t, err)

	// Wrong secret
	_, err = otherSvc.ParseToken(token)
	assert.ErrorIs(t, err, ErrInvalidToken)

	// Tampered payload
	parts := strings.Split(token, ".")
	tampered := parts[0] + "." + parts[1] + "x." + parts[2]
	_, err = svc.ParseToken(tampered)
	assert.ErrorIs(t, err, ErrInvalidToken)

	// Malformed
	_, err = svc.ParseToken("only.two")
	assert.ErrorIs(t, err, ErrInvalidToken)

	// Expired token
	expiredSvc := NewService("secret-1", -10*time.Second)
	expiredToken, err := expiredSvc.GenerateToken(user)
	require.NoError(t, err)
	_, err = svc.ParseToken(expiredToken)
	assert.ErrorIs(t, err, ErrExpiredToken)
}

func TestHashAndCheckPassword(t *testing.T) {
	hash, err := HashPassword("myS3cretPass!")
	require.NoError(t, err)
	assert.NotEqual(t, "myS3cretPass!", hash)

	assert.True(t, CheckPassword(hash, "myS3cretPass!"))
	assert.False(t, CheckPassword(hash, "wrongPass"))
	assert.False(t, CheckPassword("invalid-hash", "myS3cretPass!"))
}

func TestAuthMiddlewareAndRequireRole(t *testing.T) {
	svc := NewService("middleware-secret", time.Hour)

	adminTok, err := svc.GenerateToken(&model.User{ID: "1", Username: "admin", Role: model.RoleAdmin})
	require.NoError(t, err)
	opTok, err := svc.GenerateToken(&model.User{ID: "2", Username: "op", Role: model.RoleOperator})
	require.NoError(t, err)

	mux := http.NewServeMux()
	mux.Handle("GET /me", svc.AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := ClaimsFromContext(r.Context())
		require.True(t, ok)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"user_id":    UserIDFromContext(r.Context()),
			"username":   UsernameFromContext(r.Context()),
			"role":       RoleFromContext(r.Context()),
			"claims_uid": claims.UserID,
		})
	})))
	mux.Handle("GET /admin-only", svc.AuthMiddleware(RequireRole(model.RoleAdmin)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	}))))

	// 1. Missing token -> 401
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	mux.ServeHTTP(w, req)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), `"error"`)

	// 2. Bearer header -> 200
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	mux.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"username":"admin"`)
	assert.Contains(t, w.Body.String(), `"user_id":"1"`)
	assert.Contains(t, w.Body.String(), `"role":"admin"`)

	// 3. Query param token (for WS/download) -> 200
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/me?token="+opTok, nil)
	mux.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"username":"op"`)

	// 4. RequireRole denies operator -> 403
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/admin-only", nil)
	req.Header.Set("Authorization", "Bearer "+opTok)
	mux.ServeHTTP(w, req)
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Contains(t, w.Body.String(), `"error":"forbidden"`)

	// 5. RequireRole allows admin -> 200
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/admin-only", nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	mux.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)
}
