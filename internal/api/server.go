// Package api provides the HTTP API server implementation for the CLI Proxy API.
// It includes the main server struct, routing setup, middleware for CORS and authentication,
// and integration with various AI API handlers (OpenAI, Claude, Gemini).
// The server supports hot-reloading of clients and configuration.
package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/access"
	managementHandlers "github.com/router-for-me/CLIProxyAPI/v7/internal/api/handlers/management"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/api/middleware"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/api/modules"
	ampmodule "github.com/router-for-me/CLIProxyAPI/v7/internal/api/modules/amp"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/cache"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/home"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/managementasset"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/pluginhost"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/redisqueue"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/util"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v7/sdk/access"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/api/handlers"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/api/handlers/claude"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/api/handlers/gemini"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/api/handlers/openai"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v7/sdk/auth"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/http2"
	"gopkg.in/yaml.v3"
)

const oauthCallbackSuccessHTML = `<html><head><meta charset="utf-8"><title>Authentication successful</title><script>setTimeout(function(){window.close();},5000);</script></head><body><h1>Authentication successful!</h1><p>You can close this window.</p><p>This window will close automatically in 5 seconds.</p></body></html>`

const managementAuthFilesMaxPageSize = 500

type serverOptionConfig struct {
	extraMiddleware      []gin.HandlerFunc
	engineConfigurator   func(*gin.Engine)
	routerConfigurator   func(*gin.Engine, *handlers.BaseAPIHandler, *config.Config)
	requestLoggerFactory func(*config.Config, string) logging.RequestLogger
	localPassword        string
	keepAliveEnabled     bool
	keepAliveTimeout     time.Duration
	keepAliveOnTimeout   func()
	postAuthHook         auth.PostAuthHook
	postAuthPersistHook  auth.PostAuthHook
	pluginHost           *pluginhost.Host
}

// ServerOption customises HTTP server construction.
type ServerOption func(*serverOptionConfig)

func defaultRequestLoggerFactory(cfg *config.Config, configPath string) logging.RequestLogger {
	configDir := filepath.Dir(configPath)
	logsDir := logging.ResolveLogDirectory(cfg)
	logger := logging.NewFileRequestLogger(cfg.RequestLog, logsDir, configDir, cfg.ErrorLogsMaxFiles)
	logger.SetHomeEnabled(cfg != nil && cfg.Home.Enabled)
	return logger
}

func effectiveSDKConfig(cfg *config.Config) *config.SDKConfig {
	if cfg == nil {
		return nil
	}
	sdkCfg := cfg.SDKConfig
	if cfg.CommercialMode {
		sdkCfg.RequestLog = false
	}
	return &sdkCfg
}

// WithMiddleware appends additional Gin middleware during server construction.
func WithMiddleware(mw ...gin.HandlerFunc) ServerOption {
	return func(cfg *serverOptionConfig) {
		cfg.extraMiddleware = append(cfg.extraMiddleware, mw...)
	}
}

// WithEngineConfigurator allows callers to mutate the Gin engine prior to middleware setup.
func WithEngineConfigurator(fn func(*gin.Engine)) ServerOption {
	return func(cfg *serverOptionConfig) {
		cfg.engineConfigurator = fn
	}
}

// WithRouterConfigurator appends a callback after default routes are registered.
func WithRouterConfigurator(fn func(*gin.Engine, *handlers.BaseAPIHandler, *config.Config)) ServerOption {
	return func(cfg *serverOptionConfig) {
		cfg.routerConfigurator = fn
	}
}

// WithLocalManagementPassword stores a runtime-only management password accepted for localhost requests.
func WithLocalManagementPassword(password string) ServerOption {
	return func(cfg *serverOptionConfig) {
		cfg.localPassword = password
	}
}

// WithKeepAliveEndpoint enables a keep-alive endpoint with the provided timeout and callback.
func WithKeepAliveEndpoint(timeout time.Duration, onTimeout func()) ServerOption {
	return func(cfg *serverOptionConfig) {
		if timeout <= 0 || onTimeout == nil {
			return
		}
		cfg.keepAliveEnabled = true
		cfg.keepAliveTimeout = timeout
		cfg.keepAliveOnTimeout = onTimeout
	}
}

// WithRequestLoggerFactory customises request logger creation.
func WithRequestLoggerFactory(factory func(*config.Config, string) logging.RequestLogger) ServerOption {
	return func(cfg *serverOptionConfig) {
		cfg.requestLoggerFactory = factory
	}
}

// WithPostAuthHook registers a hook to be called after auth record creation.
func WithPostAuthHook(hook auth.PostAuthHook) ServerOption {
	return func(cfg *serverOptionConfig) {
		cfg.postAuthHook = hook
	}
}

// WithPostAuthPersistHook registers a hook to be called after auth persistence.
func WithPostAuthPersistHook(hook auth.PostAuthHook) ServerOption {
	return func(cfg *serverOptionConfig) {
		cfg.postAuthPersistHook = hook
	}
}

// WithPluginHost registers dynamic plugin HTTP adapters with the server.
func WithPluginHost(host *pluginhost.Host) ServerOption {
	return func(cfg *serverOptionConfig) {
		cfg.pluginHost = host
	}
}

// Server represents the main API server.
// It encapsulates the Gin engine, HTTP server, handlers, and configuration.
type Server struct {
	// engine is the Gin web framework engine instance.
	engine *gin.Engine

	// server is the underlying HTTP server.
	server *http.Server

	// muxBaseListener is the shared TCP listener used to serve both HTTP and Redis protocol traffic.
	muxBaseListener net.Listener

	// muxHTTPListener receives HTTP connections selected by the multiplexer.
	muxHTTPListener *muxListener

	// handlers contains the API handlers for processing requests.
	handlers *handlers.BaseAPIHandler

	// cfg holds the current server configuration.
	cfg *config.Config

	// oldConfigYaml stores a YAML snapshot of the previous configuration for change detection.
	// This prevents issues when the config object is modified in place by Management API.
	oldConfigYaml []byte

	// accessManager handles request authentication providers.
	accessManager *sdkaccess.Manager

	// requestLogger is the request logger instance for dynamic configuration updates.
	requestLogger logging.RequestLogger
	loggerToggle  func(bool)

	// configFilePath is the absolute path to the YAML config file for persistence.
	configFilePath string

	// currentPath is the absolute path to the current working directory.
	currentPath string

	// wsRoutes tracks registered websocket upgrade paths.
	wsRouteMu     sync.Mutex
	wsRoutes      map[string]struct{}
	wsAuthChanged func(bool, bool)
	wsAuthEnabled atomic.Bool

	// management handler
	mgmt *managementHandlers.Handler

	// ampModule is the Amp routing module for model mapping hot-reload
	ampModule *ampmodule.AmpModule

	// pluginHost owns dynamic plugin Management API route dispatch.
	pluginHost *pluginhost.Host

	// managementRoutesRegistered tracks whether the management routes have been attached to the engine.
	managementRoutesRegistered atomic.Bool
	// managementRoutesEnabled controls whether management endpoints serve real handlers.
	managementRoutesEnabled atomic.Bool

	// envManagementSecret indicates whether MANAGEMENT_PASSWORD is configured.
	envManagementSecret bool

	localPassword string

	keepAliveEnabled   bool
	keepAliveTimeout   time.Duration
	keepAliveOnTimeout func()
	keepAliveHeartbeat chan struct{}
	keepAliveStop      chan struct{}
}

// NewServer creates and initializes a new API server instance.
// It sets up the Gin engine, middleware, routes, and handlers.
//
// Parameters:
//   - cfg: The server configuration
//   - authManager: core runtime auth manager
//   - accessManager: request authentication manager
//
// Returns:
//   - *Server: A new server instance
func NewServer(cfg *config.Config, authManager *auth.Manager, accessManager *sdkaccess.Manager, configFilePath string, opts ...ServerOption) *Server {
	optionState := &serverOptionConfig{
		requestLoggerFactory: defaultRequestLoggerFactory,
	}
	for i := range opts {
		opts[i](optionState)
	}
	// Set gin mode
	if !cfg.Debug {
		gin.SetMode(gin.ReleaseMode)
	}

	// Create gin engine
	engine := gin.New()
	if optionState.engineConfigurator != nil {
		optionState.engineConfigurator(engine)
	}

	// Add middleware
	engine.Use(logging.GinLogrusLogger())
	engine.Use(logging.GinLogrusRecovery())
	for _, mw := range optionState.extraMiddleware {
		engine.Use(mw)
	}

	// Add request logging middleware (positioned after recovery, before auth)
	// Resolve logs directory relative to the configuration file directory.
	var requestLogger logging.RequestLogger
	var toggle func(bool)
	if !cfg.CommercialMode {
		if optionState.requestLoggerFactory != nil {
			requestLogger = optionState.requestLoggerFactory(cfg, configFilePath)
		}
		if requestLogger != nil {
			engine.Use(middleware.RequestLoggingMiddleware(requestLogger))
			if setter, ok := requestLogger.(interface{ SetEnabled(bool) }); ok {
				toggle = setter.SetEnabled
			}
		}
	}

	engine.Use(corsMiddleware())
	wd, err := os.Getwd()
	if err != nil {
		wd = configFilePath
	}

	envAdminPassword, envAdminPasswordSet := os.LookupEnv("MANAGEMENT_PASSWORD")
	envAdminPassword = strings.TrimSpace(envAdminPassword)
	envManagementSecret := envAdminPasswordSet && envAdminPassword != ""

	// Create server instance
	s := &Server{
		engine:              engine,
		handlers:            handlers.NewBaseAPIHandlers(effectiveSDKConfig(cfg), authManager),
		cfg:                 cfg,
		accessManager:       accessManager,
		requestLogger:       requestLogger,
		loggerToggle:        toggle,
		configFilePath:      configFilePath,
		currentPath:         wd,
		envManagementSecret: envManagementSecret,
		wsRoutes:            make(map[string]struct{}),
		pluginHost:          optionState.pluginHost,
	}
	s.wsAuthEnabled.Store(cfg.WebsocketAuth)
	s.handlers.SetPluginHost(optionState.pluginHost)
	// Save initial YAML snapshot
	s.oldConfigYaml, _ = yaml.Marshal(cfg)
	s.applyAccessConfig(nil, cfg)
	if authManager != nil {
		authManager.SetRetryConfig(cfg.RequestRetry, time.Duration(cfg.MaxRetryInterval)*time.Second, cfg.MaxRetryCredentials)
	}
	managementasset.SetCurrentConfig(cfg)
	auth.SetQuotaCooldownDisabled(cfg.DisableCooling)
	applySignatureCacheConfig(nil, cfg)
	// Initialize management handler
	s.mgmt = managementHandlers.NewHandler(cfg, configFilePath, authManager)
	s.mgmt.SetPluginHost(optionState.pluginHost)
	if optionState.localPassword != "" {
		s.mgmt.SetLocalPassword(optionState.localPassword)
	}
	logDir := logging.ResolveLogDirectory(cfg)
	s.mgmt.SetLogDirectory(logDir)
	if optionState.postAuthHook != nil {
		s.mgmt.SetPostAuthHook(optionState.postAuthHook)
	}
	if optionState.postAuthPersistHook != nil {
		s.mgmt.SetPostAuthPersistHook(optionState.postAuthPersistHook)
	}
	s.localPassword = optionState.localPassword

	// Home heartbeat gate: when home is enabled, block all endpoints with 503 until the
	// subscribe-config heartbeat connection is healthy.
	engine.Use(s.homeHeartbeatMiddleware())

	// Setup routes
	s.setupRoutes()

	// Register Amp module using V2 interface with Context
	s.ampModule = ampmodule.NewLegacy(accessManager, AuthMiddleware(accessManager))
	ctx := modules.Context{
		Engine:         engine,
		BaseHandler:    s.handlers,
		Config:         cfg,
		AuthMiddleware: AuthMiddleware(accessManager),
	}
	if err := modules.RegisterModule(ctx, s.ampModule); err != nil {
		log.Errorf("Failed to register Amp module: %v", err)
	}

	// Apply additional router configurators from options
	if optionState.routerConfigurator != nil {
		optionState.routerConfigurator(engine, s.handlers, cfg)
	}

	// Register management routes when configuration or environment secrets are available,
	// or when a local management password is provided (e.g. TUI mode).
	hasManagementSecret := cfg.RemoteManagement.SecretKey != "" || envManagementSecret || s.localPassword != ""
	s.managementRoutesEnabled.Store(hasManagementSecret)
	redisqueue.SetEnabled(hasManagementSecret || (cfg != nil && cfg.Home.Enabled))
	if hasManagementSecret {
		s.registerManagementRoutes()
	}
	s.refreshPluginManagementRoutes()
	engine.NoRoute(s.pluginManagementNoRoute)

	if optionState.keepAliveEnabled {
		s.enableKeepAlive(optionState.keepAliveTimeout, optionState.keepAliveOnTimeout)
	}

	// Create HTTP server
	s.server = &http.Server{
		Addr:    fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Handler: engine,
	}

	return s
}

func (s *Server) homeHeartbeatMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s == nil || s.cfg == nil || !s.cfg.Home.Enabled {
			c.Next()
			return
		}
		if c != nil && c.Request != nil {
			path := c.Request.URL.Path
			if strings.HasPrefix(path, "/v0/management/") || path == "/v0/management" || strings.HasPrefix(path, "/v0/resource/plugins/") || path == "/management.html" {
				c.Next()
				return
			}
		}
		client := home.Current()
		if client == nil || !client.HeartbeatOK() {
			c.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}
		c.Next()
	}
}

// setupRoutes configures the API routes for the server.
// It defines the endpoints and associates them with their respective handlers.
func (s *Server) setupRoutes() {
	healthzHandler := func(c *gin.Context) {
		if c.Request.Method == http.MethodHead {
			c.Status(http.StatusOK)
			return
		}

		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	}
	s.engine.GET("/healthz", healthzHandler)
	s.engine.HEAD("/healthz", healthzHandler)

	s.engine.GET("/management.html", s.serveManagementControlPanel)
	openaiHandlers := openai.NewOpenAIAPIHandler(s.handlers)
	geminiHandlers := gemini.NewGeminiAPIHandler(s.handlers)
	geminiCLIHandlers := gemini.NewGeminiCLIAPIHandler(s.handlers)
	claudeCodeHandlers := claude.NewClaudeCodeAPIHandler(s.handlers)
	openaiResponsesHandlers := openai.NewOpenAIResponsesAPIHandler(s.handlers)

	// OpenAI compatible API routes
	v1 := s.engine.Group("/v1")
	v1.Use(AuthMiddleware(s.accessManager))
	{
		v1.GET("/models", s.unifiedModelsHandler(openaiHandlers, claudeCodeHandlers))
		v1.POST("/chat/completions", openaiHandlers.ChatCompletions)
		v1.POST("/completions", openaiHandlers.Completions)
		v1.POST("/images/generations", openaiHandlers.ImagesGenerations)
		v1.POST("/images/edits", openaiHandlers.ImagesEdits)
		v1.POST("/videos", openaiHandlers.VideosCreate)
		v1.POST("/videos/generations", openaiHandlers.XAIVideosGenerations)
		v1.POST("/videos/edits", openaiHandlers.XAIVideosEdits)
		v1.POST("/videos/extensions", openaiHandlers.XAIVideosExtensions)
		v1.GET("/videos/:request_id", openaiHandlers.XAIVideosRetrieve)
		v1.POST("/messages", claudeCodeHandlers.ClaudeMessages)
		v1.POST("/messages/count_tokens", claudeCodeHandlers.ClaudeCountTokens)
		v1.GET("/responses", openaiResponsesHandlers.ResponsesWebsocket)
		v1.POST("/responses", openaiResponsesHandlers.Responses)
		v1.POST("/responses/compact", openaiResponsesHandlers.Compact)
	}

	// Codex CLI direct route aliases (chatgpt_base_url compatible)
	codexDirect := s.engine.Group("/backend-api/codex")
	codexDirect.Use(AuthMiddleware(s.accessManager))
	{
		codexDirect.GET("/responses", openaiResponsesHandlers.ResponsesWebsocket)
		codexDirect.POST("/responses", openaiResponsesHandlers.Responses)
		codexDirect.POST("/responses/compact", openaiResponsesHandlers.Compact)
	}

	// Gemini compatible API routes
	v1beta := s.engine.Group("/v1beta")
	v1beta.Use(AuthMiddleware(s.accessManager))
	{
		v1beta.GET("/models", s.geminiModelsHandler(geminiHandlers))
		v1beta.POST("/models/*action", geminiHandlers.GeminiHandler)
		v1beta.GET("/models/*action", s.geminiGetHandler(geminiHandlers))
	}

	// Root endpoint
	s.engine.GET("/", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"message": "CLI Proxy API Server",
			"endpoints": []string{
				"POST /v1/chat/completions",
				"POST /v1/completions",
				"GET /v1/models",
			},
		})
	})
	s.engine.POST("/v1internal:method", geminiCLIHandlers.CLIHandler)

	// OAuth callback endpoints (reuse main server port)
	// These endpoints receive provider redirects and persist
	// the short-lived code/state for the waiting goroutine.
	s.engine.GET("/anthropic/callback", func(c *gin.Context) {
		code := c.Query("code")
		state := c.Query("state")
		errStr := c.Query("error")
		if errStr == "" {
			errStr = c.Query("error_description")
		}
		if state != "" {
			_, _ = managementHandlers.WriteOAuthCallbackFileForPendingSession(s.cfg.AuthDir, "anthropic", state, code, errStr)
		}
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.String(http.StatusOK, oauthCallbackSuccessHTML)
	})

	s.engine.GET("/codex/callback", func(c *gin.Context) {
		code := c.Query("code")
		state := c.Query("state")
		errStr := c.Query("error")
		if errStr == "" {
			errStr = c.Query("error_description")
		}
		if state != "" {
			_, _ = managementHandlers.WriteOAuthCallbackFileForPendingSession(s.cfg.AuthDir, "codex", state, code, errStr)
		}
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.String(http.StatusOK, oauthCallbackSuccessHTML)
	})

	s.engine.GET("/google/callback", func(c *gin.Context) {
		code := c.Query("code")
		state := c.Query("state")
		errStr := c.Query("error")
		if errStr == "" {
			errStr = c.Query("error_description")
		}
		if state != "" {
			_, _ = managementHandlers.WriteOAuthCallbackFileForPendingSession(s.cfg.AuthDir, "gemini", state, code, errStr)
		}
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.String(http.StatusOK, oauthCallbackSuccessHTML)
	})

	s.engine.GET("/antigravity/callback", func(c *gin.Context) {
		code := c.Query("code")
		state := c.Query("state")
		errStr := c.Query("error")
		if errStr == "" {
			errStr = c.Query("error_description")
		}
		if state != "" {
			_, _ = managementHandlers.WriteOAuthCallbackFileForPendingSession(s.cfg.AuthDir, "antigravity", state, code, errStr)
		}
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.String(http.StatusOK, oauthCallbackSuccessHTML)
	})

	s.engine.GET("/xai/callback", func(c *gin.Context) {
		code := c.Query("code")
		state := c.Query("state")
		errStr := c.Query("error")
		if errStr == "" {
			errStr = c.Query("error_description")
		}
		if state != "" {
			_, _ = managementHandlers.WriteOAuthCallbackFileForPendingSession(s.cfg.AuthDir, "xai", state, code, errStr)
		}
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.String(http.StatusOK, oauthCallbackSuccessHTML)
	})

	// Management routes are registered lazily by registerManagementRoutes when a secret is configured.
}

// AttachWebsocketRoute registers a websocket upgrade handler on the primary Gin engine.
// The handler is served as-is without additional middleware beyond the standard stack already configured.
func (s *Server) AttachWebsocketRoute(path string, handler http.Handler) {
	if s == nil || s.engine == nil || handler == nil {
		return
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		trimmed = "/v1/ws"
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	s.wsRouteMu.Lock()
	if _, exists := s.wsRoutes[trimmed]; exists {
		s.wsRouteMu.Unlock()
		return
	}
	s.wsRoutes[trimmed] = struct{}{}
	s.wsRouteMu.Unlock()

	authMiddleware := AuthMiddleware(s.accessManager)
	conditionalAuth := func(c *gin.Context) {
		if !s.wsAuthEnabled.Load() {
			c.Next()
			return
		}
		authMiddleware(c)
	}
	finalHandler := func(c *gin.Context) {
		handler.ServeHTTP(c.Writer, c.Request)
		c.Abort()
	}

	s.engine.GET(trimmed, conditionalAuth, finalHandler)
}

func (s *Server) registerManagementRoutes() {
	if s == nil || s.engine == nil || s.mgmt == nil {
		return
	}
	if !s.managementRoutesRegistered.CompareAndSwap(false, true) {
		return
	}

	log.Info("management routes registered after secret key configuration")

	mgmt := s.engine.Group("/v0/management")
	mgmt.Use(s.managementAvailabilityMiddleware(), s.mgmt.Middleware())
	{
		mgmt.GET("/config", s.mgmt.GetConfig)
		mgmt.GET("/config.yaml", s.mgmt.GetConfigYAML)
		mgmt.PUT("/config.yaml", s.mgmt.PutConfigYAML)
		mgmt.GET("/latest-version", s.mgmt.GetLatestVersion)
		mgmt.GET("/plugins", s.mgmt.ListPlugins)
		mgmt.PATCH("/plugins/:id/enabled", s.mgmt.PatchPluginEnabled)
		mgmt.PUT("/plugins/:id/config", s.mgmt.PutPluginConfig)
		mgmt.PATCH("/plugins/:id/config", s.mgmt.PatchPluginConfig)

		mgmt.GET("/debug", s.mgmt.GetDebug)
		mgmt.PUT("/debug", s.mgmt.PutDebug)
		mgmt.PATCH("/debug", s.mgmt.PutDebug)

		mgmt.GET("/logging-to-file", s.mgmt.GetLoggingToFile)
		mgmt.PUT("/logging-to-file", s.mgmt.PutLoggingToFile)
		mgmt.PATCH("/logging-to-file", s.mgmt.PutLoggingToFile)

		mgmt.GET("/logs-max-total-size-mb", s.mgmt.GetLogsMaxTotalSizeMB)
		mgmt.PUT("/logs-max-total-size-mb", s.mgmt.PutLogsMaxTotalSizeMB)
		mgmt.PATCH("/logs-max-total-size-mb", s.mgmt.PutLogsMaxTotalSizeMB)

		mgmt.GET("/error-logs-max-files", s.mgmt.GetErrorLogsMaxFiles)
		mgmt.PUT("/error-logs-max-files", s.mgmt.PutErrorLogsMaxFiles)
		mgmt.PATCH("/error-logs-max-files", s.mgmt.PutErrorLogsMaxFiles)

		mgmt.GET("/usage-statistics-enabled", s.mgmt.GetUsageStatisticsEnabled)
		mgmt.PUT("/usage-statistics-enabled", s.mgmt.PutUsageStatisticsEnabled)
		mgmt.PATCH("/usage-statistics-enabled", s.mgmt.PutUsageStatisticsEnabled)

		mgmt.GET("/proxy-url", s.mgmt.GetProxyURL)
		mgmt.PUT("/proxy-url", s.mgmt.PutProxyURL)
		mgmt.PATCH("/proxy-url", s.mgmt.PutProxyURL)
		mgmt.DELETE("/proxy-url", s.mgmt.DeleteProxyURL)

		mgmt.POST("/api-call", s.mgmt.APICall)

		mgmt.GET("/quota-exceeded/switch-project", s.mgmt.GetSwitchProject)
		mgmt.PUT("/quota-exceeded/switch-project", s.mgmt.PutSwitchProject)
		mgmt.PATCH("/quota-exceeded/switch-project", s.mgmt.PutSwitchProject)

		mgmt.GET("/quota-exceeded/switch-preview-model", s.mgmt.GetSwitchPreviewModel)
		mgmt.PUT("/quota-exceeded/switch-preview-model", s.mgmt.PutSwitchPreviewModel)
		mgmt.PATCH("/quota-exceeded/switch-preview-model", s.mgmt.PutSwitchPreviewModel)

		mgmt.GET("/api-keys", s.mgmt.GetAPIKeys)
		mgmt.PUT("/api-keys", s.mgmt.PutAPIKeys)
		mgmt.PATCH("/api-keys", s.mgmt.PatchAPIKeys)
		mgmt.DELETE("/api-keys", s.mgmt.DeleteAPIKeys)
		mgmt.GET("/api-key-usage", s.mgmt.GetAPIKeyUsage)
		mgmt.GET("/usage-queue", s.mgmt.GetUsageQueue)

		mgmt.GET("/gemini-api-key", s.mgmt.GetGeminiKeys)
		mgmt.PUT("/gemini-api-key", s.mgmt.PutGeminiKeys)
		mgmt.PATCH("/gemini-api-key", s.mgmt.PatchGeminiKey)
		mgmt.DELETE("/gemini-api-key", s.mgmt.DeleteGeminiKey)

		mgmt.GET("/logs", s.mgmt.GetLogs)
		mgmt.DELETE("/logs", s.mgmt.DeleteLogs)
		mgmt.GET("/request-error-logs", s.mgmt.GetRequestErrorLogs)
		mgmt.GET("/request-error-logs/:name", s.mgmt.DownloadRequestErrorLog)
		mgmt.GET("/request-log-by-id/:id", s.mgmt.GetRequestLogByID)
		mgmt.GET("/request-log", s.mgmt.GetRequestLog)
		mgmt.PUT("/request-log", s.mgmt.PutRequestLog)
		mgmt.PATCH("/request-log", s.mgmt.PutRequestLog)
		mgmt.GET("/ws-auth", s.mgmt.GetWebsocketAuth)
		mgmt.PUT("/ws-auth", s.mgmt.PutWebsocketAuth)
		mgmt.PATCH("/ws-auth", s.mgmt.PutWebsocketAuth)

		mgmt.GET("/ampcode", s.mgmt.GetAmpCode)
		mgmt.GET("/ampcode/upstream-url", s.mgmt.GetAmpUpstreamURL)
		mgmt.PUT("/ampcode/upstream-url", s.mgmt.PutAmpUpstreamURL)
		mgmt.PATCH("/ampcode/upstream-url", s.mgmt.PutAmpUpstreamURL)
		mgmt.DELETE("/ampcode/upstream-url", s.mgmt.DeleteAmpUpstreamURL)
		mgmt.GET("/ampcode/upstream-api-key", s.mgmt.GetAmpUpstreamAPIKey)
		mgmt.PUT("/ampcode/upstream-api-key", s.mgmt.PutAmpUpstreamAPIKey)
		mgmt.PATCH("/ampcode/upstream-api-key", s.mgmt.PutAmpUpstreamAPIKey)
		mgmt.DELETE("/ampcode/upstream-api-key", s.mgmt.DeleteAmpUpstreamAPIKey)
		mgmt.GET("/ampcode/restrict-management-to-localhost", s.mgmt.GetAmpRestrictManagementToLocalhost)
		mgmt.PUT("/ampcode/restrict-management-to-localhost", s.mgmt.PutAmpRestrictManagementToLocalhost)
		mgmt.PATCH("/ampcode/restrict-management-to-localhost", s.mgmt.PutAmpRestrictManagementToLocalhost)
		mgmt.GET("/ampcode/model-mappings", s.mgmt.GetAmpModelMappings)
		mgmt.PUT("/ampcode/model-mappings", s.mgmt.PutAmpModelMappings)
		mgmt.PATCH("/ampcode/model-mappings", s.mgmt.PatchAmpModelMappings)
		mgmt.DELETE("/ampcode/model-mappings", s.mgmt.DeleteAmpModelMappings)
		mgmt.GET("/ampcode/force-model-mappings", s.mgmt.GetAmpForceModelMappings)
		mgmt.PUT("/ampcode/force-model-mappings", s.mgmt.PutAmpForceModelMappings)
		mgmt.PATCH("/ampcode/force-model-mappings", s.mgmt.PutAmpForceModelMappings)
		mgmt.GET("/ampcode/upstream-api-keys", s.mgmt.GetAmpUpstreamAPIKeys)
		mgmt.PUT("/ampcode/upstream-api-keys", s.mgmt.PutAmpUpstreamAPIKeys)
		mgmt.PATCH("/ampcode/upstream-api-keys", s.mgmt.PatchAmpUpstreamAPIKeys)
		mgmt.DELETE("/ampcode/upstream-api-keys", s.mgmt.DeleteAmpUpstreamAPIKeys)

		mgmt.GET("/request-retry", s.mgmt.GetRequestRetry)
		mgmt.PUT("/request-retry", s.mgmt.PutRequestRetry)
		mgmt.PATCH("/request-retry", s.mgmt.PutRequestRetry)
		mgmt.GET("/max-retry-interval", s.mgmt.GetMaxRetryInterval)
		mgmt.PUT("/max-retry-interval", s.mgmt.PutMaxRetryInterval)
		mgmt.PATCH("/max-retry-interval", s.mgmt.PutMaxRetryInterval)

		mgmt.GET("/force-model-prefix", s.mgmt.GetForceModelPrefix)
		mgmt.PUT("/force-model-prefix", s.mgmt.PutForceModelPrefix)
		mgmt.PATCH("/force-model-prefix", s.mgmt.PutForceModelPrefix)

		mgmt.GET("/routing/strategy", s.mgmt.GetRoutingStrategy)
		mgmt.PUT("/routing/strategy", s.mgmt.PutRoutingStrategy)
		mgmt.PATCH("/routing/strategy", s.mgmt.PutRoutingStrategy)

		mgmt.GET("/claude-api-key", s.mgmt.GetClaudeKeys)
		mgmt.PUT("/claude-api-key", s.mgmt.PutClaudeKeys)
		mgmt.PATCH("/claude-api-key", s.mgmt.PatchClaudeKey)
		mgmt.DELETE("/claude-api-key", s.mgmt.DeleteClaudeKey)

		mgmt.GET("/codex-api-key", s.mgmt.GetCodexKeys)
		mgmt.PUT("/codex-api-key", s.mgmt.PutCodexKeys)
		mgmt.PATCH("/codex-api-key", s.mgmt.PatchCodexKey)
		mgmt.DELETE("/codex-api-key", s.mgmt.DeleteCodexKey)

		mgmt.GET("/openai-compatibility", s.mgmt.GetOpenAICompat)
		mgmt.PUT("/openai-compatibility", s.mgmt.PutOpenAICompat)
		mgmt.PATCH("/openai-compatibility", s.mgmt.PatchOpenAICompat)
		mgmt.DELETE("/openai-compatibility", s.mgmt.DeleteOpenAICompat)

		mgmt.GET("/vertex-api-key", s.mgmt.GetVertexCompatKeys)
		mgmt.PUT("/vertex-api-key", s.mgmt.PutVertexCompatKeys)
		mgmt.PATCH("/vertex-api-key", s.mgmt.PatchVertexCompatKey)
		mgmt.DELETE("/vertex-api-key", s.mgmt.DeleteVertexCompatKey)

		mgmt.GET("/oauth-excluded-models", s.mgmt.GetOAuthExcludedModels)
		mgmt.PUT("/oauth-excluded-models", s.mgmt.PutOAuthExcludedModels)
		mgmt.PATCH("/oauth-excluded-models", s.mgmt.PatchOAuthExcludedModels)
		mgmt.DELETE("/oauth-excluded-models", s.mgmt.DeleteOAuthExcludedModels)

		mgmt.GET("/oauth-model-alias", s.mgmt.GetOAuthModelAlias)
		mgmt.PUT("/oauth-model-alias", s.mgmt.PutOAuthModelAlias)
		mgmt.PATCH("/oauth-model-alias", s.mgmt.PatchOAuthModelAlias)
		mgmt.DELETE("/oauth-model-alias", s.mgmt.DeleteOAuthModelAlias)

		mgmt.GET("/auth-files", s.mgmt.ListAuthFiles)
		mgmt.GET("/auth-files/models", s.mgmt.GetAuthFileModels)
		mgmt.GET("/model-definitions/:channel", s.mgmt.GetStaticModelDefinitions)
		mgmt.GET("/auth-files/download", s.mgmt.DownloadAuthFile)
		mgmt.POST("/auth-files/download-batch", s.mgmt.DownloadAuthFilesBatch)
		mgmt.POST("/auth-files", s.mgmt.UploadAuthFile)
		mgmt.DELETE("/auth-files", s.mgmt.DeleteAuthFile)
		mgmt.PATCH("/auth-files/status", s.mgmt.PatchAuthFileStatus)
		mgmt.PATCH("/auth-files/fields", s.mgmt.PatchAuthFileFields)
		mgmt.POST("/vertex/import", s.mgmt.ImportVertexCredential)

		mgmt.GET("/anthropic-auth-url", s.mgmt.RequestAnthropicToken)
		mgmt.GET("/codex-auth-url", s.mgmt.RequestCodexToken)
		mgmt.GET("/gemini-cli-auth-url", s.mgmt.RequestGeminiCLIToken)
		mgmt.GET("/antigravity-auth-url", s.mgmt.RequestAntigravityToken)
		mgmt.GET("/kimi-auth-url", s.mgmt.RequestKimiToken)
		mgmt.GET("/xai-auth-url", s.mgmt.RequestXAIToken)
		mgmt.POST("/oauth-callback", s.mgmt.PostOAuthCallback)
		mgmt.GET("/get-auth-status", s.mgmt.GetAuthStatus)
	}
}

func (s *Server) managementAvailabilityMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !s.managementAvailable(c) {
			return
		}
		c.Next()
	}
}

func (s *Server) managementAvailable(c *gin.Context) bool {
	if s == nil || s.cfg == nil {
		c.AbortWithStatus(http.StatusNotFound)
		return false
	}
	if s.cfg.Home.Enabled {
		c.AbortWithStatus(http.StatusNotFound)
		return false
	}
	if !s.managementRoutesEnabled.Load() {
		c.AbortWithStatus(http.StatusNotFound)
		return false
	}
	return true
}

func (s *Server) refreshPluginManagementRoutes() {
	if s == nil || s.pluginHost == nil || s.engine == nil {
		return
	}
	s.pluginHost.RegisterManagementRoutes(context.Background(), s.registeredManagementRouteKeys())
}

// RefreshPluginManagementRoutes rebuilds plugin-owned Management API routes.
func (s *Server) RefreshPluginManagementRoutes() {
	s.refreshPluginManagementRoutes()
}

func (s *Server) registeredManagementRouteKeys() map[string]struct{} {
	out := make(map[string]struct{})
	if s == nil || s.engine == nil {
		return out
	}
	for _, route := range s.engine.Routes() {
		if strings.HasPrefix(route.Path, "/v0/management/") || route.Path == "/v0/management" {
			out[strings.ToUpper(strings.TrimSpace(route.Method))+" "+route.Path] = struct{}{}
		}
	}
	return out
}

func (s *Server) pluginManagementNoRoute(c *gin.Context) {
	if s == nil || c == nil || c.Request == nil || c.Request.URL == nil {
		if c != nil {
			c.AbortWithStatus(http.StatusNotFound)
		}
		return
	}
	path := c.Request.URL.Path
	if strings.HasPrefix(path, "/v0/resource/plugins/") {
		s.pluginResourceNoRoute(c)
		return
	}
	if path != "/v0/management" && !strings.HasPrefix(path, "/v0/management/") {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	if s.pluginHost == nil || s.mgmt == nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	if !s.managementAvailable(c) {
		return
	}
	s.mgmt.Middleware()(c)
	if c.IsAborted() {
		return
	}
	if s.mgmt.ServePluginAuthURL(c) {
		c.Abort()
		return
	}
	if s.pluginHost.ServeManagementHTTP(c.Writer, c.Request) {
		c.Abort()
		return
	}
	c.AbortWithStatus(http.StatusNotFound)
}

func (s *Server) pluginResourceNoRoute(c *gin.Context) {
	if s == nil || c == nil || c.Request == nil || c.Request.URL == nil {
		if c != nil {
			c.AbortWithStatus(http.StatusNotFound)
		}
		return
	}
	if s.cfg == nil || s.cfg.Home.Enabled || s.pluginHost == nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	if s.pluginHost.ServeResourceHTTP(c.Writer, c.Request) {
		c.Abort()
		return
	}
	c.AbortWithStatus(http.StatusNotFound)
}

func (s *Server) serveManagementControlPanel(c *gin.Context) {
	cfg := s.cfg
	if cfg == nil || cfg.Home.Enabled || cfg.RemoteManagement.DisableControlPanel {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	filePath := managementasset.FilePath(s.configFilePath)
	if strings.TrimSpace(filePath) == "" {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}

	if _, err := os.Stat(filePath); err != nil {
		if os.IsNotExist(err) {
			// Synchronously ensure management.html is available with a detached context.
			// Control panel bootstrap should not be canceled by client disconnects.
			if !managementasset.EnsureLatestManagementHTML(context.Background(), managementasset.StaticDir(s.configFilePath), cfg.ProxyURL, cfg.RemoteManagement.PanelGitHubRepository) {
				c.AbortWithStatus(http.StatusNotFound)
				return
			}
		} else {
			log.WithError(err).Error("failed to stat management control panel asset")
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}
	}

	data, errRead := os.ReadFile(filePath)
	if errRead != nil {
		log.WithError(errRead).Error("failed to read management control panel asset")
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	data = patchManagementControlPanelHTML(data)
	c.Header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	c.Header("Pragma", "no-cache")
	c.Header("Expires", "0")
	c.Data(http.StatusOK, "text/html; charset=utf-8", data)
}

func patchManagementControlPanelHTML(data []byte) []byte {
	if len(data) == 0 {
		return data
	}
	original := data
	replacements := []struct {
		old []byte
		new []byte
	}{
		{
			old: []byte("Hy=e=>Math.min(30,Math.max(3,Math.round(e)))"),
			new: []byte(fmt.Sprintf("Hy=e=>Math.min(%d,Math.max(3,Math.round(e)))", managementAuthFilesMaxPageSize)),
		},
		{
			old: []byte("ab=e=>Math.min(30,Math.max(3,Math.round(e)))"),
			new: []byte(fmt.Sprintf("ab=e=>Math.min(%d,Math.max(3,Math.round(e)))", managementAuthFilesMaxPageSize)),
		},
		{
			old: []byte("lb=e=>Math.min(30,Math.max(3,Math.round(e)))"),
			new: []byte(fmt.Sprintf("lb=e=>Math.min(%d,Math.max(3,Math.round(e)))", managementAuthFilesMaxPageSize)),
		},
		{
			old: []byte("i<3||i>30||(ot(i),v(1))"),
			new: []byte(fmt.Sprintf("i<3||i>%d||(ot(i),v(1))", managementAuthFilesMaxPageSize)),
		},
		{
			old: []byte("className:W.pageSizeSelect,type:`number`,min:3,max:30,step:1"),
			new: []byte(fmt.Sprintf("className:W.pageSizeSelect,type:`number`,min:3,max:%d,step:1", managementAuthFilesMaxPageSize)),
		},
		{
			old: []byte("className:U.pageSizeSelect,type:`number`,min:3,max:30,step:1"),
			new: []byte(fmt.Sprintf("className:U.pageSizeSelect,type:`number`,min:3,max:%d,step:1", managementAuthFilesMaxPageSize)),
		},
		{
			old: []byte("batchDownload:(0,y.useCallback)(async n=>{let r=Array.from(new Set(n));if(r.length===0)return;let i=0,a=0;for(let e of r)try{let t=await B.getRaw(`/auth-files/download?name=${encodeURIComponent(e)}`,{responseType:`blob`});RS({filename:e,blob:new Blob([t.data])}),i++}catch{a++}a===0?t(e(`auth_files.batch_download_success`,{count:i}),`success`):t(e(`auth_files.batch_download_partial`,{success:i,failed:a}),`warning`)},[t,e])"),
			new: []byte("batchDownload:(0,y.useCallback)(async n=>{let r=Array.from(new Set(n));if(r.length===0)return;try{let n=await B.requestRaw({method:`POST`,url:`/auth-files/download-batch`,data:{names:r},responseType:`blob`}),i=B.readHeader?.(n.headers,[`content-disposition`])||``,a=(/filename=\"?([^\";]+)\"?/i.exec(i)?.[1]||`auth-files.zip`).trim();RS({filename:a,blob:new Blob([n.data],{type:`application/zip`})}),t(e(`auth_files.batch_download_success`,{count:r.length}),`success`)}catch{t(e(`notification.download_failed`),`error`)}},[t,e])"),
		},
		{
			old: []byte("batchDownload:(0,y.useCallback)(async n=>{let r=Array.from(new Set(n));if(r.length===0)return;let i=0,a=0;for(let e of r)try{let t=await B.getRaw(`/auth-files/download?name=${encodeURIComponent(e)}`,{responseType:`blob`});uC({filename:e,blob:new Blob([t.data])}),i++}catch{a++}a===0?t(e(`auth_files.batch_download_success`,{count:i}),`success`):t(e(`auth_files.batch_download_partial`,{success:i,failed:a}),`warning`)},[t,e])"),
			new: []byte("batchDownload:(0,y.useCallback)(async n=>{let r=Array.from(new Set(n));if(r.length===0)return;try{let n=await B.requestRaw({method:`POST`,url:`/auth-files/download-batch`,data:{names:r},responseType:`blob`}),i=B.readHeader?.(n.headers,[`content-disposition`])||``,a=(/filename=\"?([^\";]+)\"?/i.exec(i)?.[1]||`auth-files.zip`).trim();uC({filename:a,blob:new Blob([n.data],{type:`application/zip`})}),t(e(`auth_files.batch_download_success`,{count:r.length}),`success`)}catch{t(e(`notification.download_failed`),`error`)}},[t,e])"),
		},
		{
			old: []byte("batchDownload:(0,y.useCallback)(async n=>{let r=Array.from(new Set(n));if(r.length===0)return;let i=0,a=0;for(let e of r)try{let t=await B.getRaw(`/auth-files/download?name=${encodeURIComponent(e)}`,{responseType:`blob`});mC({filename:e,blob:new Blob([t.data])}),i++}catch{a++}a===0?t(e(`auth_files.batch_download_success`,{count:i}),`success`):t(e(`auth_files.batch_download_partial`,{success:i,failed:a}),`warning`)},[t,e])"),
			new: []byte("batchDownload:(0,y.useCallback)(async n=>{let r=Array.from(new Set(n));if(r.length===0)return;try{let n=await B.requestRaw({method:`POST`,url:`/auth-files/download-batch`,data:{names:r},responseType:`blob`}),i=B.readHeader?.(n.headers,[`content-disposition`])||``,a=(/filename=\"?([^\";]+)\"?/i.exec(i)?.[1]||`auth-files.zip`).trim();mC({filename:a,blob:new Blob([n.data],{type:`application/zip`})}),t(e(`auth_files.batch_download_success`,{count:r.length}),`success`)}catch{t(e(`notification.download_failed`),`error`)}},[t,e])"),
		},
		{
			old: []byte("primary_window:`5 小时限额`,secondary_window:`周限额`,code_review_primary_window:`代码审查 5 小时限额`,code_review_secondary_window:`代码审查周限额`,additional_primary_window:`{{name}} 5 小时限额`,additional_secondary_window:`{{name}} 周限额`"),
			new: []byte("primary_window:`5 小时剩余`,secondary_window:`周剩余`,code_review_primary_window:`代码审查 5 小时剩余`,code_review_secondary_window:`代码审查周剩余`,additional_primary_window:`{{name}} 5 小时剩余`,additional_secondary_window:`{{name}} 周剩余`,unavailable_due_zero_window:`当前不可用：{{window}} 已为 0%`,window_blocked:`受限`"),
		},
		{
			old: []byte("primary_window:`5 小时限额`,secondary_window:`周限额`,team_secondary_window:`月度限额`,code_review_primary_window:`代码审查 5 小时限额`,code_review_secondary_window:`代码审查周限额`,code_review_team_secondary_window:`代码审查月度限额`,additional_primary_window:`{{name}} 5 小时限额`,additional_secondary_window:`{{name}} 周限额`,additional_team_secondary_window:`{{name}} 月度限额`"),
			new: []byte("primary_window:`5 小时剩余`,secondary_window:`周剩余`,team_secondary_window:`月度剩余`,code_review_primary_window:`代码审查 5 小时剩余`,code_review_secondary_window:`代码审查周剩余`,code_review_team_secondary_window:`代码审查月度剩余`,additional_primary_window:`{{name}} 5 小时剩余`,additional_secondary_window:`{{name}} 周剩余`,additional_team_secondary_window:`{{name}} 月度剩余`,unavailable_due_zero_window:`当前不可用：{{window}} 已为 0%`,window_blocked:`受限`"),
		},
		{
			old: []byte("primary_window:`5-hour limit`,secondary_window:`Weekly limit`,code_review_primary_window:`Code review 5-hour limit`,code_review_secondary_window:`Code review weekly limit`,additional_primary_window:`{{name}} 5-hour limit`,additional_secondary_window:`{{name}} weekly limit`"),
			new: []byte("primary_window:`5-hour remaining`,secondary_window:`Weekly remaining`,code_review_primary_window:`Code review 5-hour remaining`,code_review_secondary_window:`Code review weekly remaining`,additional_primary_window:`{{name}} 5-hour remaining`,additional_secondary_window:`{{name}} weekly remaining`,unavailable_due_zero_window:`Unavailable: {{window}} is 0%`,window_blocked:`Blocked`"),
		},
		{
			old: []byte("primary_window:`5-hour limit`,secondary_window:`Weekly limit`,team_secondary_window:`Monthly limit`,code_review_primary_window:`Code review 5-hour limit`,code_review_secondary_window:`Code review weekly limit`,code_review_team_secondary_window:`Code review monthly limit`,additional_primary_window:`{{name}} 5-hour limit`,additional_secondary_window:`{{name}} weekly limit`,additional_team_secondary_window:`{{name}} monthly limit`"),
			new: []byte("primary_window:`5-hour remaining`,secondary_window:`Weekly remaining`,team_secondary_window:`Monthly remaining`,code_review_primary_window:`Code review 5-hour remaining`,code_review_secondary_window:`Code review weekly remaining`,code_review_team_secondary_window:`Code review monthly remaining`,additional_primary_window:`{{name}} 5-hour remaining`,additional_secondary_window:`{{name}} weekly remaining`,additional_team_secondary_window:`{{name}} monthly remaining`,unavailable_due_zero_window:`Unavailable: {{window}} is 0%`,window_blocked:`Blocked`"),
		},
		{
			old: []byte("return s.length===0?(d.push(a(`div`,{key:`empty`,className:r.quotaMessage},t(`codex_quota.empty_windows`))),a(o,null,...d)):(d.push(...s.map(e=>{let n=e.usedPercent,o=n===null?null:Math.max(0,Math.min(100,n)),s=o===null?null:Math.max(0,Math.min(100,100-o)),c=s===null?`--`:`${Math.round(s)}%`,l=e.labelKey?t(e.labelKey,e.labelParams):e.label;return a(`div`,{key:e.id,className:r.quotaRow},a(`div`,{className:r.quotaRowHeader},a(`span`,{className:r.quotaModel},l),a(`div`,{className:r.quotaMeta},a(`span`,{className:r.quotaPercent},c),a(`span`,{className:r.quotaReset},e.resetLabel))),a(i,{percent:s,highThreshold:jx,mediumThreshold:Mx}))})),a(o,null,...d))"),
			new: []byte("return s.length===0?(d.push(a(`div`,{key:`empty`,className:r.quotaMessage},t(`codex_quota.empty_windows`))),a(o,null,...d)):(()=>{let codexRows=s.map(e=>{let n=e.usedPercent,r=n===null?null:Math.max(0,Math.min(100,n)),remaining=r===null?null:Math.max(0,Math.min(100,100-r));return{item:e,remaining:remaining}}),codexZero=codexRows.filter(e=>e.remaining!==null&&e.remaining<=0),codexBlocked=codexZero.length>0,codexZeroLabel=codexZero.map(e=>e.item.labelKey?t(e.item.labelKey,e.item.labelParams):e.item.label).filter(Boolean).join(`、`);codexBlocked&&d.push(a(`div`,{key:`codex-unavailable`,className:r.quotaError},t(`codex_quota.unavailable_due_zero_window`,{window:codexZeroLabel,defaultValue:`当前不可用：${codexZeroLabel} 已为 0%`})));d.push(...codexRows.map(({item:e,remaining:n})=>{let barPercent=codexBlocked?0:n,percentLabel=n===null?`--`:codexBlocked&&n>0?t(`codex_quota.window_blocked`,{defaultValue:`受限`}):`${Math.round(n)}%`,rowLabel=e.labelKey?t(e.labelKey,e.labelParams):e.label;return a(`div`,{key:e.id,className:r.quotaRow},a(`div`,{className:r.quotaRowHeader},a(`span`,{className:r.quotaModel},rowLabel),a(`div`,{className:r.quotaMeta},a(`span`,{className:r.quotaPercent},percentLabel),a(`span`,{className:r.quotaReset},e.resetLabel))),a(i,{percent:barPercent,highThreshold:jx,mediumThreshold:Mx}))}));return a(o,null,...d)})()"),
		},
		{
			old: []byte("return s.length===0?(m.push(a(`div`,{key:`empty`,className:r.quotaMessage},t(`codex_quota.empty_windows`))),a(o,null,...m)):(m.push(...s.map(e=>{let n=e.usedPercent,o=n===null?null:Math.max(0,Math.min(100,n)),s=o===null?null:Math.max(0,Math.min(100,100-o)),c=s===null?`--`:`${Math.round(s)}%`,l=e.labelKey?t(e.labelKey,e.labelParams):e.label;return a(`div`,{key:e.id,className:r.quotaRow},a(`div`,{className:r.quotaRowHeader},a(`span`,{className:r.quotaModel},l),a(`div`,{className:r.quotaMeta},a(`span`,{className:r.quotaPercent},c),a(`span`,{className:r.quotaReset},e.resetLabel))),a(i,{percent:s,highThreshold:eS,mediumThreshold:tS}))})),a(o,null,...m))"),
			new: []byte("return s.length===0?(m.push(a(`div`,{key:`empty`,className:r.quotaMessage},t(`codex_quota.empty_windows`))),a(o,null,...m)):(()=>{let codexRows=s.map(e=>{let n=e.usedPercent,r=n===null?null:Math.max(0,Math.min(100,n)),remaining=r===null?null:Math.max(0,Math.min(100,100-r));return{item:e,remaining:remaining}}),codexZero=codexRows.filter(e=>e.remaining!==null&&e.remaining<=0),codexBlocked=codexZero.length>0,codexZeroLabel=codexZero.map(e=>e.item.labelKey?t(e.item.labelKey,e.item.labelParams):e.item.label).filter(Boolean).join(`、`);codexBlocked&&m.push(a(`div`,{key:`codex-unavailable`,className:r.quotaError},t(`codex_quota.unavailable_due_zero_window`,{window:codexZeroLabel,defaultValue:`当前不可用：${codexZeroLabel} 已为 0%`})));m.push(...codexRows.map(({item:e,remaining:n})=>{let barPercent=codexBlocked?0:n,percentLabel=n===null?`--`:codexBlocked&&n>0?t(`codex_quota.window_blocked`,{defaultValue:`受限`}):`${Math.round(n)}%`,rowLabel=e.labelKey?t(e.labelKey,e.labelParams):e.label;return a(`div`,{key:e.id,className:r.quotaRow},a(`div`,{className:r.quotaRowHeader},a(`span`,{className:r.quotaModel},rowLabel),a(`div`,{className:r.quotaMeta},a(`span`,{className:r.quotaPercent},percentLabel),a(`span`,{className:r.quotaReset},e.resetLabel))),a(i,{percent:barPercent,highThreshold:eS,mediumThreshold:tS}))}));return a(o,null,...m)})()"),
		},
		{
			old: []byte("Ky=e=>{let t=e.status_message??e.statusMessage;return typeof t==`string`?t.trim():t==null?``:String(t).trim()},qy=e=>Ky(e).length>0,Jy="),
			new: []byte("Ky=e=>{let t=e.status_message??e.statusMessage;return typeof t==`string`?t.trim():t==null?``:String(t).trim()},qy=e=>Ky(e).length>0,cpaHealthyAuth=e=>!(e.disabled===!0||e.unavailable===!0||e.limited===!0||qy(e)||[`error`,`disabled`].includes(String(e.status??``).toLowerCase()))&&e.healthy!==!1,cpaQuotaForAuth=(e,t)=>{let n=xS(e),r=t||{};return n===`antigravity`?r.antigravity?.[e.name]:n===`claude`?r.claude?.[e.name]:n===`codex`?r.codex?.[e.name]:n===`gemini-cli`?r.geminiCli?.[e.name]:n===`kimi`?r.kimi?.[e.name]:n===`xai`?r.xai?.[e.name]:void 0},cpaQuotaSetterForType=(e,t)=>e===`antigravity`?t.setAntigravityQuota:e===`claude`?t.setClaudeQuota:e===`codex`?t.setCodexQuota:e===`gemini-cli`?t.setGeminiCliQuota:e===`kimi`?t.setKimiQuota:e===`xai`?t.setXaiQuota:null,cpaRefreshQuotaAccount=async(e,t,n)=>{let r=xS(e),i=vS(r),a=cpaQuotaSetterForType(r,t);if(!r||!i||!a)return`skipped`;a(t=>({...t,[e.name]:i.buildLoadingState()}));try{let t=await i.fetchQuota(e,n);return a(n=>({...n,[e.name]:i.buildSuccessState(t)})),`success`}catch(t){let r=t instanceof Error?t.message:n(`common.unknown_error`),o=Zb(t);return a(t=>({...t,[e.name]:i.buildErrorState(r,o)})),`failed`}},cpaQuotaPositive=e=>{let t=Number(e);return Number.isFinite(t)&&t>0},cpaQuotaPercentAvailable=e=>e!=null&&e!==``&&(()=>{let t=Number(e);return Number.isFinite(t)&&t<100})(),cpaQuotaHasCapacity=e=>{if(!e||e.status!==`success`)return!1;let t=e.windows;if(Array.isArray(t))return t.length>0&&t.every(e=>cpaQuotaPercentAvailable(e.usedPercent));let n=e.groups;if(Array.isArray(n))return n.length>0&&n.every(e=>cpaQuotaPositive(e.remainingFraction));let r=e.buckets;if(Array.isArray(r))return r.length>0&&r.every(e=>e.remainingAmount!=null?cpaQuotaPositive(e.remainingAmount):e.remainingFraction!=null?cpaQuotaPositive(e.remainingFraction):!1);let i=e.rows;if(Array.isArray(i))return i.length>0&&i.every(e=>Number(e.limit)>0&&Number(e.used)<Number(e.limit));let a=e.billing;return a?a.usedPercent!=null?cpaQuotaPercentAvailable(a.usedPercent):!0:!1},cpaQuotaKnownBlocked=e=>!!e&&e.status===`success`&&!cpaQuotaHasCapacity(e),cpaStrictHealthyAuth=(e,t)=>{if(!cpaHealthyAuth(e))return!1;let n=xS(e);if(!n)return!0;let r=cpaQuotaForAuth(e,t);return r?cpaQuotaHasCapacity(r):!0},Jy="),
		},
		{
			old: []byte("lb=e=>{let t=e.status_message??e.statusMessage;return typeof t==`string`?t.trim():t==null?``:String(t).trim()},ub=e=>lb(e).length>0,db="),
			new: []byte("lb=e=>{let t=e.status_message??e.statusMessage;return typeof t==`string`?t.trim():t==null?``:String(t).trim()},ub=e=>lb(e).length>0,cpaHealthyAuth=e=>!(e.disabled===!0||e.unavailable===!0||e.limited===!0||ub(e)||[`error`,`disabled`].includes(String(e.status??``).toLowerCase()))&&e.healthy!==!1,cpaQuotaForAuth=(e,t)=>{let n=qS(e),r=t||{};return n===`antigravity`?r.antigravity?.[e.name]:n===`claude`?r.claude?.[e.name]:n===`codex`?r.codex?.[e.name]:n===`gemini-cli`?r.geminiCli?.[e.name]:n===`kimi`?r.kimi?.[e.name]:n===`xai`?r.xai?.[e.name]:void 0},cpaQuotaSetterForType=(e,t)=>e===`antigravity`?t.setAntigravityQuota:e===`claude`?t.setClaudeQuota:e===`codex`?t.setCodexQuota:e===`gemini-cli`?t.setGeminiCliQuota:e===`kimi`?t.setKimiQuota:e===`xai`?t.setXaiQuota:null,cpaRefreshQuotaAccount=async(e,t,n)=>{let r=qS(e),i=WS(r),a=cpaQuotaSetterForType(r,t);if(!r||!i||!a)return`skipped`;a(t=>({...t,[e.name]:i.buildLoadingState()}));try{let t=await i.fetchQuota(e,n);return a(n=>({...n,[e.name]:i.buildSuccessState(t)})),`success`}catch(t){let r=t instanceof Error?t.message:n(`common.unknown_error`),o=yx(t);return a(t=>({...t,[e.name]:i.buildErrorState(r,o)})),`failed`}},cpaQuotaPositive=e=>{let t=Number(e);return Number.isFinite(t)&&t>0},cpaQuotaPercentAvailable=e=>e!=null&&e!==``&&(()=>{let t=Number(e);return Number.isFinite(t)&&t<100})(),cpaQuotaHasCapacity=e=>{if(!e||e.status!==`success`)return!1;let t=e.windows;if(Array.isArray(t))return t.length>0&&t.every(e=>cpaQuotaPercentAvailable(e.usedPercent));let n=e.groups;if(Array.isArray(n))return n.length>0&&n.every(e=>cpaQuotaPositive(e.remainingFraction));let r=e.buckets;if(Array.isArray(r))return r.length>0&&r.every(e=>e.remainingAmount!=null?cpaQuotaPositive(e.remainingAmount):e.remainingFraction!=null?cpaQuotaPositive(e.remainingFraction):!1);let i=e.rows;if(Array.isArray(i))return i.length>0&&i.every(e=>Number(e.limit)>0&&Number(e.used)<Number(e.limit));let a=e.billing;return a?a.usedPercent!=null?cpaQuotaPercentAvailable(a.usedPercent):!0:!1},cpaQuotaKnownBlocked=e=>!!e&&e.status===`success`&&!cpaQuotaHasCapacity(e),cpaStrictHealthyAuth=(e,t)=>{if(!cpaHealthyAuth(e))return!1;let n=qS(e);if(!n)return!0;let r=cpaQuotaForAuth(e,t);return r?cpaQuotaHasCapacity(r):!0},db="),
		},
		{
			old: []byte("pb=e=>{let t=e.status_message??e.statusMessage;return typeof t==`string`?t.trim():t==null?``:String(t).trim()},mb=e=>pb(e).length>0,hb="),
			new: []byte("pb=e=>{let t=e.status_message??e.statusMessage;return typeof t==`string`?t.trim():t==null?``:String(t).trim()},mb=e=>pb(e).length>0,cpaHealthyAuth=e=>!(e.disabled===!0||e.unavailable===!0||e.limited===!0||mb(e)||[`error`,`disabled`].includes(String(e.status??``).toLowerCase()))&&e.healthy!==!1,cpaQuotaForAuth=(e,t)=>{let n=ZS(e),r=t||{};return n===`antigravity`?r.antigravity?.[e.name]:n===`claude`?r.claude?.[e.name]:n===`codex`?r.codex?.[e.name]:n===`gemini-cli`?r.geminiCli?.[e.name]:n===`kimi`?r.kimi?.[e.name]:n===`xai`?r.xai?.[e.name]:void 0},cpaQuotaSetterForType=(e,t)=>e===`antigravity`?t.setAntigravityQuota:e===`claude`?t.setClaudeQuota:e===`codex`?t.setCodexQuota:e===`gemini-cli`?t.setGeminiCliQuota:e===`kimi`?t.setKimiQuota:e===`xai`?t.setXaiQuota:null,cpaRefreshQuotaAccount=async(e,t,n)=>{let r=ZS(e),i=JS(r),a=cpaQuotaSetterForType(r,t);if(!r||!i||!a)return`skipped`;a(t=>({...t,[e.name]:i.buildLoadingState()}));try{let t=await i.fetchQuota(e,n);return a(n=>({...n,[e.name]:i.buildSuccessState(t)})),`success`}catch(t){let r=t instanceof Error?t.message:n(`common.unknown_error`),o=Cx(t);return a(t=>({...t,[e.name]:i.buildErrorState(r,o)})),`failed`}},cpaQuotaPositive=e=>{let t=Number(e);return Number.isFinite(t)&&t>0},cpaQuotaPercentAvailable=e=>e!=null&&e!==``&&(()=>{let t=Number(e);return Number.isFinite(t)&&t<100})(),cpaQuotaHasCapacity=e=>{if(!e||e.status!==`success`)return!1;let t=e.windows;if(Array.isArray(t))return t.length>0&&t.every(e=>cpaQuotaPercentAvailable(e.usedPercent));let n=e.groups;if(Array.isArray(n))return n.length>0&&n.every(e=>cpaQuotaPositive(e.remainingFraction));let r=e.buckets;if(Array.isArray(r))return r.length>0&&r.every(e=>e.remainingAmount!=null?cpaQuotaPositive(e.remainingAmount):e.remainingFraction!=null?cpaQuotaPositive(e.remainingFraction):!1);let i=e.rows;if(Array.isArray(i))return i.length>0&&i.every(e=>Number(e.limit)>0&&Number(e.used)<Number(e.limit));let a=e.billing;return a?a.usedPercent!=null?cpaQuotaPercentAvailable(a.usedPercent):!0:!1},cpaQuotaKnownBlocked=e=>!!e&&e.status===`success`&&!cpaQuotaHasCapacity(e),cpaStrictHealthyAuth=(e,t)=>{if(!cpaHealthyAuth(e))return!1;let n=ZS(e);if(!n)return!0;let r=cpaQuotaForAuth(e,t);return r?cpaQuotaHasCapacity(r):!0},hb="),
		},
		{
			old: []byte("[d,f]=(0,y.useState)(!1),[p,m]=(0,y.useState)(!1)"),
			new: []byte("[d,f]=(0,y.useState)(!1),[healthyOnly,setHealthyOnly]=(0,y.useState)(!1),[availableOnly,setAvailableOnly]=(0,y.useState)(!1),[quotaRefreshing,setQuotaRefreshing]=(0,y.useState)(!1),[p,m]=(0,y.useState)(!1)"),
		},
		{
			old: []byte("batchDelete:Te}=zS(),Ee=rC(F),{excluded:De,"),
			new: []byte("batchDelete:Te}=zS(),cpaAntigravityQuota=pp(e=>e.antigravityQuota),cpaClaudeQuota=pp(e=>e.claudeQuota),cpaCodexQuota=pp(e=>e.codexQuota),cpaGeminiCliQuota=pp(e=>e.geminiCliQuota),cpaKimiQuota=pp(e=>e.kimiQuota),cpaXaiQuota=pp(e=>e.xaiQuota),quotaState=(0,y.useMemo)(()=>({antigravity:cpaAntigravityQuota,claude:cpaClaudeQuota,codex:cpaCodexQuota,geminiCli:cpaGeminiCliQuota,kimi:cpaKimiQuota,xai:cpaXaiQuota}),[cpaAntigravityQuota,cpaClaudeQuota,cpaCodexQuota,cpaGeminiCliQuota,cpaKimiQuota,cpaXaiQuota]),setAntigravityQuota=pp(e=>e.setAntigravityQuota),setClaudeQuota=pp(e=>e.setClaudeQuota),setCodexQuota=pp(e=>e.setCodexQuota),setGeminiCliQuota=pp(e=>e.setGeminiCliQuota),setKimiQuota=pp(e=>e.setKimiQuota),setXaiQuota=pp(e=>e.setXaiQuota),quotaActions=(0,y.useMemo)(()=>({setAntigravityQuota:setAntigravityQuota,setClaudeQuota:setClaudeQuota,setCodexQuota:setCodexQuota,setGeminiCliQuota:setGeminiCliQuota,setKimiQuota:setKimiQuota,setXaiQuota:setXaiQuota}),[setAntigravityQuota,setClaudeQuota,setCodexQuota,setGeminiCliQuota,setKimiQuota,setXaiQuota]),Ee=rC(F),{excluded:De,"),
		},
		{
			old: []byte("batchDelete:Te}=dC(),Ee=kC(F),{excluded:De,"),
			new: []byte("batchDelete:Te}=dC(),cpaAntigravityQuota=_p(e=>e.antigravityQuota),cpaClaudeQuota=_p(e=>e.claudeQuota),cpaCodexQuota=_p(e=>e.codexQuota),cpaGeminiCliQuota=_p(e=>e.geminiCliQuota),cpaKimiQuota=_p(e=>e.kimiQuota),cpaXaiQuota=_p(e=>e.xaiQuota),quotaState=(0,y.useMemo)(()=>({antigravity:cpaAntigravityQuota,claude:cpaClaudeQuota,codex:cpaCodexQuota,geminiCli:cpaGeminiCliQuota,kimi:cpaKimiQuota,xai:cpaXaiQuota}),[cpaAntigravityQuota,cpaClaudeQuota,cpaCodexQuota,cpaGeminiCliQuota,cpaKimiQuota,cpaXaiQuota]),setAntigravityQuota=_p(e=>e.setAntigravityQuota),setClaudeQuota=_p(e=>e.setClaudeQuota),setCodexQuota=_p(e=>e.setCodexQuota),setGeminiCliQuota=_p(e=>e.setGeminiCliQuota),setKimiQuota=_p(e=>e.setKimiQuota),setXaiQuota=_p(e=>e.setXaiQuota),quotaActions=(0,y.useMemo)(()=>({setAntigravityQuota:setAntigravityQuota,setClaudeQuota:setClaudeQuota,setCodexQuota:setCodexQuota,setGeminiCliQuota:setGeminiCliQuota,setKimiQuota:setKimiQuota,setXaiQuota:setXaiQuota}),[setAntigravityQuota,setClaudeQuota,setCodexQuota,setGeminiCliQuota,setKimiQuota,setXaiQuota]),Ee=kC(F),{excluded:De,"),
		},
		{
			old: []byte("batchDelete:Te}=hC(),Ee=NC(F),{excluded:De,"),
			new: []byte("batchDelete:Te}=hC(),cpaAntigravityQuota=_p(e=>e.antigravityQuota),cpaClaudeQuota=_p(e=>e.claudeQuota),cpaCodexQuota=_p(e=>e.codexQuota),cpaGeminiCliQuota=_p(e=>e.geminiCliQuota),cpaKimiQuota=_p(e=>e.kimiQuota),cpaXaiQuota=_p(e=>e.xaiQuota),quotaState=(0,y.useMemo)(()=>({antigravity:cpaAntigravityQuota,claude:cpaClaudeQuota,codex:cpaCodexQuota,geminiCli:cpaGeminiCliQuota,kimi:cpaKimiQuota,xai:cpaXaiQuota}),[cpaAntigravityQuota,cpaClaudeQuota,cpaCodexQuota,cpaGeminiCliQuota,cpaKimiQuota,cpaXaiQuota]),setAntigravityQuota=_p(e=>e.setAntigravityQuota),setClaudeQuota=_p(e=>e.setClaudeQuota),setCodexQuota=_p(e=>e.setCodexQuota),setGeminiCliQuota=_p(e=>e.setGeminiCliQuota),setKimiQuota=_p(e=>e.setKimiQuota),setXaiQuota=_p(e=>e.setXaiQuota),quotaActions=(0,y.useMemo)(()=>({setAntigravityQuota:setAntigravityQuota,setClaudeQuota:setClaudeQuota,setCodexQuota:setCodexQuota,setGeminiCliQuota:setGeminiCliQuota,setKimiQuota:setKimiQuota,setXaiQuota:setXaiQuota}),[setAntigravityQuota,setClaudeQuota,setCodexQuota,setGeminiCliQuota,setKimiQuota,setXaiQuota]),Ee=NC(F),{excluded:De,"),
		},
		{
			old: []byte("ft=(0,y.useMemo)(()=>F.filter(e=>!(l&&!qy(e)||d&&e.disabled!==!0)),[d,F,l]),pt="),
			new: []byte("ft=(0,y.useMemo)(()=>F.filter(e=>!(l&&!qy(e)||d&&e.disabled!==!0||healthyOnly&&!cpaHealthyAuth(e)||availableOnly&&!cpaStrictHealthyAuth(e,quotaState))),[d,F,l,healthyOnly,availableOnly,quotaState]),pt="),
		},
		{
			old: []byte("ft=(0,y.useMemo)(()=>F.filter(e=>!(l&&!ub(e)||d&&e.disabled!==!0)),[d,F,l]),pt="),
			new: []byte("ft=(0,y.useMemo)(()=>F.filter(e=>!(l&&!ub(e)||d&&e.disabled!==!0||healthyOnly&&!cpaHealthyAuth(e)||availableOnly&&!cpaStrictHealthyAuth(e,quotaState))),[d,F,l,healthyOnly,availableOnly,quotaState]),pt="),
		},
		{
			old: []byte("ft=(0,y.useMemo)(()=>F.filter(e=>!(l&&!mb(e)||d&&e.disabled!==!0)),[d,F,l]),pt="),
			new: []byte("ft=(0,y.useMemo)(()=>F.filter(e=>!(l&&!mb(e)||d&&e.disabled!==!0||healthyOnly&&!cpaHealthyAuth(e)||availableOnly&&!cpaStrictHealthyAuth(e,quotaState))),[d,F,l,healthyOnly,availableOnly,quotaState]),pt="),
		},
		{
			old: []byte("function SS(e){let{t}=Yo(),{file:n,compact:r,selected:i,resolvedTheme:a,disableControls:o,deleting:s,statusUpdating:c,quotaFilterType:l,statusBarCache:u,onShowModels:d,onDownload:f,onOpenPrefixProxyEditor:p,onDelete:m,onToggleStatus:h,onToggleSelect:g}=e,"),
			new: []byte("function SS(e){let{t}=Yo(),{file:n,compact:r,selected:i,resolvedTheme:a,disableControls:o,deleting:s,statusUpdating:c,quotaFilterType:l,quotaState:quotaState,statusBarCache:u,onShowModels:d,onDownload:f,onOpenPrefixProxyEditor:p,onDelete:m,onToggleStatus:h,onToggleSelect:g}=e,"),
		},
		{
			old: []byte("function JS(e){let{t}=Xo(),{file:n,compact:r,selected:i,resolvedTheme:a,disableControls:o,deleting:s,statusUpdating:c,quotaFilterType:l,statusBarCache:u,onShowModels:d,onDownload:f,onOpenPrefixProxyEditor:p,onDelete:m,onToggleStatus:h,onToggleSelect:g}=e,"),
			new: []byte("function JS(e){let{t}=Xo(),{file:n,compact:r,selected:i,resolvedTheme:a,disableControls:o,deleting:s,statusUpdating:c,quotaFilterType:l,quotaState:quotaState,statusBarCache:u,onShowModels:d,onDownload:f,onOpenPrefixProxyEditor:p,onDelete:m,onToggleStatus:h,onToggleSelect:g}=e,"),
		},
		{
			old: []byte("function QS(e){let{t}=Xo(),{file:n,compact:r,selected:i,resolvedTheme:a,disableControls:o,deleting:s,statusUpdating:c,quotaFilterType:l,statusBarCache:u,onShowModels:d,onDownload:f,onOpenPrefixProxyEditor:p,onDelete:m,onToggleStatus:h,onToggleSelect:g}=e,"),
			new: []byte("function QS(e){let{t}=Xo(),{file:n,compact:r,selected:i,resolvedTheme:a,disableControls:o,deleting:s,statusUpdating:c,quotaFilterType:l,quotaState:quotaState,statusBarCache:u,onShowModels:d,onDownload:f,onOpenPrefixProxyEditor:p,onDelete:m,onToggleStatus:h,onToggleSelect:g}=e,"),
		},
		{
			old: []byte("T=l&&xS(n)===l?l:null,E=!!T&&!y&&!r,D=T===`antigravity`?W.antigravityCard:T===`claude`?W.claudeCard:T===`codex`?W.codexCard:T===`gemini-cli`?W.geminiCliCard:T===`kimi`?W.kimiCard:T===`xai`?W.xaiCard:``"),
			new: []byte("T=l&&xS(n)===l?l:null,cpaCardQuotaType=xS(n),E=!!cpaCardQuotaType&&!y&&!r,D=T===`antigravity`?W.antigravityCard:T===`claude`?W.claudeCard:T===`codex`?W.codexCard:T===`gemini-cli`?W.geminiCliCard:T===`kimi`?W.kimiCard:T===`xai`?W.xaiCard:``"),
		},
		{
			old: []byte("T=l&&qS(n)===l?l:null,E=!!T&&!y&&!r,D=T===`antigravity`?U.antigravityCard:T===`claude`?U.claudeCard:T===`codex`?U.codexCard:T===`gemini-cli`?U.geminiCliCard:T===`kimi`?U.kimiCard:T===`xai`?U.xaiCard:``"),
			new: []byte("T=l&&qS(n)===l?l:null,cpaCardQuotaType=qS(n),E=!!cpaCardQuotaType&&!y&&!r,D=T===`antigravity`?U.antigravityCard:T===`claude`?U.claudeCard:T===`codex`?U.codexCard:T===`gemini-cli`?U.geminiCliCard:T===`kimi`?U.kimiCard:T===`xai`?U.xaiCard:``"),
		},
		{
			old: []byte("T=l&&ZS(n)===l?l:null,E=!!T&&!y&&!r,D=T===`antigravity`?U.antigravityCard:T===`claude`?U.claudeCard:T===`codex`?U.codexCard:T===`gemini-cli`?U.geminiCliCard:T===`kimi`?U.kimiCard:T===`xai`?U.xaiCard:``"),
			new: []byte("T=l&&ZS(n)===l?l:null,cpaCardQuotaType=ZS(n),E=!!cpaCardQuotaType&&!y&&!r,D=T===`antigravity`?U.antigravityCard:T===`claude`?U.claudeCard:T===`codex`?U.codexCard:T===`gemini-cli`?U.geminiCliCard:T===`kimi`?U.kimiCard:T===`xai`?U.xaiCard:``"),
		},
		{
			old: []byte("A=Ky(n),j=!!A&&!bS.has(A.toLowerCase()),ee=Zy(n.priority??n.priority),M=typeof n.note==`string`?n.note.trim():``,N=y?t(`auth_files.type_virtual`)||`虚拟认证文件`:n.disabled?t(`auth_files.health_status_disabled`):t(j?`auth_files.health_status_warning`:A?`auth_files.health_status_healthy`:`auth_files.status_toggle_label`),te=y?W.stateBadgeVirtual:n.disabled?W.stateBadgeDisabled:j?W.stateBadgeWarning:W.stateBadgeActive;return"),
			new: []byte("A=Ky(n),j=!!A&&!bS.has(A.toLowerCase()),quotaBlocked=cpaQuotaKnownBlocked(cpaQuotaForAuth(n,quotaState)),authUnavailable=n.unavailable===!0||n.limited===!0||n.healthy===!1||String(n.status??``).toLowerCase()===`error`||quotaBlocked,ee=Zy(n.priority??n.priority),M=typeof n.note==`string`?n.note.trim():``,N=y?t(`auth_files.type_virtual`)||`虚拟认证文件`:n.disabled?t(`auth_files.health_status_disabled`):authUnavailable?t(`auth_files.health_status_warning`):t(j?`auth_files.health_status_warning`:A?`auth_files.health_status_healthy`:`auth_files.status_toggle_label`),te=y?W.stateBadgeVirtual:n.disabled?W.stateBadgeDisabled:authUnavailable||j?W.stateBadgeWarning:W.stateBadgeActive;return"),
		},
		{
			old: []byte("A=lb(n),ee=!!A&&!KS.has(A.toLowerCase()),j=mb(n.priority??n.priority),M=typeof n.note==`string`?n.note.trim():``,N=y?t(`auth_files.type_virtual`)||`虚拟认证文件`:n.disabled?t(`auth_files.health_status_disabled`):t(ee?`auth_files.health_status_warning`:A?`auth_files.health_status_healthy`:`auth_files.status_toggle_label`),te=y?U.stateBadgeVirtual:n.disabled?U.stateBadgeDisabled:ee?U.stateBadgeWarning:U.stateBadgeActive;return"),
			new: []byte("A=lb(n),ee=!!A&&!KS.has(A.toLowerCase()),quotaBlocked=cpaQuotaKnownBlocked(cpaQuotaForAuth(n,quotaState)),authUnavailable=n.unavailable===!0||n.limited===!0||n.healthy===!1||String(n.status??``).toLowerCase()===`error`||quotaBlocked,j=mb(n.priority??n.priority),M=typeof n.note==`string`?n.note.trim():``,N=y?t(`auth_files.type_virtual`)||`虚拟认证文件`:n.disabled?t(`auth_files.health_status_disabled`):authUnavailable?t(`auth_files.health_status_warning`):t(ee?`auth_files.health_status_warning`:A?`auth_files.health_status_healthy`:`auth_files.status_toggle_label`),te=y?U.stateBadgeVirtual:n.disabled?U.stateBadgeDisabled:authUnavailable||ee?U.stateBadgeWarning:U.stateBadgeActive;return"),
		},
		{
			old: []byte("A=pb(n),ee=!!A&&!XS.has(A.toLowerCase()),j=vb(n.priority??n.priority),M=typeof n.note==`string`?n.note.trim():``,N=y?t(`auth_files.type_virtual`)||`虚拟认证文件`:n.disabled?t(`auth_files.health_status_disabled`):t(ee?`auth_files.health_status_warning`:A?`auth_files.health_status_healthy`:`auth_files.status_toggle_label`),te=y?U.stateBadgeVirtual:n.disabled?U.stateBadgeDisabled:ee?U.stateBadgeWarning:U.stateBadgeActive;return"),
			new: []byte("A=pb(n),ee=!!A&&!XS.has(A.toLowerCase()),quotaBlocked=cpaQuotaKnownBlocked(cpaQuotaForAuth(n,quotaState)),authUnavailable=n.unavailable===!0||n.limited===!0||n.healthy===!1||String(n.status??``).toLowerCase()===`error`||quotaBlocked,j=vb(n.priority??n.priority),M=typeof n.note==`string`?n.note.trim():``,N=y?t(`auth_files.type_virtual`)||`虚拟认证文件`:n.disabled?t(`auth_files.health_status_disabled`):authUnavailable?t(`auth_files.health_status_warning`):t(ee?`auth_files.health_status_warning`:A?`auth_files.health_status_healthy`:`auth_files.status_toggle_label`),te=y?U.stateBadgeVirtual:n.disabled?U.stateBadgeDisabled:authUnavailable||ee?U.stateBadgeWarning:U.stateBadgeActive;return"),
		},
		{
			old: []byte("E&&T&&(0,I.jsx)(yS,{file:n,quotaType:T,disableControls:o})"),
			new: []byte("E&&cpaCardQuotaType&&(0,I.jsx)(yS,{file:n,quotaType:cpaCardQuotaType,disableControls:o})"),
		},
		{
			old: []byte("E&&T&&(0,I.jsx)(GS,{file:n,quotaType:T,disableControls:o})"),
			new: []byte("E&&cpaCardQuotaType&&(0,I.jsx)(GS,{file:n,quotaType:cpaCardQuotaType,disableControls:o})"),
		},
		{
			old: []byte("E&&T&&(0,I.jsx)(YS,{file:n,quotaType:T,disableControls:o})"),
			new: []byte("E&&cpaCardQuotaType&&(0,I.jsx)(YS,{file:n,quotaType:cpaCardQuotaType,disableControls:o})"),
		},
		{
			old: []byte("mt=(0,y.useMemo)(()=>{let e={all:ft.length};return ft.forEach(t=>{let n=Wy(String(t.type??t.provider??``));n&&(e[n]=(e[n]||0)+1)}),e},[ft])"),
			new: []byte("mt=(0,y.useMemo)(()=>{let e={all:0},t=F.filter(e=>!(l&&!qy(e)||d&&e.disabled!==!0||healthyOnly&&!cpaHealthyAuth(e)||availableOnly&&!cpaStrictHealthyAuth(e,quotaState)));return e.all=t.length,t.forEach(t=>{let n=Wy(String(t.type??t.provider??``));n&&(e[n]=(e[n]||0)+1)}),e},[F,l,d,healthyOnly,availableOnly,quotaState])"),
		},
		{
			old: []byte("mt=(0,y.useMemo)(()=>{let e={all:ft.length};return ft.forEach(t=>{let n=sb(String(t.type??t.provider??``));n&&(e[n]=(e[n]||0)+1)}),e},[ft])"),
			new: []byte("mt=(0,y.useMemo)(()=>{let e={all:0},t=F.filter(e=>!(l&&!ub(e)||d&&e.disabled!==!0||healthyOnly&&!cpaHealthyAuth(e)||availableOnly&&!cpaStrictHealthyAuth(e,quotaState)));return e.all=t.length,t.forEach(t=>{let n=sb(String(t.type??t.provider??``));n&&(e[n]=(e[n]||0)+1)}),e},[F,l,d,healthyOnly,availableOnly,quotaState])"),
		},
		{
			old: []byte("mt=(0,y.useMemo)(()=>{let e={all:ft.length};return ft.forEach(t=>{let n=db(String(t.type??t.provider??``));n&&(e[n]=(e[n]||0)+1)}),e},[ft])"),
			new: []byte("mt=(0,y.useMemo)(()=>{let e={all:0},t=F.filter(e=>!(l&&!mb(e)||d&&e.disabled!==!0||healthyOnly&&!cpaHealthyAuth(e)||availableOnly&&!cpaStrictHealthyAuth(e,quotaState)));return e.all=t.length,t.forEach(t=>{let n=db(String(t.type??t.provider??``));n&&(e[n]=(e[n]||0)+1)}),e},[F,l,d,healthyOnly,availableOnly,quotaState])"),
		},
		{
			old: []byte("Mt=(0,I.jsxs)(`div`,{className:W.titleWrapper,children:[(0,I.jsx)(`span`,{children:e(`auth_files.title_section`)}),F.length>0&&(0,I.jsx)(`span`,{className:W.countBadge,children:F.length})]}),Nt="),
			new: []byte("Mt=(0,I.jsxs)(`div`,{className:W.titleWrapper,children:[(0,I.jsx)(`span`,{children:e(`auth_files.title_section`)}),vt.length>0&&(0,I.jsx)(`span`,{className:W.countBadge,children:vt.length})]}),Nt="),
		},
		{
			old: []byte("Mt=(0,I.jsxs)(`div`,{className:U.titleWrapper,children:[(0,I.jsx)(`span`,{children:e(`auth_files.title_section`)}),F.length>0&&(0,I.jsx)(`span`,{className:U.countBadge,children:F.length})]}),Nt="),
			new: []byte("Mt=(0,I.jsxs)(`div`,{className:U.titleWrapper,children:[(0,I.jsx)(`span`,{children:e(`auth_files.title_section`)}),vt.length>0&&(0,I.jsx)(`span`,{className:U.countBadge,children:vt.length})]}),Nt="),
		},
		{
			old: []byte("vt=(0,y.useMemo)(()=>{let e=[..._t];return D===`default`?e.sort((e,t)=>{let n=Wy(String(e.provider??e.type??`unknown`)),r=Wy(String(t.provider??t.type??`unknown`)),i=n.localeCompare(r);return i===0?e.name.localeCompare(t.name):i}):D===`az`?e.sort((e,t)=>e.name.localeCompare(t.name)):D===`priority`&&e.sort((e,t)=>{let n=Zy(e.priority??e.priority)??0;return(Zy(t.priority??t.priority)??0)-n}),e},[_t,D])"),
			new: []byte("vt=(0,y.useMemo)(()=>{let e=[..._t];return D===`az`?e.sort((e,t)=>e.name.localeCompare(t.name)):D===`priority`&&e.sort((e,t)=>{let n=Zy(e.priority??e.priority)??0,r=(Zy(t.priority??t.priority)??0)-n;return r!==0?r:(Zy(e.order)??0)-(Zy(t.order)??0)}),e},[_t,D])"),
		},
		{
			old: []byte("vt=(0,y.useMemo)(()=>{let e=[..._t];return D===`default`?e.sort((e,t)=>{let n=sb(String(e.provider??e.type??`unknown`)),r=sb(String(t.provider??t.type??`unknown`)),i=n.localeCompare(r);return i===0?e.name.localeCompare(t.name):i}):D===`az`?e.sort((e,t)=>e.name.localeCompare(t.name)):D===`priority`&&e.sort((e,t)=>{let n=mb(e.priority)??0;return(mb(t.priority)??0)-n}),e},[_t,D])"),
			new: []byte("vt=(0,y.useMemo)(()=>{let e=[..._t];return D===`az`?e.sort((e,t)=>e.name.localeCompare(t.name)):D===`priority`&&e.sort((e,t)=>{let n=mb(e.priority)??0,r=(mb(t.priority)??0)-n;return r!==0?r:(mb(e.order)??0)-(mb(t.order)??0)}),e},[_t,D])"),
		},
		{
			old: []byte("vt=(0,y.useMemo)(()=>{let e=[..._t];return D===`default`?e.sort((e,t)=>{let n=db(String(e.provider??e.type??`unknown`)),r=db(String(t.provider??t.type??`unknown`)),i=n.localeCompare(r);return i===0?e.name.localeCompare(t.name):i}):D===`az`?e.sort((e,t)=>e.name.localeCompare(t.name)):D===`priority`&&e.sort((e,t)=>{let n=vb(e.priority)??0;return(vb(t.priority)??0)-n}),e},[_t,D])"),
			new: []byte("vt=(0,y.useMemo)(()=>{let e=[..._t];return D===`az`?e.sort((e,t)=>e.name.localeCompare(t.name)):D===`priority`&&e.sort((e,t)=>{let n=vb(e.priority)??0,r=(vb(t.priority)??0)-n;return r!==0?r:(vb(e.order)??0)-(vb(t.order)??0)}),e},[_t,D])"),
		},
		{
			old: []byte("checked:d,onChange:e=>{f(e),v(1)},ariaLabel:e(`auth_files.disabled_filter_only`),label:(0,I.jsx)(`span`,{className:W.filterToggleLabel,children:e(`auth_files.disabled_filter_only`)})})}),(0,I.jsx)(`div`,{className:W.filterToggleCard,children:(0,I.jsx)(P_,{checked:p,onChange:e=>m(e),ariaLabel:e(`auth_files.compact_mode_label`)"),
			new: []byte("checked:d,onChange:e=>{f(e),v(1)},ariaLabel:e(`auth_files.disabled_filter_only`),label:(0,I.jsx)(`span`,{className:W.filterToggleLabel,children:e(`auth_files.disabled_filter_only`)})})}),(0,I.jsx)(`div`,{className:W.filterToggleCard,children:(0,I.jsx)(P_,{checked:healthyOnly,onChange:e=>{setHealthyOnly(e),v(1)},ariaLabel:e(`auth_files.healthy_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u8d26\u53f7`}),label:(0,I.jsx)(`span`,{className:W.filterToggleLabel,children:e(`auth_files.healthy_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u8d26\u53f7`})})})}),(0,I.jsx)(`div`,{className:W.filterToggleCard,children:(0,I.jsx)(P_,{checked:availableOnly,onChange:e=>{setAvailableOnly(e),v(1)},ariaLabel:e(`auth_files.available_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u672a\u9650\u6d41`}),label:(0,I.jsx)(`span`,{className:W.filterToggleLabel,children:e(`auth_files.available_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u672a\u9650\u6d41`})})})}),(0,I.jsx)(`div`,{className:W.filterToggleCard,children:(0,I.jsx)(P_,{checked:p,onChange:e=>m(e),ariaLabel:e(`auth_files.compact_mode_label`)"),
		},
		{
			old: []byte("checked:d,onChange:e=>{f(e),v(1)},ariaLabel:e(`auth_files.disabled_filter_only`),label:(0,I.jsx)(`span`,{className:U.filterToggleLabel,children:e(`auth_files.disabled_filter_only`)})})}),(0,I.jsx)(`div`,{className:U.filterToggleCard,children:(0,I.jsx)(ev,{checked:p"),
			new: []byte("checked:d,onChange:e=>{f(e),v(1)},ariaLabel:e(`auth_files.disabled_filter_only`),label:(0,I.jsx)(`span`,{className:U.filterToggleLabel,children:e(`auth_files.disabled_filter_only`)})})}),(0,I.jsx)(`div`,{className:U.filterToggleCard,children:(0,I.jsx)(ev,{checked:healthyOnly,onChange:e=>{setHealthyOnly(e),v(1)},ariaLabel:e(`auth_files.healthy_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u8d26\u53f7`}),label:(0,I.jsx)(`span`,{className:U.filterToggleLabel,children:e(`auth_files.healthy_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u8d26\u53f7`})})})}),(0,I.jsx)(`div`,{className:U.filterToggleCard,children:(0,I.jsx)(ev,{checked:availableOnly,onChange:e=>{setAvailableOnly(e),v(1)},ariaLabel:e(`auth_files.available_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u672a\u9650\u6d41`}),label:(0,I.jsx)(`span`,{className:U.filterToggleLabel,children:e(`auth_files.available_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u672a\u9650\u6d41`})})})}),(0,I.jsx)(`div`,{className:U.filterToggleCard,children:(0,I.jsx)(ev,{checked:p"),
		},
		{
			old: []byte("checked:d,onChange:e=>{f(e),v(1)},ariaLabel:e(`auth_files.disabled_filter_only`),label:(0,I.jsx)(`span`,{className:U.filterToggleLabel,children:e(`auth_files.disabled_filter_only`)})})}),(0,I.jsx)(`div`,{className:U.filterToggleCard,children:(0,I.jsx)(iv,{checked:p"),
			new: []byte("checked:d,onChange:e=>{f(e),v(1)},ariaLabel:e(`auth_files.disabled_filter_only`),label:(0,I.jsx)(`span`,{className:U.filterToggleLabel,children:e(`auth_files.disabled_filter_only`)})})}),(0,I.jsx)(`div`,{className:U.filterToggleCard,children:(0,I.jsx)(iv,{checked:healthyOnly,onChange:e=>{setHealthyOnly(e),v(1)},ariaLabel:e(`auth_files.healthy_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u8d26\u53f7`}),label:(0,I.jsx)(`span`,{className:U.filterToggleLabel,children:e(`auth_files.healthy_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u8d26\u53f7`})})})}),(0,I.jsx)(`div`,{className:U.filterToggleCard,children:(0,I.jsx)(iv,{checked:availableOnly,onChange:e=>{setAvailableOnly(e),v(1)},ariaLabel:e(`auth_files.available_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u672a\u9650\u6d41`}),label:(0,I.jsx)(`span`,{className:U.filterToggleLabel,children:e(`auth_files.available_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u672a\u9650\u6d41`})})})}),(0,I.jsx)(`div`,{className:U.filterToggleCard,children:(0,I.jsx)(iv,{checked:p"),
		},
		{
			old: []byte("At=(0,y.useCallback)(e=>{let t=(e||(s===`all`?``:String(s))).trim(),n=new URLSearchParams;t&&n.set(`provider`,t);let r=n.toString();o(`/auth-files/oauth-model-alias${r?`?${r}`:``}`,{state:{fromAuthFiles:!0}})},[s,o]);(0,y.useLayoutEffect)"),
			new: []byte("At=(0,y.useCallback)(e=>{let t=(e||(s===`all`?``:String(s))).trim(),n=new URLSearchParams;t&&n.set(`provider`,t);let r=n.toString();o(`/auth-files/oauth-model-alias${r?`?${r}`:``}`,{state:{fromAuthFiles:!0}})},[s,o]),refreshAllQuota=(0,y.useCallback)(async()=>{if(nt||quotaRefreshing)return;let n=F.filter(e=>!tb(e)&&!e.disabled&&xS(e));if(n.length===0){t(e(`auth_files.quota_refresh_all_empty`,{defaultValue:`\u6ca1\u6709\u53ef\u5237\u65b0\u7684\u989d\u5ea6\u8d26\u53f7`}),`warning`);return}setQuotaRefreshing(!0);let r=0,i=0;try{for(let a=0;a<n.length;a+=6){let o=await Promise.allSettled(n.slice(a,a+6).map(t=>cpaRefreshQuotaAccount(t,quotaActions,e)));o.forEach(e=>{let t=e.status===`fulfilled`?e.value:`failed`;t===`success`?r++:t===`failed`&&i++})}i===0?t(e(`auth_files.quota_refresh_all_success`,{count:r,defaultValue:`\u5df2\u5237\u65b0 ${r} \u4e2a\u8d26\u53f7\u989d\u5ea6`}),`success`):t(e(`auth_files.quota_refresh_all_partial`,{success:r,failed:i,defaultValue:`\u989d\u5ea6\u5237\u65b0\u5b8c\u6210\uff1a\u6210\u529f ${r} \u4e2a\uff0c\u5931\u8d25 ${i} \u4e2a`}),`warning`)}finally{setQuotaRefreshing(!1)}} ,[nt,quotaRefreshing,F,quotaActions,t,e]);(0,y.useLayoutEffect)"),
		},
		{
			old: []byte("At=(0,y.useCallback)(e=>{let t=(e||(s===`all`?``:String(s))).trim(),n=new URLSearchParams;t&&n.set(`provider`,t);let r=n.toString();o(`/auth-files/oauth-model-alias${r?`?${r}`:``}`,{state:{fromAuthFiles:!0}})},[s,o]);By(M,`--auth-files-action-bar-height`,k)"),
			new: []byte("At=(0,y.useCallback)(e=>{let t=(e||(s===`all`?``:String(s))).trim(),n=new URLSearchParams;t&&n.set(`provider`,t);let r=n.toString();o(`/auth-files/oauth-model-alias${r?`?${r}`:``}`,{state:{fromAuthFiles:!0}})},[s,o]),refreshAllQuota=(0,y.useCallback)(async()=>{if(nt||quotaRefreshing)return;let n=F.filter(e=>!vb(e)&&!e.disabled&&qS(e));if(n.length===0){t(e(`auth_files.quota_refresh_all_empty`,{defaultValue:`\u6ca1\u6709\u53ef\u5237\u65b0\u7684\u989d\u5ea6\u8d26\u53f7`}),`warning`);return}setQuotaRefreshing(!0);let r=0,i=0;try{for(let a=0;a<n.length;a+=6){let o=await Promise.allSettled(n.slice(a,a+6).map(t=>cpaRefreshQuotaAccount(t,quotaActions,e)));o.forEach(e=>{let t=e.status===`fulfilled`?e.value:`failed`;t===`success`?r++:t===`failed`&&i++})}i===0?t(e(`auth_files.quota_refresh_all_success`,{count:r,defaultValue:`\u5df2\u5237\u65b0 ${r} \u4e2a\u8d26\u53f7\u989d\u5ea6`}),`success`):t(e(`auth_files.quota_refresh_all_partial`,{success:r,failed:i,defaultValue:`\u989d\u5ea6\u5237\u65b0\u5b8c\u6210\uff1a\u6210\u529f ${r} \u4e2a\uff0c\u5931\u8d25 ${i} \u4e2a`}),`warning`)}finally{setQuotaRefreshing(!1)}} ,[nt,quotaRefreshing,F,quotaActions,t,e]);By(M,`--auth-files-action-bar-height`,k)"),
		},
		{
			old: []byte("At=(0,y.useCallback)(e=>{let t=(e||(s===`all`?``:String(s))).trim(),n=new URLSearchParams;t&&n.set(`provider`,t);let r=n.toString();o(`/auth-files/oauth-model-alias${r?`?${r}`:``}`,{state:{fromAuthFiles:!0}})},[s,o]);Wy(M,`--auth-files-action-bar-height`,k)"),
			new: []byte("At=(0,y.useCallback)(e=>{let t=(e||(s===`all`?``:String(s))).trim(),n=new URLSearchParams;t&&n.set(`provider`,t);let r=n.toString();o(`/auth-files/oauth-model-alias${r?`?${r}`:``}`,{state:{fromAuthFiles:!0}})},[s,o]),refreshAllQuota=(0,y.useCallback)(async()=>{if(nt||quotaRefreshing)return;let n=F.filter(e=>!Sb(e)&&!e.disabled&&ZS(e));if(n.length===0){t(e(`auth_files.quota_refresh_all_empty`,{defaultValue:`\u6ca1\u6709\u53ef\u5237\u65b0\u7684\u989d\u5ea6\u8d26\u53f7`}),`warning`);return}setQuotaRefreshing(!0);let r=0,i=0;try{for(let a=0;a<n.length;a+=6){let o=await Promise.allSettled(n.slice(a,a+6).map(t=>cpaRefreshQuotaAccount(t,quotaActions,e)));o.forEach(e=>{let t=e.status===`fulfilled`?e.value:`failed`;t===`success`?r++:t===`failed`&&i++})}i===0?t(e(`auth_files.quota_refresh_all_success`,{count:r,defaultValue:`\u5df2\u5237\u65b0 ${r} \u4e2a\u8d26\u53f7\u989d\u5ea6`}),`success`):t(e(`auth_files.quota_refresh_all_partial`,{success:r,failed:i,defaultValue:`\u989d\u5ea6\u5237\u65b0\u5b8c\u6210\uff1a\u6210\u529f ${r} \u4e2a\uff0c\u5931\u8d25 ${i} \u4e2a`}),`warning`)}finally{setQuotaRefreshing(!1)}} ,[nt,quotaRefreshing,F,quotaActions,t,e]);Wy(M,`--auth-files-action-bar-height`,k)"),
		},
		{
			old: []byte("children:[(0,I.jsx)(L,{variant:`secondary`,size:`sm`,onClick:ut,disabled:ie,children:e(`common.refresh`)}),(0,I.jsx)(L,{size:`sm`,onClick:pe,disabled:nt||oe,loading:oe,children:e(`auth_files.upload_button`)})"),
			new: []byte("children:[(0,I.jsx)(L,{variant:`secondary`,size:`sm`,onClick:ut,disabled:ie,children:e(`common.refresh`)}),(0,I.jsx)(L,{variant:`secondary`,size:`sm`,onClick:refreshAllQuota,disabled:nt||quotaRefreshing||ie,loading:quotaRefreshing,children:e(`auth_files.quota_refresh_all`,{defaultValue:`\u5237\u65b0\u5168\u90e8\u989d\u5ea6`})}),(0,I.jsx)(L,{size:`sm`,onClick:pe,disabled:nt||oe,loading:oe,children:e(`auth_files.upload_button`)})"),
		},
		{
			old: []byte("children:St.map(e=>(0,I.jsx)(SS,{file:e,compact:p,selected:ne.has(e.name),resolvedTheme:r,disableControls:nt,deleting:se,statusUpdating:le,quotaFilterType:it,statusBarCache:Ee,onShowModels:qe,onDownload:_e,onOpenPrefixProxyEditor:Qe,onDelete:he,onToggleStatus:ve,onToggleSelect:ye},e.name))}"),
			new: []byte("children:St.map(e=>(0,I.jsx)(SS,{file:e,compact:p,selected:ne.has(e.name),resolvedTheme:r,disableControls:nt,deleting:se,statusUpdating:le,quotaFilterType:it,quotaState:quotaState,statusBarCache:Ee,onShowModels:qe,onDownload:_e,onOpenPrefixProxyEditor:Qe,onDelete:he,onToggleStatus:ve,onToggleSelect:ye},e.name))}"),
		},
		{
			old: []byte("children:St.map(e=>(0,I.jsx)(JS,{file:e,compact:p,selected:ne.has(e.name),resolvedTheme:r,disableControls:nt,deleting:se,statusUpdating:le,quotaFilterType:it,statusBarCache:Ee,onShowModels:qe,onDownload:_e,onOpenPrefixProxyEditor:Qe,onDelete:he,onToggleStatus:ve,onToggleSelect:ye},e.name))}"),
			new: []byte("children:St.map(e=>(0,I.jsx)(JS,{file:e,compact:p,selected:ne.has(e.name),resolvedTheme:r,disableControls:nt,deleting:se,statusUpdating:le,quotaFilterType:it,quotaState:quotaState,statusBarCache:Ee,onShowModels:qe,onDownload:_e,onOpenPrefixProxyEditor:Qe,onDelete:he,onToggleStatus:ve,onToggleSelect:ye},e.name))}"),
		},
		{
			old: []byte("children:St.map(e=>(0,I.jsx)(QS,{file:e,compact:p,selected:ne.has(e.name),resolvedTheme:r,disableControls:nt,deleting:se,statusUpdating:le,quotaFilterType:it,statusBarCache:Ee,onShowModels:qe,onDownload:_e,onOpenPrefixProxyEditor:Qe,onDelete:he,onToggleStatus:ve,onToggleSelect:ye},e.name))}"),
			new: []byte("children:St.map(e=>(0,I.jsx)(QS,{file:e,compact:p,selected:ne.has(e.name),resolvedTheme:r,disableControls:nt,deleting:se,statusUpdating:le,quotaFilterType:it,quotaState:quotaState,statusBarCache:Ee,onShowModels:qe,onDownload:_e,onOpenPrefixProxyEditor:Qe,onDelete:he,onToggleStatus:ve,onToggleSelect:ye},e.name))}"),
		},
		{
			old: []byte("let{filter:o,problemOnly:s,disabledOnly:c,onResetFilterToAll:l,onResetProblemOnly:u,onResetDisabledOnly:d}=a,f=o!==`all`,p=s===!0,h=c===!0,g="),
			new: []byte("let{filter:o,problemOnly:s,disabledOnly:c,healthyOnly:healthyOnly,availableOnly:availableOnly,quotaState:quotaState,onResetFilterToAll:l,onResetProblemOnly:u,onResetDisabledOnly:d,onResetHealthyOnly:resetHealthyOnly,onResetAvailableOnly:resetAvailableOnly}=a,f=o!==`all`,p=s===!0,h=c===!0,healthyResultOnly=healthyOnly===!0,availableResultOnly=availableOnly===!0,g="),
		},
		{
			old: []byte(";h?_=e(`auth_files.delete_filtered_result_confirm`):p?"),
			new: []byte(";(h||healthyResultOnly||availableResultOnly)?_=e(`auth_files.delete_filtered_result_confirm`):p?"),
		},
		{
			old: []byte("if(!f&&!p&&!h)await Zh.deleteAll()"),
			new: []byte("if(!f&&!p&&!h&&!healthyResultOnly&&!availableResultOnly)await Zh.deleteAll()"),
		},
		{
			old: []byte("let n=r.filter(e=>!(tb(e)||f&&Wy(String(e.type??e.provider??``))!==o||p&&!qy(e)||h&&e.disabled!==!0));"),
			new: []byte("let n=r.filter(e=>!(tb(e)||f&&Wy(String(e.type??e.provider??``))!==o||p&&!qy(e)||h&&e.disabled!==!0||healthyResultOnly&&!cpaHealthyAuth(e)||availableResultOnly&&!cpaStrictHealthyAuth(e,quotaState)));"),
		},
		{
			old: []byte("let n=r.filter(e=>!(vb(e)||f&&sb(String(e.type??e.provider??``))!==o||p&&!ub(e)||h&&e.disabled!==!0));"),
			new: []byte("let n=r.filter(e=>!(vb(e)||f&&sb(String(e.type??e.provider??``))!==o||p&&!ub(e)||h&&e.disabled!==!0||healthyResultOnly&&!cpaHealthyAuth(e)||availableResultOnly&&!cpaStrictHealthyAuth(e,quotaState)));"),
		},
		{
			old: []byte("let n=r.filter(e=>!(Sb(e)||f&&db(String(e.type??e.provider??``))!==o||p&&!mb(e)||h&&e.disabled!==!0));"),
			new: []byte("let n=r.filter(e=>!(Sb(e)||f&&db(String(e.type??e.provider??``))!==o||p&&!mb(e)||h&&e.disabled!==!0||healthyResultOnly&&!cpaHealthyAuth(e)||availableResultOnly&&!cpaStrictHealthyAuth(e,quotaState)));"),
		},
		{
			old: []byte("h?n=e(`auth_files.delete_filtered_result_none`):p&&"),
			new: []byte("(h||healthyResultOnly||availableResultOnly)?n=e(`auth_files.delete_filtered_result_none`):p&&"),
		},
		{
			old: []byte("s===0&&h?t(e(`auth_files.delete_filtered_result_success`,{count:a}),`success`):"),
			new: []byte("s===0&&(h||healthyResultOnly||availableResultOnly)?t(e(`auth_files.delete_filtered_result_success`,{count:a}),`success`):"),
		},
		{
			old: []byte("t(h?e(`auth_files.delete_filtered_result_partial`,{success:a,failed:s}):p?"),
			new: []byte("t(h||healthyResultOnly||availableResultOnly?e(`auth_files.delete_filtered_result_partial`,{success:a,failed:s}):p?"),
		},
		{
			old: []byte("f&&l(),p&&u(),h&&d()"),
			new: []byte("f&&l(),p&&u(),h&&d(),healthyResultOnly&&resetHealthyOnly(),availableResultOnly&&resetAvailableOnly()"),
		},
		{
			old: []byte("onClick:()=>ge({filter:s,problemOnly:l,disabledOnly:d,onResetFilterToAll:()=>c(`all`),onResetProblemOnly:()=>u(!1),onResetDisabledOnly:()=>f(!1)})"),
			new: []byte("onClick:()=>ge({filter:s,problemOnly:l,disabledOnly:d,healthyOnly:healthyOnly,availableOnly:availableOnly,quotaState:quotaState,onResetFilterToAll:()=>c(`all`),onResetProblemOnly:()=>u(!1),onResetDisabledOnly:()=>f(!1),onResetHealthyOnly:()=>setHealthyOnly(!1),onResetAvailableOnly:()=>setAvailableOnly(!1)})"),
		},
		{
			old: []byte("Nt=d?e(`auth_files.delete_filtered_result_button`):l?"),
			new: []byte("Nt=d||healthyOnly||availableOnly?e(`auth_files.delete_filtered_result_button`):l?"),
		},
		{
			old: []byte("Ix=e=>{let t=e.status_message??e.statusMessage;return typeof t==`string`?t.trim():t==null?``:String(t).trim()},Lx=e=>Ix(e).length>0,Rx="),
			new: []byte("Ix=e=>{let t=e.status_message??e.statusMessage;return typeof t==`string`?t.trim():t==null?``:String(t).trim()},Lx=e=>Ix(e).length>0,cpaHealthyAuth=e=>!(e.disabled===!0||e.unavailable===!0||e.limited===!0||Lx(e)||[`error`,`disabled`].includes(String(e.status??``).toLowerCase()))&&e.healthy!==!1,cpaQuotaConfigForType=e=>e===`antigravity`?GS:e===`claude`?WS:e===`codex`?KS:e===`gemini-cli`?qS:e===`kimi`?aC:e===`xai`?oC:null,cpaQuotaForAuth=(e,t)=>{let n=dC(e),r=t||{};return n===`antigravity`?r.antigravity?.[e.name]:n===`claude`?r.claude?.[e.name]:n===`codex`?r.codex?.[e.name]:n===`gemini-cli`?r.geminiCli?.[e.name]:n===`kimi`?r.kimi?.[e.name]:n===`xai`?r.xai?.[e.name]:void 0},cpaQuotaSetterForType=(e,t)=>e===`antigravity`?t.setAntigravityQuota:e===`claude`?t.setClaudeQuota:e===`codex`?t.setCodexQuota:e===`gemini-cli`?t.setGeminiCliQuota:e===`kimi`?t.setKimiQuota:e===`xai`?t.setXaiQuota:null,cpaRefreshQuotaAccount=async(e,t,n)=>{let r=dC(e),i=cpaQuotaConfigForType(r),a=cpaQuotaSetterForType(r,t);if(!r||!i||!a)return`skipped`;a(t=>({...t,[e.name]:i.buildLoadingState()}));try{let t=await i.fetchQuota(e,n);return a(n=>({...n,[e.name]:i.buildSuccessState(t)})),`success`}catch(t){let r=t instanceof Error?t.message:n(`common.unknown_error`),o=Rh(t);return a(t=>({...t,[e.name]:i.buildErrorState(r,o)})),`failed`}},cpaQuotaPositive=e=>{let t=Number(e);return Number.isFinite(t)&&t>0},cpaQuotaPercentAvailable=e=>e!=null&&e!==``&&(()=>{let t=Number(e);return Number.isFinite(t)&&t<100})(),cpaQuotaHasCapacity=e=>{if(!e||e.status!==`success`)return!1;let t=e.windows;if(Array.isArray(t))return t.length>0&&t.every(e=>cpaQuotaPercentAvailable(e.usedPercent));let n=e.groups;if(Array.isArray(n))return n.length>0&&n.every(e=>cpaQuotaPositive(e.remainingFraction));let r=e.buckets;if(Array.isArray(r))return r.length>0&&r.every(e=>e.remainingAmount!=null?cpaQuotaPositive(e.remainingAmount):e.remainingFraction!=null?cpaQuotaPositive(e.remainingFraction):!1);let i=e.rows;if(Array.isArray(i))return i.length>0&&i.every(e=>Number(e.limit)>0&&Number(e.used)<Number(e.limit));let a=e.billing;return a?a.usedPercent!=null?cpaQuotaPercentAvailable(a.usedPercent):!0:!1},cpaQuotaKnownBlocked=e=>!!e&&e.status===`success`&&!cpaQuotaHasCapacity(e),cpaStrictHealthyAuth=(e,t)=>{if(!cpaHealthyAuth(e))return!1;let n=dC(e);if(!n)return!0;let r=cpaQuotaForAuth(e,t);return r?cpaQuotaHasCapacity(r):!0},Rx="),
		},
		{
			old: []byte("[l,u]=(0,y.useState)(!1),[d,f]=(0,y.useState)(!1),[p,m]=(0,y.useState)(!1)"),
			new: []byte("[l,u]=(0,y.useState)(!1),[d,f]=(0,y.useState)(!1),[healthyOnly,setHealthyOnly]=(0,y.useState)(!1),[availableOnly,setAvailableOnly]=(0,y.useState)(!1),[quotaRefreshing,setQuotaRefreshing]=(0,y.useState)(!1),[p,m]=(0,y.useState)(!1)"),
		},
		{
			old: []byte("batchDelete:Te}=kC(),Ee=qC(F),{excluded:De,"),
			new: []byte("batchDelete:Te}=kC(),cpaAntigravityQuota=gp(e=>e.antigravityQuota),cpaClaudeQuota=gp(e=>e.claudeQuota),cpaCodexQuota=gp(e=>e.codexQuota),cpaGeminiCliQuota=gp(e=>e.geminiCliQuota),cpaKimiQuota=gp(e=>e.kimiQuota),cpaXaiQuota=gp(e=>e.xaiQuota),quotaState=(0,y.useMemo)(()=>({antigravity:cpaAntigravityQuota,claude:cpaClaudeQuota,codex:cpaCodexQuota,geminiCli:cpaGeminiCliQuota,kimi:cpaKimiQuota,xai:cpaXaiQuota}),[cpaAntigravityQuota,cpaClaudeQuota,cpaCodexQuota,cpaGeminiCliQuota,cpaKimiQuota,cpaXaiQuota]),setAntigravityQuota=gp(e=>e.setAntigravityQuota),setClaudeQuota=gp(e=>e.setClaudeQuota),setCodexQuota=gp(e=>e.setCodexQuota),setGeminiCliQuota=gp(e=>e.setGeminiCliQuota),setKimiQuota=gp(e=>e.setKimiQuota),setXaiQuota=gp(e=>e.setXaiQuota),quotaActions=(0,y.useMemo)(()=>({setAntigravityQuota:setAntigravityQuota,setClaudeQuota:setClaudeQuota,setCodexQuota:setCodexQuota,setGeminiCliQuota:setGeminiCliQuota,setKimiQuota:setKimiQuota,setXaiQuota:setXaiQuota}),[setAntigravityQuota,setClaudeQuota,setCodexQuota,setGeminiCliQuota,setKimiQuota,setXaiQuota]),Ee=qC(F),{excluded:De,"),
		},
		{
			old: []byte("typeof t.disabledOnly==`boolean`&&f(t.disabledOnly),typeof e!=`boolean`&&typeof t.compactMode==`boolean`&&m(t.compactMode)"),
			new: []byte("typeof t.disabledOnly==`boolean`&&f(t.disabledOnly),typeof t.healthyOnly==`boolean`&&setHealthyOnly(t.healthyOnly),typeof t.availableOnly==`boolean`&&setAvailableOnly(t.availableOnly),typeof e!=`boolean`&&typeof t.compactMode==`boolean`&&m(t.compactMode)"),
		},
		{
			old: []byte("tw({filter:s,problemOnly:l,disabledOnly:d,compactMode:p,search:h,page:_,pageSize:at,regularPageSize:b.regular,compactPageSize:b.compact,sortMode:D}),rw(p))},[p,d,s,_,at,b,l,h,D,ee])"),
			new: []byte("tw({filter:s,problemOnly:l,disabledOnly:d,healthyOnly:healthyOnly,availableOnly:availableOnly,compactMode:p,search:h,page:_,pageSize:at,regularPageSize:b.regular,compactPageSize:b.compact,sortMode:D}),rw(p))},[p,d,s,healthyOnly,availableOnly,_,at,b,l,h,D,ee])"),
		},
		{
			old: []byte("ft=(0,y.useMemo)(()=>F.filter(e=>!(l&&!Lx(e)||d&&e.disabled!==!0)),[d,F,l]),pt="),
			new: []byte("ft=(0,y.useMemo)(()=>F.filter(e=>!(l&&!Lx(e)||d&&e.disabled!==!0||healthyOnly&&!cpaHealthyAuth(e)||availableOnly&&!cpaStrictHealthyAuth(e,quotaState))),[d,F,l,healthyOnly,availableOnly,quotaState]),pt="),
		},
		{
			old: []byte("function fC(e){let{t}=Xo(),{file:n,compact:r,selected:i,resolvedTheme:a,disableControls:o,deleting:s,statusUpdating:c,quotaFilterType:l,statusBarCache:u,onShowModels:d,onDownload:f,onOpenPrefixProxyEditor:p,onDelete:m,onToggleStatus:h,onToggleSelect:g}=e,"),
			new: []byte("function fC(e){let{t}=Xo(),{file:n,compact:r,selected:i,resolvedTheme:a,disableControls:o,deleting:s,statusUpdating:c,quotaFilterType:l,quotaState:quotaState,statusBarCache:u,onShowModels:d,onDownload:f,onOpenPrefixProxyEditor:p,onDelete:m,onToggleStatus:h,onToggleSelect:g}=e,"),
		},
		{
			old: []byte("T=l&&dC(n)===l?l:null,E=!!T&&!y&&!r,D=T===`antigravity`?H.antigravityCard:T===`claude`?H.claudeCard:T===`codex`?H.codexCard:T===`gemini-cli`?H.geminiCliCard:T===`kimi`?H.kimiCard:T===`xai`?H.xaiCard:``"),
			new: []byte("T=l&&dC(n)===l?l:null,cpaCardQuotaType=dC(n),E=!!cpaCardQuotaType&&!y&&!r,D=cpaCardQuotaType===`antigravity`?H.antigravityCard:cpaCardQuotaType===`claude`?H.claudeCard:cpaCardQuotaType===`codex`?H.codexCard:cpaCardQuotaType===`gemini-cli`?H.geminiCliCard:cpaCardQuotaType===`kimi`?H.kimiCard:cpaCardQuotaType===`xai`?H.xaiCard:``"),
		},
		{
			old: []byte("A=Ix(n),ee=!!A&&!uC.has(A.toLowerCase()),j=Vx(n.priority??n.priority),M=typeof n.note==`string`?n.note.trim():``,N=y?t(`auth_files.type_virtual`)||`虚拟认证文件`:n.disabled?t(`auth_files.health_status_disabled`):t(ee?`auth_files.health_status_warning`:A?`auth_files.health_status_healthy`:`auth_files.status_toggle_label`),te=y?H.stateBadgeVirtual:n.disabled?H.stateBadgeDisabled:ee?H.stateBadgeWarning:H.stateBadgeActive;return"),
			new: []byte("A=Ix(n),ee=!!A&&!uC.has(A.toLowerCase()),quotaBlocked=cpaQuotaKnownBlocked(cpaQuotaForAuth(n,quotaState)),authUnavailable=n.unavailable===!0||n.limited===!0||n.healthy===!1||String(n.status??``).toLowerCase()===`error`||quotaBlocked,j=Vx(n.priority??n.priority),M=typeof n.note==`string`?n.note.trim():``,N=y?t(`auth_files.type_virtual`)||`虚拟认证文件`:n.disabled?t(`auth_files.health_status_disabled`):authUnavailable?t(`auth_files.health_status_warning`):t(ee?`auth_files.health_status_warning`:A?`auth_files.health_status_healthy`:`auth_files.status_toggle_label`),te=y?H.stateBadgeVirtual:n.disabled?H.stateBadgeDisabled:authUnavailable||ee?H.stateBadgeWarning:H.stateBadgeActive;return"),
		},
		{
			old: []byte("E&&T&&(0,I.jsx)(lC,{file:n,quotaType:T,disableControls:o})"),
			new: []byte("E&&cpaCardQuotaType&&(0,I.jsx)(lC,{file:n,quotaType:cpaCardQuotaType,disableControls:o})"),
		},
		{
			old: []byte("Mt=(0,I.jsxs)(`div`,{className:H.titleWrapper,children:[(0,I.jsx)(`span`,{children:e(`auth_files.title_section`)}),F.length>0&&(0,I.jsx)(`span`,{className:H.countBadge,children:F.length})]}),Nt="),
			new: []byte("Mt=(0,I.jsxs)(`div`,{className:H.titleWrapper,children:[(0,I.jsx)(`span`,{children:e(`auth_files.title_section`)}),vt.length>0&&(0,I.jsx)(`span`,{className:H.countBadge,children:vt.length})]}),Nt="),
		},
		{
			old: []byte("vt=(0,y.useMemo)(()=>{let e=[..._t];return D===`default`?e.sort((e,t)=>{let n=Px(String(e.provider??e.type??`unknown`)),r=Px(String(t.provider??t.type??`unknown`)),i=n.localeCompare(r);return i===0?e.name.localeCompare(t.name):i}):D===`az`?e.sort((e,t)=>e.name.localeCompare(t.name)):D===`priority`&&e.sort((e,t)=>{let n=Vx(e.priority)??0;return(Vx(t.priority)??0)-n}),e},[_t,D])"),
			new: []byte("vt=(0,y.useMemo)(()=>{let e=[..._t];return D===`az`?e.sort((e,t)=>e.name.localeCompare(t.name)):D===`priority`&&e.sort((e,t)=>{let n=Vx(e.priority)??0,r=(Vx(t.priority)??0)-n;return r!==0?r:(Vx(e.order)??0)-(Vx(t.order)??0)}),e},[_t,D])"),
		},
		{
			old: []byte("checked:d,onChange:e=>{f(e),v(1)},ariaLabel:e(`auth_files.disabled_filter_only`),label:(0,I.jsx)(`span`,{className:H.filterToggleLabel,children:e(`auth_files.disabled_filter_only`)})})}),(0,I.jsx)(`div`,{className:H.filterToggleCard,children:(0,I.jsx)(Py,{checked:p,onChange:e=>m(e),ariaLabel:e(`auth_files.compact_mode_label`)"),
			new: []byte("checked:d,onChange:e=>{f(e),v(1)},ariaLabel:e(`auth_files.disabled_filter_only`),label:(0,I.jsx)(`span`,{className:H.filterToggleLabel,children:e(`auth_files.disabled_filter_only`)})})}),(0,I.jsx)(`div`,{className:H.filterToggleCard,children:(0,I.jsx)(Py,{checked:healthyOnly,onChange:e=>{setHealthyOnly(e),v(1)},ariaLabel:e(`auth_files.healthy_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u8d26\u53f7`}),label:(0,I.jsx)(`span`,{className:H.filterToggleLabel,children:e(`auth_files.healthy_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u8d26\u53f7`})})})}),(0,I.jsx)(`div`,{className:H.filterToggleCard,children:(0,I.jsx)(Py,{checked:availableOnly,onChange:e=>{setAvailableOnly(e),v(1)},ariaLabel:e(`auth_files.available_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u672a\u9650\u6d41`}),label:(0,I.jsx)(`span`,{className:H.filterToggleLabel,children:e(`auth_files.available_filter_only`,{defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u672a\u9650\u6d41`})})})}),(0,I.jsx)(`div`,{className:H.filterToggleCard,children:(0,I.jsx)(Py,{checked:p,onChange:e=>m(e),ariaLabel:e(`auth_files.compact_mode_label`)"),
		},
		{
			old: []byte("At=(0,y.useCallback)(e=>{let t=(e||(s===`all`?``:String(s))).trim(),n=new URLSearchParams;t&&n.set(`provider`,t);let r=n.toString();o(`/auth-files/oauth-model-alias${r?`?${r}`:``}`,{state:{fromAuthFiles:!0}})},[s,o]);px(M,`--auth-files-action-bar-height`,k)"),
			new: []byte("At=(0,y.useCallback)(e=>{let t=(e||(s===`all`?``:String(s))).trim(),n=new URLSearchParams;t&&n.set(`provider`,t);let r=n.toString();o(`/auth-files/oauth-model-alias${r?`?${r}`:``}`,{state:{fromAuthFiles:!0}})},[s,o]),refreshAllQuota=(0,y.useCallback)(async()=>{if(nt||quotaRefreshing)return;let n=F.filter(e=>!Gx(e)&&!e.disabled&&dC(e));if(n.length===0){t(e(`auth_files.quota_refresh_all_empty`,{defaultValue:`\u6ca1\u6709\u53ef\u5237\u65b0\u7684\u989d\u5ea6\u8d26\u53f7`}),`warning`);return}setQuotaRefreshing(!0);let r=0,i=0;try{for(let a=0;a<n.length;a+=6){let o=await Promise.allSettled(n.slice(a,a+6).map(t=>cpaRefreshQuotaAccount(t,quotaActions,e)));o.forEach(e=>{let t=e.status===`fulfilled`?e.value:`failed`;t===`success`?r++:t===`failed`&&i++})}i===0?t(e(`auth_files.quota_refresh_all_success`,{count:r,defaultValue:`\u5df2\u5237\u65b0 ${r} \u4e2a\u8d26\u53f7\u989d\u5ea6`}),`success`):t(e(`auth_files.quota_refresh_all_partial`,{success:r,failed:i,defaultValue:`\u989d\u5ea6\u5237\u65b0\u5b8c\u6210\uff1a\u6210\u529f ${r} \u4e2a\uff0c\u5931\u8d25 ${i} \u4e2a`}),`warning`)}finally{setQuotaRefreshing(!1)}} ,[nt,quotaRefreshing,F,quotaActions,t,e]);px(M,`--auth-files-action-bar-height`,k)"),
		},
		{
			old: []byte("children:[(0,I.jsx)(L,{variant:`secondary`,size:`sm`,onClick:ut,disabled:ie,children:e(`common.refresh`)}),(0,I.jsx)(L,{size:`sm`,onClick:pe,disabled:nt||oe,loading:oe,children:e(`auth_files.upload_button`)})"),
			new: []byte("children:[(0,I.jsx)(L,{variant:`secondary`,size:`sm`,onClick:ut,disabled:ie,children:e(`common.refresh`)}),(0,I.jsx)(L,{variant:`secondary`,size:`sm`,onClick:refreshAllQuota,disabled:nt||quotaRefreshing||ie,loading:quotaRefreshing,children:e(`auth_files.quota_refresh_all`,{defaultValue:`\u5237\u65b0\u5168\u90e8\u989d\u5ea6`})}),(0,I.jsx)(L,{size:`sm`,onClick:pe,disabled:nt||oe,loading:oe,children:e(`auth_files.upload_button`)})"),
		},
		{
			old: []byte("children:St.map(e=>(0,I.jsx)(fC,{file:e,compact:p,selected:ne.has(e.name),resolvedTheme:r,disableControls:nt,deleting:se,statusUpdating:le,quotaFilterType:it,statusBarCache:Ee,onShowModels:qe,onDownload:_e,onOpenPrefixProxyEditor:Qe,onDelete:he,onToggleStatus:ve,onToggleSelect:ye},e.name))}"),
			new: []byte("children:St.map(e=>(0,I.jsx)(fC,{file:e,compact:p,selected:ne.has(e.name),resolvedTheme:r,disableControls:nt,deleting:se,statusUpdating:le,quotaFilterType:it,quotaState:quotaState,statusBarCache:Ee,onShowModels:qe,onDownload:_e,onOpenPrefixProxyEditor:Qe,onDelete:he,onToggleStatus:ve,onToggleSelect:ye},e.name))}"),
		},
		{
			old: []byte("let{filter:o,problemOnly:s,disabledOnly:c,onResetFilterToAll:l,onResetProblemOnly:u,onResetDisabledOnly:d}=a,f=o!==`all`,p=s===!0,h=c===!0,g="),
			new: []byte("let{filter:o,problemOnly:s,disabledOnly:c,healthyOnly:healthyOnly,availableOnly:availableOnly,quotaState:quotaState,onResetFilterToAll:l,onResetProblemOnly:u,onResetDisabledOnly:d,onResetHealthyOnly:resetHealthyOnly,onResetAvailableOnly:resetAvailableOnly}=a,f=o!==`all`,p=s===!0,h=c===!0,healthyResultOnly=healthyOnly===!0,availableResultOnly=availableOnly===!0,g="),
		},
		{
			old: []byte("if(!f&&!p&&!h)await j_.deleteAll()"),
			new: []byte("if(!f&&!p&&!h&&!healthyResultOnly&&!availableResultOnly)await j_.deleteAll()"),
		},
		{
			old: []byte("let n=r.filter(e=>!(Gx(e)||f&&Px(String(e.type??e.provider??``))!==o||p&&!Lx(e)||h&&e.disabled!==!0));"),
			new: []byte("let n=r.filter(e=>!(Gx(e)||f&&Px(String(e.type??e.provider??``))!==o||p&&!Lx(e)||h&&e.disabled!==!0||healthyResultOnly&&!cpaHealthyAuth(e)||availableResultOnly&&!cpaStrictHealthyAuth(e,quotaState)));"),
		},
		{
			old: []byte("h?n=e(`auth_files.delete_filtered_result_none`):p&&"),
			new: []byte("(h||healthyResultOnly||availableResultOnly)?n=e(`auth_files.delete_filtered_result_none`):p&&"),
		},
		{
			old: []byte("s===0&&h?t(e(`auth_files.delete_filtered_result_success`,{count:a}),`success`):"),
			new: []byte("s===0&&(h||healthyResultOnly||availableResultOnly)?t(e(`auth_files.delete_filtered_result_success`,{count:a}),`success`):"),
		},
		{
			old: []byte("t(h?e(`auth_files.delete_filtered_result_partial`,{success:a,failed:s}):p?"),
			new: []byte("t(h||healthyResultOnly||availableResultOnly?e(`auth_files.delete_filtered_result_partial`,{success:a,failed:s}):p?"),
		},
		{
			old: []byte("f&&l(),p&&u(),h&&d()"),
			new: []byte("f&&l(),p&&u(),h&&d(),healthyResultOnly&&resetHealthyOnly(),availableResultOnly&&resetAvailableOnly()"),
		},
		{
			old: []byte("onClick:()=>ge({filter:s,problemOnly:l,disabledOnly:d,onResetFilterToAll:()=>c(`all`),onResetProblemOnly:()=>u(!1),onResetDisabledOnly:()=>f(!1)})"),
			new: []byte("onClick:()=>ge({filter:s,problemOnly:l,disabledOnly:d,healthyOnly:healthyOnly,availableOnly:availableOnly,quotaState:quotaState,onResetFilterToAll:()=>c(`all`),onResetProblemOnly:()=>u(!1),onResetDisabledOnly:()=>f(!1),onResetHealthyOnly:()=>setHealthyOnly(!1),onResetAvailableOnly:()=>setAvailableOnly(!1)})"),
		},
		{
			old: []byte("Nt=d?e(`auth_files.delete_filtered_result_button`):l?"),
			new: []byte("Nt=d||healthyOnly||availableOnly?e(`auth_files.delete_filtered_result_button`):l?"),
		},
	}
	for _, replacement := range replacements {
		data = bytes.ReplaceAll(data, replacement.old, replacement.new)
	}
	if managementControlPanelPatchHasDanglingAuthFilesSymbols(data) {
		log.Warn("management control panel auth-files patch skipped: bundled asset shape is not fully compatible")
		return original
	}
	return data
}

func managementControlPanelPatchHasDanglingAuthFilesSymbols(data []byte) bool {
	checks := []struct {
		ref []byte
		def []byte
	}{
		{ref: []byte("refreshAllQuota"), def: []byte("refreshAllQuota=(0,y.useCallback)")},
		{ref: []byte("cpaHealthyAuth("), def: []byte("cpaHealthyAuth=e=>")},
		{ref: []byte("cpaStrictHealthyAuth("), def: []byte("cpaStrictHealthyAuth=(e,t)=>")},
		{ref: []byte("cpaQuotaForAuth("), def: []byte("cpaQuotaForAuth=(e,t)=>")},
		{ref: []byte("cpaQuotaKnownBlocked("), def: []byte("cpaQuotaKnownBlocked=e=>")},
		{ref: []byte("cpaRefreshQuotaAccount("), def: []byte("cpaRefreshQuotaAccount=async")},
		{ref: []byte("quotaState:quotaState"), def: []byte("quotaState=(0,y.useMemo)")},
	}
	for _, check := range checks {
		if bytes.Contains(data, check.ref) && !bytes.Contains(data, check.def) {
			return true
		}
	}
	return false
}

func (s *Server) enableKeepAlive(timeout time.Duration, onTimeout func()) {
	if timeout <= 0 || onTimeout == nil {
		return
	}

	s.keepAliveEnabled = true
	s.keepAliveTimeout = timeout
	s.keepAliveOnTimeout = onTimeout
	s.keepAliveHeartbeat = make(chan struct{}, 1)
	s.keepAliveStop = make(chan struct{}, 1)

	s.engine.GET("/keep-alive", s.handleKeepAlive)

	go s.watchKeepAlive()
}

func (s *Server) handleKeepAlive(c *gin.Context) {
	if s.localPassword != "" {
		provided := strings.TrimSpace(c.GetHeader("Authorization"))
		if provided != "" {
			parts := strings.SplitN(provided, " ", 2)
			if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
				provided = parts[1]
			}
		}
		if provided == "" {
			provided = strings.TrimSpace(c.GetHeader("X-Local-Password"))
		}
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.localPassword)) != 1 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid password"})
			return
		}
	}

	s.signalKeepAlive()
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func (s *Server) signalKeepAlive() {
	if !s.keepAliveEnabled {
		return
	}
	select {
	case s.keepAliveHeartbeat <- struct{}{}:
	default:
	}
}

func (s *Server) watchKeepAlive() {
	if !s.keepAliveEnabled {
		return
	}

	timer := time.NewTimer(s.keepAliveTimeout)
	defer timer.Stop()

	for {
		select {
		case <-timer.C:
			log.Warnf("keep-alive endpoint idle for %s, shutting down", s.keepAliveTimeout)
			if s.keepAliveOnTimeout != nil {
				s.keepAliveOnTimeout()
			}
			return
		case <-s.keepAliveHeartbeat:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(s.keepAliveTimeout)
		case <-s.keepAliveStop:
			return
		}
	}
}

// unifiedModelsHandler creates a unified handler for the /v1/models endpoint
// that routes to different handlers based on the User-Agent header.
// If User-Agent starts with "claude-cli", it routes to Claude handler,
// otherwise it routes to OpenAI handler.
func (s *Server) unifiedModelsHandler(openaiHandler *openai.OpenAIAPIHandler, claudeHandler *claude.ClaudeCodeAPIHandler) gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, ok := c.Request.URL.Query()["client_version"]; ok {
			if s != nil && s.cfg != nil && s.cfg.Home.Enabled {
				s.handleHomeCodexClientModels(c)
				return
			}
			openaiHandler.OpenAIModels(c)
			return
		}

		if s != nil && s.cfg != nil && s.cfg.Home.Enabled {
			s.handleHomeModels(c)
			return
		}

		userAgent := c.GetHeader("User-Agent")

		// Route to Claude handler if User-Agent starts with "claude-cli"
		if strings.HasPrefix(userAgent, "claude-cli") {
			// log.Debugf("Routing /v1/models to Claude handler for User-Agent: %s", userAgent)
			claudeHandler.ClaudeModels(c)
		} else {
			// log.Debugf("Routing /v1/models to OpenAI handler for User-Agent: %s", userAgent)
			openaiHandler.OpenAIModels(c)
		}
	}
}

func (s *Server) handleHomeCodexClientModels(c *gin.Context) {
	entries, ok := s.loadHomeModelEntries(c)
	if !ok {
		return
	}

	models := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		model := map[string]any{
			"id":     entry.id,
			"object": "model",
		}
		if entry.created > 0 {
			model["created"] = entry.created
		}
		if entry.ownedBy != "" {
			model["owned_by"] = entry.ownedBy
		}
		if entry.displayName != "" {
			model["display_name"] = entry.displayName
			model["description"] = entry.displayName
		}
		models = append(models, model)
	}

	c.JSON(http.StatusOK, openai.CodexClientModelsResponse(models))
}

func (s *Server) geminiModelsHandler(geminiHandler *gemini.GeminiAPIHandler) gin.HandlerFunc {
	return func(c *gin.Context) {
		if s != nil && s.cfg != nil && s.cfg.Home.Enabled {
			s.handleHomeGeminiModels(c)
			return
		}

		geminiHandler.GeminiModels(c)
	}
}

func (s *Server) geminiGetHandler(geminiHandler *gemini.GeminiAPIHandler) gin.HandlerFunc {
	return func(c *gin.Context) {
		if s != nil && s.cfg != nil && s.cfg.Home.Enabled {
			s.handleHomeGeminiModel(c)
			return
		}

		geminiHandler.GeminiGetHandler(c)
	}
}

type homeModelEntry struct {
	id          string
	created     int64
	ownedBy     string
	displayName string
}

func (s *Server) handleHomeModels(c *gin.Context) {
	entries, ok := s.loadHomeModelEntries(c)
	if !ok {
		return
	}

	userAgent := c.GetHeader("User-Agent")
	isClaude := strings.HasPrefix(userAgent, "claude-cli")

	if isClaude {
		out := make([]map[string]any, 0, len(entries))
		for _, entry := range entries {
			model := map[string]any{
				"id":       entry.id,
				"object":   "model",
				"owned_by": entry.ownedBy,
			}
			if entry.created > 0 {
				model["created_at"] = entry.created
			}
			if entry.displayName != "" {
				model["display_name"] = entry.displayName
			}
			out = append(out, model)
		}
		firstID := ""
		lastID := ""
		if len(out) > 0 {
			if id, okID := out[0]["id"].(string); okID {
				firstID = id
			}
			if id, okID := out[len(out)-1]["id"].(string); okID {
				lastID = id
			}
		}
		c.JSON(http.StatusOK, gin.H{
			"data":     out,
			"has_more": false,
			"first_id": firstID,
			"last_id":  lastID,
		})
		return
	}

	filtered := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		model := map[string]any{
			"id":     entry.id,
			"object": "model",
		}
		if entry.created > 0 {
			model["created"] = entry.created
		}
		if entry.ownedBy != "" {
			model["owned_by"] = entry.ownedBy
		}
		filtered = append(filtered, model)
	}
	c.JSON(http.StatusOK, gin.H{
		"object": "list",
		"data":   filtered,
	})
}

func (s *Server) handleHomeGeminiModels(c *gin.Context) {
	entries, ok := s.loadHomeModelEntries(c)
	if !ok {
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"models": formatHomeGeminiModels(entries),
	})
}

func (s *Server) handleHomeGeminiModel(c *gin.Context) {
	entries, ok := s.loadHomeModelEntries(c)
	if !ok {
		return
	}

	action := strings.TrimPrefix(c.Param("action"), "/")
	action = strings.TrimSpace(action)
	for _, entry := range entries {
		if homeGeminiModelMatches(entry, action) {
			c.JSON(http.StatusOK, formatHomeGeminiModel(entry))
			return
		}
	}

	c.JSON(http.StatusNotFound, handlers.ErrorResponse{
		Error: handlers.ErrorDetail{
			Message: "Not Found",
			Type:    "not_found",
		},
	})
}

func (s *Server) loadHomeModelEntries(c *gin.Context) ([]homeModelEntry, bool) {
	if s == nil || c == nil || c.Request == nil {
		return nil, false
	}
	client := home.Current()
	if client == nil {
		c.JSON(http.StatusServiceUnavailable, handlers.ErrorResponse{
			Error: handlers.ErrorDetail{
				Message: "home control center unavailable",
				Type:    "server_error",
			},
		})
		return nil, false
	}

	raw, errGet := client.GetModels(c.Request.Context())
	if errGet != nil {
		c.JSON(http.StatusBadGateway, handlers.ErrorResponse{
			Error: handlers.ErrorDetail{
				Message: errGet.Error(),
				Type:    "server_error",
			},
		})
		return nil, false
	}

	entries, errDecode := decodeHomeModels(raw)
	if errDecode != nil {
		c.JSON(http.StatusBadGateway, handlers.ErrorResponse{
			Error: handlers.ErrorDetail{
				Message: errDecode.Error(),
				Type:    "server_error",
			},
		})
		return nil, false
	}

	return entries, true
}

func formatHomeGeminiModels(entries []homeModelEntry) []map[string]any {
	out := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		out = append(out, formatHomeGeminiModel(entry))
	}
	return out
}

func formatHomeGeminiModel(entry homeModelEntry) map[string]any {
	name := entry.id
	if !strings.HasPrefix(name, "models/") {
		name = "models/" + name
	}
	displayName := entry.displayName
	if displayName == "" {
		displayName = entry.id
	}
	return map[string]any{
		"name":                       name,
		"displayName":                displayName,
		"description":                displayName,
		"supportedGenerationMethods": []string{"generateContent"},
	}
}

func homeGeminiModelMatches(entry homeModelEntry, action string) bool {
	id := strings.TrimSpace(entry.id)
	if id == "" || action == "" {
		return false
	}
	normalizedAction := strings.TrimPrefix(action, "models/")
	normalizedID := strings.TrimPrefix(id, "models/")
	return action == id || action == "models/"+id || normalizedAction == normalizedID
}

func decodeHomeModels(raw []byte) ([]homeModelEntry, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("home models payload is empty")
	}

	var bySection map[string][]map[string]any
	if err := json.Unmarshal(raw, &bySection); err != nil {
		return nil, fmt.Errorf("parse home models payload: %w", err)
	}
	if len(bySection) == 0 {
		return nil, fmt.Errorf("home models payload has no sections")
	}

	seen := make(map[string]struct{})
	out := make([]homeModelEntry, 0, 256)
	for _, models := range bySection {
		for _, model := range models {
			id, _ := model["id"].(string)
			id = strings.TrimSpace(id)
			if id == "" {
				name, _ := model["name"].(string)
				name = strings.TrimSpace(name)
				id = strings.TrimPrefix(name, "models/")
			}
			if id == "" {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}

			created := int64(0)
			switch v := model["created"].(type) {
			case float64:
				created = int64(v)
			case int64:
				created = v
			case int:
				created = int64(v)
			case json.Number:
				if n, err := v.Int64(); err == nil {
					created = n
				}
			}

			ownedBy, _ := model["owned_by"].(string)
			ownedBy = strings.TrimSpace(ownedBy)
			displayName, _ := model["display_name"].(string)
			displayName = strings.TrimSpace(displayName)
			if displayName == "" {
				displayName, _ = model["displayName"].(string)
				displayName = strings.TrimSpace(displayName)
			}

			out = append(out, homeModelEntry{
				id:          id,
				created:     created,
				ownedBy:     ownedBy,
				displayName: displayName,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	if len(out) == 0 {
		return nil, fmt.Errorf("home models payload contains no models")
	}
	return out, nil
}

// Start begins listening for and serving HTTP or HTTPS requests.
// It's a blocking call and will only return on an unrecoverable error.
//
// Returns:
//   - error: An error if the server fails to start
func (s *Server) Start() error {
	if s == nil || s.server == nil {
		return fmt.Errorf("failed to start HTTP server: server not initialized")
	}

	addr := s.server.Addr
	listener, errListen := net.Listen("tcp", addr)
	if errListen != nil {
		return fmt.Errorf("failed to start HTTP server: %v", errListen)
	}

	useTLS := s.cfg != nil && s.cfg.TLS.Enable
	if useTLS {
		certPath := strings.TrimSpace(s.cfg.TLS.Cert)
		keyPath := strings.TrimSpace(s.cfg.TLS.Key)
		if certPath == "" || keyPath == "" {
			if errClose := listener.Close(); errClose != nil {
				log.Errorf("failed to close listener after TLS validation failure: %v", errClose)
			}
			return fmt.Errorf("failed to start HTTPS server: tls.cert or tls.key is empty")
		}
		certPair, errLoad := tls.LoadX509KeyPair(certPath, keyPath)
		if errLoad != nil {
			if errClose := listener.Close(); errClose != nil {
				log.Errorf("failed to close listener after TLS key pair load failure: %v", errClose)
			}
			return fmt.Errorf("failed to start HTTPS server: %v", errLoad)
		}

		tlsConfig := &tls.Config{
			Certificates: []tls.Certificate{certPair},
			NextProtos:   []string{"h2", "http/1.1"},
		}
		s.server.TLSConfig = tlsConfig
		if errHTTP2 := http2.ConfigureServer(s.server, &http2.Server{}); errHTTP2 != nil {
			log.Warnf("failed to configure HTTP/2: %v", errHTTP2)
		}
		listener = tls.NewListener(listener, tlsConfig)
		log.Debugf("Starting API server on %s with TLS", addr)
	} else {
		log.Debugf("Starting API server on %s", addr)
	}

	httpListener := newMuxListener(listener.Addr(), 1024)
	s.muxBaseListener = listener
	s.muxHTTPListener = httpListener

	httpErrCh := make(chan error, 1)
	acceptErrCh := make(chan error, 1)

	go func() {
		httpErrCh <- s.server.Serve(httpListener)
	}()
	go func() {
		acceptErrCh <- s.acceptMuxConnections(listener, httpListener)
	}()

	select {
	case errServe := <-httpErrCh:
		if s.muxBaseListener != nil {
			if errClose := s.muxBaseListener.Close(); errClose != nil && !errors.Is(errClose, net.ErrClosed) {
				log.Debugf("failed to close shared listener after HTTP serve exit: %v", errClose)
			}
		}
		if s.muxHTTPListener != nil {
			_ = s.muxHTTPListener.Close()
		}
		errAccept := <-acceptErrCh
		errServe = normalizeHTTPServeError(errServe)
		errAccept = normalizeListenerError(errAccept)
		if errServe != nil {
			return fmt.Errorf("failed to start HTTP server: %v", errServe)
		}
		if errAccept != nil {
			return fmt.Errorf("failed to start HTTP server: %v", errAccept)
		}
		return nil
	case errAccept := <-acceptErrCh:
		if s.muxHTTPListener != nil {
			_ = s.muxHTTPListener.Close()
		}
		if s.muxBaseListener != nil {
			if errClose := s.muxBaseListener.Close(); errClose != nil && !errors.Is(errClose, net.ErrClosed) {
				log.Debugf("failed to close shared listener after accept loop exit: %v", errClose)
			}
		}
		errServe := <-httpErrCh
		errServe = normalizeHTTPServeError(errServe)
		errAccept = normalizeListenerError(errAccept)
		if errAccept != nil {
			return fmt.Errorf("failed to start HTTP server: %v", errAccept)
		}
		if errServe != nil {
			return fmt.Errorf("failed to start HTTP server: %v", errServe)
		}
		return nil
	}
}

// Stop gracefully shuts down the API server without interrupting any
// active connections.
//
// Parameters:
//   - ctx: The context for graceful shutdown
//
// Returns:
//   - error: An error if the server fails to stop
func (s *Server) Stop(ctx context.Context) error {
	log.Debug("Stopping API server...")

	if s.keepAliveEnabled {
		select {
		case s.keepAliveStop <- struct{}{}:
		default:
		}
	}

	if s.muxHTTPListener != nil {
		_ = s.muxHTTPListener.Close()
	}
	if s.muxBaseListener != nil {
		if errClose := s.muxBaseListener.Close(); errClose != nil && !errors.Is(errClose, net.ErrClosed) {
			log.Debugf("failed to close shared listener: %v", errClose)
		}
	}

	// Shutdown the HTTP server.
	if err := s.server.Shutdown(ctx); err != nil {
		return fmt.Errorf("failed to shutdown HTTP server: %v", err)
	}

	log.Debug("API server stopped")
	return nil
}

// corsMiddleware returns a Gin middleware handler that adds CORS headers
// to every response, allowing cross-origin requests.
//
// Returns:
//   - gin.HandlerFunc: The CORS middleware handler
func corsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", "*")
		c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		c.Header("Access-Control-Allow-Headers", "*")

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}

		c.Next()
	}
}

func (s *Server) applyAccessConfig(oldCfg, newCfg *config.Config) {
	if s == nil || s.accessManager == nil || newCfg == nil {
		return
	}
	if _, err := access.ApplyAccessProviders(s.accessManager, oldCfg, newCfg); err != nil {
		return
	}
}

// UpdateClients updates the server's client list and configuration.
// This method is called when the configuration or authentication tokens change.
//
// Parameters:
//   - clients: The new slice of AI service clients
//   - cfg: The new application configuration
func (s *Server) UpdateClients(cfg *config.Config) {
	// Reconstruct old config from YAML snapshot to avoid reference sharing issues
	var oldCfg *config.Config
	if len(s.oldConfigYaml) > 0 {
		_ = yaml.Unmarshal(s.oldConfigYaml, &oldCfg)
	}

	// Update request logger enabled state if it has changed
	previousRequestLog := false
	if oldCfg != nil {
		previousRequestLog = oldCfg.RequestLog
	}
	if s.requestLogger != nil && (oldCfg == nil || previousRequestLog != cfg.RequestLog) {
		if s.loggerToggle != nil {
			s.loggerToggle(cfg.RequestLog)
		} else if toggler, ok := s.requestLogger.(interface{ SetEnabled(bool) }); ok {
			toggler.SetEnabled(cfg.RequestLog)
		}
	}

	if oldCfg == nil || oldCfg.Home.Enabled != cfg.Home.Enabled {
		if setter, ok := s.requestLogger.(interface{ SetHomeEnabled(bool) }); ok {
			setter.SetHomeEnabled(cfg.Home.Enabled)
		}
	}

	if oldCfg == nil || oldCfg.LoggingToFile != cfg.LoggingToFile || oldCfg.LogsMaxTotalSizeMB != cfg.LogsMaxTotalSizeMB {
		if err := logging.ConfigureLogOutput(cfg); err != nil {
			log.Errorf("failed to reconfigure log output: %v", err)
		}
	}

	if oldCfg == nil || oldCfg.UsageStatisticsEnabled != cfg.UsageStatisticsEnabled {
		redisqueue.SetUsageStatisticsEnabled(cfg.UsageStatisticsEnabled)
	}

	if oldCfg == nil || oldCfg.RedisUsageQueueRetentionSeconds != cfg.RedisUsageQueueRetentionSeconds {
		redisqueue.SetRetentionSeconds(cfg.RedisUsageQueueRetentionSeconds)
	}

	if s.requestLogger != nil && (oldCfg == nil || oldCfg.ErrorLogsMaxFiles != cfg.ErrorLogsMaxFiles) {
		if setter, ok := s.requestLogger.(interface{ SetErrorLogsMaxFiles(int) }); ok {
			setter.SetErrorLogsMaxFiles(cfg.ErrorLogsMaxFiles)
		}
	}

	if oldCfg == nil || oldCfg.DisableCooling != cfg.DisableCooling {
		auth.SetQuotaCooldownDisabled(cfg.DisableCooling)
	}

	if oldCfg != nil && oldCfg.DisableImageGeneration != cfg.DisableImageGeneration {
		log.Infof("disable-image-generation updated: %v -> %v", oldCfg.DisableImageGeneration, cfg.DisableImageGeneration)
	}

	applySignatureCacheConfig(oldCfg, cfg)

	if s.handlers != nil && s.handlers.AuthManager != nil {
		s.handlers.AuthManager.SetRetryConfig(cfg.RequestRetry, time.Duration(cfg.MaxRetryInterval)*time.Second, cfg.MaxRetryCredentials)
	}

	// Update log level dynamically when debug flag changes
	if oldCfg == nil || oldCfg.Debug != cfg.Debug {
		util.SetLogLevel(cfg)
	}

	prevSecretEmpty := true
	if oldCfg != nil {
		prevSecretEmpty = oldCfg.RemoteManagement.SecretKey == ""
	}
	newSecretEmpty := cfg.RemoteManagement.SecretKey == ""
	if s.envManagementSecret {
		s.registerManagementRoutes()
		if s.managementRoutesEnabled.CompareAndSwap(false, true) {
			log.Info("management routes enabled via MANAGEMENT_PASSWORD")
		} else {
			s.managementRoutesEnabled.Store(true)
		}
	} else {
		switch {
		case prevSecretEmpty && !newSecretEmpty:
			s.registerManagementRoutes()
			if s.managementRoutesEnabled.CompareAndSwap(false, true) {
				log.Info("management routes enabled after secret key update")
			} else {
				s.managementRoutesEnabled.Store(true)
			}
		case !prevSecretEmpty && newSecretEmpty:
			if s.managementRoutesEnabled.CompareAndSwap(true, false) {
				log.Info("management routes disabled after secret key removal")
			} else {
				s.managementRoutesEnabled.Store(false)
			}
		default:
			s.managementRoutesEnabled.Store(!newSecretEmpty)
		}
	}
	redisqueue.SetEnabled(s.managementRoutesEnabled.Load() || (cfg != nil && cfg.Home.Enabled))

	s.applyAccessConfig(oldCfg, cfg)
	s.cfg = cfg
	s.wsAuthEnabled.Store(cfg.WebsocketAuth)
	if oldCfg != nil && s.wsAuthChanged != nil && oldCfg.WebsocketAuth != cfg.WebsocketAuth {
		s.wsAuthChanged(oldCfg.WebsocketAuth, cfg.WebsocketAuth)
	}
	managementasset.SetCurrentConfig(cfg)
	// Save YAML snapshot for next comparison
	s.oldConfigYaml, _ = yaml.Marshal(cfg)

	s.handlers.UpdateClients(effectiveSDKConfig(cfg))
	s.handlers.SetPluginHost(s.pluginHost)

	if s.mgmt != nil {
		s.mgmt.SetConfig(cfg)
		s.mgmt.SetAuthManager(s.handlers.AuthManager)
		s.mgmt.SetPluginHost(s.pluginHost)
	}
	s.refreshPluginManagementRoutes()

	// Notify Amp module only when Amp config has changed.
	ampConfigChanged := oldCfg == nil || !reflect.DeepEqual(oldCfg.AmpCode, cfg.AmpCode)
	if ampConfigChanged {
		if s.ampModule != nil {
			log.Debugf("triggering amp module config update")
			if err := s.ampModule.OnConfigUpdated(cfg); err != nil {
				log.Errorf("failed to update Amp module config: %v", err)
			}
		} else {
			log.Warnf("amp module is nil, skipping config update")
		}
	}

	// Count client sources from configuration and auth store.
	authEntries := 0
	if cfg != nil && !cfg.Home.Enabled {
		tokenStore := sdkAuth.GetTokenStore()
		if dirSetter, ok := tokenStore.(interface{ SetBaseDir(string) }); ok {
			dirSetter.SetBaseDir(cfg.AuthDir)
		}
		authEntries = util.CountAuthFiles(context.Background(), tokenStore)
	}
	geminiAPIKeyCount := len(cfg.GeminiKey)
	claudeAPIKeyCount := len(cfg.ClaudeKey)
	codexAPIKeyCount := len(cfg.CodexKey)
	vertexAICompatCount := len(cfg.VertexCompatAPIKey)
	openAICompatCount := 0
	for i := range cfg.OpenAICompatibility {
		entry := cfg.OpenAICompatibility[i]
		if entry.Disabled {
			continue
		}
		openAICompatCount += len(entry.APIKeyEntries)
	}

	total := authEntries + geminiAPIKeyCount + claudeAPIKeyCount + codexAPIKeyCount + vertexAICompatCount + openAICompatCount
	fmt.Printf("server clients and configuration updated: %d clients (%d auth entries + %d Gemini API keys + %d Claude API keys + %d Codex keys + %d Vertex-compat + %d OpenAI-compat)\n",
		total,
		authEntries,
		geminiAPIKeyCount,
		claudeAPIKeyCount,
		codexAPIKeyCount,
		vertexAICompatCount,
		openAICompatCount,
	)
}

func (s *Server) SetWebsocketAuthChangeHandler(fn func(bool, bool)) {
	if s == nil {
		return
	}
	s.wsAuthChanged = fn
}

// (management handlers moved to internal/api/handlers/management)

// AuthMiddleware returns a Gin middleware handler that authenticates requests
// using the configured authentication providers. When no providers are available,
// it allows all requests (legacy behaviour).
func AuthMiddleware(manager *sdkaccess.Manager) gin.HandlerFunc {
	return func(c *gin.Context) {
		if manager == nil {
			c.Next()
			return
		}

		result, err := manager.Authenticate(c.Request.Context(), c.Request)
		if err == nil {
			if result != nil {
				c.Set("userApiKey", result.Principal)
				c.Set("accessProvider", result.Provider)
				if len(result.Metadata) > 0 {
					c.Set("accessMetadata", result.Metadata)
				}
			}
			c.Next()
			return
		}

		statusCode := err.HTTPStatusCode()
		if statusCode >= http.StatusInternalServerError {
			log.Errorf("authentication middleware error: %v", err)
		}
		c.AbortWithStatusJSON(statusCode, gin.H{"error": err.Message})
	}
}

func configuredSignatureCacheEnabled(cfg *config.Config) bool {
	if cfg != nil && cfg.AntigravitySignatureCacheEnabled != nil {
		return *cfg.AntigravitySignatureCacheEnabled
	}
	return true
}

func applySignatureCacheConfig(oldCfg, cfg *config.Config) {
	newVal := configuredSignatureCacheEnabled(cfg)
	newStrict := configuredSignatureBypassStrict(cfg)
	if oldCfg == nil {
		cache.SetSignatureCacheEnabled(newVal)
		cache.SetSignatureBypassStrictMode(newStrict)
		return
	}

	oldVal := configuredSignatureCacheEnabled(oldCfg)
	if oldVal != newVal {
		cache.SetSignatureCacheEnabled(newVal)
	}

	oldStrict := configuredSignatureBypassStrict(oldCfg)
	if oldStrict != newStrict {
		cache.SetSignatureBypassStrictMode(newStrict)
	}
}

func configuredSignatureBypassStrict(cfg *config.Config) bool {
	if cfg != nil && cfg.AntigravitySignatureBypassStrict != nil {
		return *cfg.AntigravitySignatureBypassStrict
	}
	return false
}
