package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/jlcs-es/go-knocking/config"
	"github.com/jlcs-es/go-knocking/ratelimit"
	"github.com/jlcs-es/go-knocking/whitelist"
	"golang.org/x/time/rate"
)

type GoKnockingHandler struct {
	Configuration  *config.Configuration
	WhitelistVault *whitelist.WhitelistVault
}

func main() {
	// Load Configuration
	config_path, ok := os.LookupEnv("KNOCKING_CONFIG_PATH")
	if !ok {
		config_path = "config/testdata/example.config.yaml" // TODO change
	}
	config, err := config.LoadConfiguration(config_path)
	if err != nil {
		log.Panicf("failed to load configuration: %v", err)
	}

	// Open WhitelistVault
	wlVault, err := whitelist.OpenVault(config.Whitelist.StoragePath)
	if err != nil {
		log.Panicf("failed to open whitelist vault: %v", err)
	}
	defer wlVault.Close()

	// Set up vault cleanup
	go func() {
		tick := time.Tick(time.Duration(config.Whitelist.CleanupIntervalSeconds) * time.Second)
		for range tick {
			log.Print("Vault cleanup start")
			count, err := wlVault.Cleanup()
			if err != nil {
				log.Panicf("failure cleaning whitelist vault: %v", err)
			}
			log.Printf("Vault cleanup finished: %d", count)
		}
	}()

	// Set up Handlers and Engine
	handler := &GoKnockingHandler{
		Configuration:  config,
		WhitelistVault: wlVault,
	}

	r := gin.Default()

	// Set Trusted Proxies
	log.Printf("configuring trusted proxies: %s", config.Server.TrustedProxies)
	if len(config.Server.TrustedProxies) == 0 {
		err = r.SetTrustedProxies(nil)
	} else {
		err = r.SetTrustedProxies(config.Server.TrustedProxies)
	}
	if err != nil {
		log.Panicf("failed to set trusted proxies: %v", err)
	}

	// Set CORS
	if len(config.Cors.AllowedOrigin) > 0 {
		cors_config := cors.DefaultConfig()
		cors_config.AllowOrigins = []string{config.Cors.AllowedOrigin}
		cors_config.AllowMethods = []string{"GET", "POST"}
		cors_config.AllowHeaders = []string{"X-Api-Key"}
		r.Use(cors.New(cors_config))
		log.Printf("configured CORS: %v", cors_config)
	}

	// Set Rate Limiter
	rateLimiterMW := ratelimit.NewIPRateLimiter(
		rate.Limit(config.Security.KnockRateLimit.Rate),
		config.Security.KnockRateLimit.Burst,
	).Middleware()

	// Set endpoints
	r.GET("/health", handler.GetHealth)
	r.GET("/status", rateLimiterMW, handler.GetStatus)
	r.GET("/verify", handler.GetVerify)
	r.POST("/knock", rateLimiterMW, handler.PostKnock)
	r.GET("/whitelist", handler.GetWhitelist)

	// Graceful shutdown server

	srv := &http.Server{
		Addr:    ":8080",
		Handler: r,
	}

	// Initializing the server in a goroutine so that
	// it won't block the graceful shutdown handling below
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("listen: %s\n", err)
		}
	}()

	// Wait for interrupt signal to gracefully shutdown the server with
	// a timeout of 5 seconds.
	quit := make(chan os.Signal, 1)
	// kill (no param) default send syscall.SIGTERM
	// kill -2 is syscall.SIGINT
	// kill -9 is syscall.SIGKILL but can't be caught, so don't need to add it
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down server...")

	// The context is used to inform the server it has 5 seconds to finish
	// the request it is currently handling
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		log.Fatal("Server forced to shutdown:", err)
	}

	log.Println("Server exiting...")
}

func (this *GoKnockingHandler) GetHealth(c *gin.Context) {
	// TODO check config loaded
	c.Status(http.StatusOK)
}

type GetStatusResponse struct {
	IPAddress        string `json:"ip_address"`
	Whitelisted      bool   `json:"whitelisted"`
	ExpiresAt        int64  `json:"expires_at"`
	ExpiresInSeconds int64  `json:"expires_in_seconds"`
}

func (this *GoKnockingHandler) GetStatus(c *gin.Context) {
}

func (this *GoKnockingHandler) GetVerify(c *gin.Context) {
}

type PostKnockResponse struct {
	WhitelistedEntry string `json:"whitelisted_entry"`
	ExpiresAt        int64  `json:"expires_at"`
	ExpiresInSeconds int64  `json:"expires_in_seconds"`
}

func (this *GoKnockingHandler) PostKnock(c *gin.Context) {
	// TODO only allow with special api key

	// TODO calculate expirationTimestamp, check max_ttl

	expiresAt := time.Now().Add(10 * time.Second).Unix()
	this.WhitelistVault.InsertEntry(c.ClientIP(), expiresAt)

	r := PostKnockResponse{
		WhitelistedEntry: c.ClientIP(),
		ExpiresAt:        expiresAt,
		ExpiresInSeconds: 10,
	}
	c.JSON(http.StatusOK, r)
}

type GetWhitelistResponse struct {
	Whitelisted map[string]int64 `json:"whitelisted"`
}

func (this *GoKnockingHandler) GetWhitelist(c *gin.Context) {
	// TODO only allow with special api key
	whitelisted, err := this.WhitelistVault.GetAll()
	if err != nil {
		log.Panicf("failed to get whitelist: %v", err)
	}
	r := GetWhitelistResponse{
		Whitelisted: whitelisted,
	}
	c.JSON(http.StatusOK, r)
}
