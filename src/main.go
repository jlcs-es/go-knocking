package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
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

type ApiKeyHeader struct {
	ApiKey string `header:"X-Api-Key" binding:"required"`
}

func (this *GoKnockingHandler) GetHealth(c *gin.Context) {
	c.Status(http.StatusOK)
}

type GetStatusResponse struct {
	IPAddress        string `json:"ip_address"`
	Whitelisted      bool   `json:"whitelisted"`
	ExpiresAt        int64  `json:"expires_at"`
	ExpiresInSeconds int64  `json:"expires_in_seconds"`
}

func (this *GoKnockingHandler) GetStatus(c *gin.Context) {
	// Only allow with api key
	_, err := this.getAPIKeyOrUnauthorized(c)
	if err != nil {
		log.Print(err.Error())
		return
	}

	ok, expirationTimestamp, err := this.WhitelistVault.VerifyIP(c.ClientIP())
	if err != nil {
		log.Printf("Error verifying client IP [%s]: %v", c.ClientIP(), err)
		c.Status(http.StatusInternalServerError)
		return
	}

	expiresInSeconds := time.Until(time.Unix(expirationTimestamp, 0))

	r := GetStatusResponse{
		IPAddress:        c.ClientIP(),
		Whitelisted:      ok,
		ExpiresAt:        expirationTimestamp,
		ExpiresInSeconds: int64(expiresInSeconds),
	}
	c.JSON(http.StatusOK, r)
}

func (this *GoKnockingHandler) GetVerify(c *gin.Context) {
	ok, _, _ := this.WhitelistVault.VerifyIP(c.ClientIP())
	if ok {
		c.Status(http.StatusOK)
	} else {
		c.Status(http.StatusForbidden) // 403 instead of 401 to avoid apps loging out
	}
}

type PostKnockBody struct {
	IPAddress string `json:"ip_address"`
	TTL       int    `json:"ttl"`
}

type PostKnockResponse struct {
	WhitelistedEntry string `json:"whitelisted_entry"`
	ExpiresAt        int64  `json:"expires_at"`
	ExpiresInSeconds int64  `json:"expires_in_seconds"`
}

const MAX_KNOCK_BODY_BYTES = 4096
const MAX_TTL = 5184000

func (this *GoKnockingHandler) PostKnock(c *gin.Context) {
	clientIP := c.ClientIP()

	// Get API Key
	apiKeyConfiguration, err := this.getAPIKeyOrUnauthorized(c)
	if err != nil {
		log.Print(err.Error())
		return
	}

	// Wrap the body reader so only MaxUploadSize bytes are allowed
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MAX_KNOCK_BODY_BYTES)

	// Read the request body
	var body PostKnockBody
	if err := c.ShouldBind(&body); err != nil {
		log.Printf("Error reading knock body: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{"error": "error reading knock body"})
		return
	}

	// Get IP or CIDR to register
	ipOrCIDR := clientIP
	if len(body.IPAddress) != 0 {
		// Only with allowed api key
		if !apiKeyConfiguration.AllowRemoteWhitelist {
			log.Printf("API key lacks remote whitelist permission for client [%s] - apikeyName=[%s]: cidr=[%s]", clientIP, apiKeyConfiguration.Name, body.IPAddress)
			c.JSON(http.StatusUnauthorized, gin.H{"error": "API key lacks remote whitelist permission."})
			return
		}
		// Only if safe prefix
		if !isSafeCIDR(body.IPAddress) {
			log.Printf("Unsafe CIDR by client [%s] - apikeyName=[%s]: cidr=[%s]", clientIP, apiKeyConfiguration.Name, body.IPAddress)
			c.JSON(http.StatusBadRequest, gin.H{"error": "CIDR range too broad. Maximum 65536 addresses allowed."})
			return
		}
		ipOrCIDR = body.IPAddress
	}

	// Get TTL
	max_ttl := min(MAX_TTL, apiKeyConfiguration.MaxTTL)
	ttl := max_ttl
	if body.TTL > 0 {
		ttl = min(ttl, body.TTL)
	}

	// Calculate expirationTimestamp
	expiresAt := time.Now().Add(time.Duration(ttl) * time.Second).Unix()

	// Insert whitelist entry
	err = this.WhitelistVault.InsertEntry(ipOrCIDR, expiresAt)
	if err != nil {
		log.Printf("Error inserting entry from [%s] - k: [%s] - v: [%d] - err: %v", clientIP, ipOrCIDR, expiresAt, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Internal error."})
		return
	}

	log.Printf("Successfully whitelisted [%s] for [%d] seconds. Requested by [%s] - apikeyName=[%s]", ipOrCIDR, ttl, clientIP, apiKeyConfiguration.Name)

	r := PostKnockResponse{
		WhitelistedEntry: ipOrCIDR,
		ExpiresAt:        expiresAt,
		ExpiresInSeconds: int64(ttl),
	}
	c.JSON(http.StatusOK, r)
}

type GetWhitelistResponse struct {
	Whitelisted map[string]int64 `json:"whitelisted"`
}

func (this *GoKnockingHandler) GetWhitelist(c *gin.Context) {
	// Only allow with special api key
	apiKeyConfiguration, err := this.getAPIKeyOrUnauthorized(c)
	if err != nil {
		log.Print(err.Error())
		return
	}
	if !apiKeyConfiguration.AllowAdminWhitelist {
		c.JSON(http.StatusForbidden, gin.H{"error": "Forbidden."})
		return
	}

	whitelisted, err := this.WhitelistVault.GetAll()
	if err != nil {
		log.Panicf("failed to get whitelist: %v", err)
	}
	r := GetWhitelistResponse{
		Whitelisted: whitelisted,
	}
	c.JSON(http.StatusOK, r)
}

func isSafeCIDR(cidr string) bool {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	if prefix.Addr().Is4() {
		return prefix.Bits() >= 16
	}
	if prefix.Addr().Is6() {
		return prefix.Bits() >= 64
	}
	return false
}

func (this *GoKnockingHandler) getAPIKeyOrUnauthorized(c *gin.Context) (*config.APIKeyConfiguration, error) {
	clientIP := c.ClientIP()

	// Get API Key from headers
	h := ApiKeyHeader{}
	if err := c.ShouldBindHeader(&h); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or missing API key."})
		return nil, fmt.Errorf("Invalid or missing API key provided by [%s]", clientIP)
	}

	// Search the API Key entry in configuration
	apiKeyConfiguration := this.Configuration.GetAPIKeyConfiguration(h.ApiKey)
	if apiKeyConfiguration == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or missing API key."})
		return nil, fmt.Errorf("Invalid or missing API key provided by [%s]: apikey=[%s...]", clientIP, h.ApiKey[:5])
	}

	return apiKeyConfiguration, nil
}
