package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/jlcs-es/go-knocking/config"
	"github.com/jlcs-es/go-knocking/whitelist"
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
		log.Fatalf("failed to load configuration: %v", err)
	}

	// Open WhitelistVault
	wlVault, err := whitelist.OpenVault(config.Whitelist.StoragePath)
	if err != nil {
		log.Fatalf("failed to open whitelist vault: %v", err)
	}

	// Set up vault cleanup
	go func() {
		tick := time.Tick(time.Duration(config.Whitelist.CleanupIntervalSeconds) * time.Second)
		for range tick {
			log.Print("Vault cleanup start")
			count, err := wlVault.CleanInvalidOrExpired()
			if err != nil {
				log.Fatalf("failure cleaning whitelist vault: %v", err)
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
		log.Fatalf("failed to set trusted proxies: %v", err)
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

	// Set endpoints
	r.GET("/health", handler.GetHealth)
	r.GET("/status", handler.GetStatus)
	r.GET("/verify", handler.GetVerify)
	r.POST("/knock", handler.PostKnock)
	r.GET("/whitelist", handler.GetWhitelist)

	// Start server on port 8080 (default)
	if err := r.Run(); err != nil {
		log.Fatalf("failed to run server: %v", err)
	}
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
