package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/jlcs-es/go-knocking/config"
	"github.com/jlcs-es/go-knocking/httphandler"
	"github.com/jlcs-es/go-knocking/ratelimit"
	"github.com/jlcs-es/go-knocking/whitelist"
	"golang.org/x/time/rate"
)

func main() {

	argsWithoutProg := os.Args[1:]
	if len(argsWithoutProg) == 0 {
		startBackendServer()
		return
	}

	switch argsWithoutProg[0] {
	case "generate-api-key":
		generateRandomAPIKey()
	default:
		fmt.Println("unknown command")
		os.Exit(1)
	}
}

func generateRandomAPIKey() {
	cleartext, hashed, err := config.GenerateRandomAPIKey()
	if err != nil {
		panic(err)
	}
	fmt.Println("Generated new random API Key")
	fmt.Println("! Copy the hash into your configuration file")
	fmt.Println("! Save the cleartext for use in your clients\n")
	fmt.Printf("* API Key: %s\n", cleartext)
	fmt.Printf("* Hashed: %s\n", hashed)
}

func startBackendServer() {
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
	handler := &httphandler.GoKnockingHandler{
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
