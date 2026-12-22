package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/LorieL06/loriel-shield/internal/app"
	"github.com/LorieL06/loriel-shield/internal/config"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("shield", flag.ContinueOnError)
	configPath := fs.String("config", "shield.yaml", "path to the YAML config file")
	checkOnly := fs.Bool("check", false, "validate the config and exit")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Println(version)
		return 0
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.Log.SlogLevel()}))

	a, err := app.New(cfg, logger, version)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if *checkOnly {
		fmt.Printf("config %s is valid\n", *configPath)
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := a.Run(ctx); err != nil {
		logger.Error("shield stopped with an error", "error", err)
		return 1
	}
	logger.Info("shutdown complete")
	return 0
}
