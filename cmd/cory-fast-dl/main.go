package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/reidentify/cory-fast-dl/internal/cli"
	"github.com/reidentify/cory-fast-dl/internal/gui"
	"github.com/reidentify/cory-fast-dl/pkg/clipboard"
	"github.com/reidentify/cory-fast-dl/pkg/config"
	"github.com/reidentify/cory-fast-dl/pkg/engine"
	"github.com/reidentify/cory-fast-dl/pkg/types"
)

func buildDeps() cli.Deps {
	return cli.Deps{
		NewEngine: func(cfg *config.Config) types.Engine {
			return engine.New(cfg)
		},
		CopyClipboard: func(text string) error {
			_, err := clipboard.CopyWithOSC52(text, os.Stderr)
			return err
		},
		RunGUI: func(ctx context.Context, cfg *config.Config, eng types.Engine, opts cli.GUIOptions) error {
			return gui.Run(ctx, cfg, eng, gui.Options{
				ListenAddr: opts.ListenAddr,
				Headless:   opts.Headless,
				AuthToken:  opts.AuthToken,
				ConfigPath: opts.ConfigPath,
			})
		},
		RunSelftest: runSelftest,
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Execute(ctx, os.Args[1:], buildDeps(), os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
