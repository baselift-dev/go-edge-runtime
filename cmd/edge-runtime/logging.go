package main

import (
	"fmt"
	"io"
	"log/slog"
)

type logOptions struct {
	verbose, quiet, source bool
}

// Native global flags can appear on either side of the subcommand. Preserve
// values supplied with '=' and arguments after '--' for the command parser.
func parseGlobalOptions(args []string) ([]string, logOptions, error) {
	remaining := make([]string, 0, len(args))
	var options logOptions
	for i, arg := range args {
		if arg == "--" {
			remaining = append(remaining, args[i:]...)
			break
		}
		switch arg {
		case "--verbose", "-v":
			options.verbose = true
		case "--quiet", "-q":
			options.quiet = true
		case "--log-source":
			options.source = true
		default:
			remaining = append(remaining, arg)
		}
	}
	if options.verbose && options.quiet {
		return nil, options, fmt.Errorf("--verbose and --quiet cannot be used together")
	}
	return remaining, options, nil
}

func (o logOptions) logger(output io.Writer) *slog.Logger {
	level := slog.LevelInfo
	if o.verbose {
		level = slog.LevelDebug
	}
	if o.quiet {
		level = slog.Level(100)
	}
	return slog.New(slog.NewTextHandler(output, &slog.HandlerOptions{Level: level, AddSource: o.source}))
}
