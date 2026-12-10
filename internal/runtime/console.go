package runtime

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
)

func (m *Manager) logConsole(w *Worker, level, message string) {
	if w.Kind == "user" {
		if m.Config.EventWorker != "" {
			// Native sends user logs only to the event sink when configured;
			// quiet controls the host logger, not the event stream itself.
			m.emit(w, "Log", map[string]any{"msg": message, "level": level})
		} else {
			// The pinned native non-tracing build logs all console levels at
			// the host error level, with the original console level in text.
			slog.Error("[" + level + "] " + strings.TrimSuffix(message, "\n"))
		}
		return
	}
	// Main/event consoles use core.print in native and bypass CLI log filters.
	output := os.Stdout
	if level == "Warning" || level == "Error" {
		output = os.Stderr
	}
	fmt.Fprint(output, message)
}
