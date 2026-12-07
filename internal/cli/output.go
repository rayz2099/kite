package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

const (
	outputText = "text"
	outputJSON = "json"
)

type printer struct {
	out    io.Writer
	format string
}

func newPrinter(out io.Writer, rawFormat string) (*printer, error) {
	norm := strings.ToLower(strings.TrimSpace(rawFormat))
	if norm == "" {
		norm = outputText
	}
	if norm != outputText && norm != outputJSON {
		return nil, fmt.Errorf("unsupported output format %q (expected text or json)", rawFormat)
	}
	return &printer{out: out, format: norm}, nil
}

func (p *printer) isJSON() bool {
	return p.format == outputJSON
}

func (p *printer) printJSON(v any) error {
	enc := json.NewEncoder(p.out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode json output: %w", err)
	}
	return nil
}

func (p *printer) printKV(rows [][2]string) error {
	tw := tabwriter.NewWriter(p.out, 0, 4, 2, ' ', 0)
	for _, r := range rows {
		if _, err := fmt.Fprintf(tw, "%s:\t%s\n", r[0], r[1]); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func (p *printer) printTable(headers []string, rows [][]string) error {
	tw := tabwriter.NewWriter(p.out, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, strings.Join(headers, "\t")); err != nil {
		return err
	}
	for _, row := range rows {
		if _, err := fmt.Fprintln(tw, strings.Join(row, "\t")); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func boolWord(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

func formatBytes(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	const unit = 1024.0
	v := float64(n)
	switch {
	case v >= unit*unit*unit:
		return fmt.Sprintf("%.2f GiB", v/(unit*unit*unit))
	case v >= unit*unit:
		return fmt.Sprintf("%.2f MiB", v/(unit*unit))
	case v >= unit:
		return fmt.Sprintf("%.1f KiB", v/unit)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func formatRate(bytesPerSec int64) string {
	return formatBytes(bytesPerSec) + "/s"
}

func parseToggle(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "on", "true", "1", "enable", "enabled", "yes":
		return true, nil
	case "off", "false", "0", "disable", "disabled", "no":
		return false, nil
	default:
		return false, fmt.Errorf("invalid toggle value %q (expected on or off)", raw)
	}
}
