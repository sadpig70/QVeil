// Package collector scrapes Envoy /stats/prometheus and extracts PQC cipher metrics.
package collector

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EnvoyScraper fetches raw Prometheus text metrics from an Envoy admin endpoint.
type EnvoyScraper struct {
	// AdminURL is the base URL of the Envoy admin API, e.g., "http://localhost:9901".
	AdminURL   string
	httpClient *http.Client
	mu         sync.RWMutex
	// last stores the most recently scraped metric lines.
	last []MetricLine
}

// MetricLine represents a single parsed Prometheus metric line.
type MetricLine struct {
	Name   string
	Labels map[string]string
	Value  float64
}

// NewEnvoyScraper creates a scraper targeting the given Envoy admin URL.
func NewEnvoyScraper(adminURL string) *EnvoyScraper {
	return &EnvoyScraper{
		AdminURL: adminURL,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// Scrape fetches and parses the Prometheus stats from Envoy.
// Returns the list of parsed MetricLines.
func (s *EnvoyScraper) Scrape(ctx context.Context) ([]MetricLine, error) {
	url := s.AdminURL + "/stats/prometheus"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("building request to %s: %w", url, err)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("scraping %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("envoy stats returned HTTP %d", resp.StatusCode)
	}

	lines, err := parsePrometheusText(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("parsing prometheus text: %w", err)
	}

	s.mu.Lock()
	s.last = lines
	s.mu.Unlock()

	return lines, nil
}

// LastMetrics returns the most recently scraped metric lines (without fetching).
func (s *EnvoyScraper) LastMetrics() []MetricLine {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]MetricLine, len(s.last))
	copy(result, s.last)
	return result
}

// parsePrometheusText parses Prometheus text format (line by line).
// It handles metric lines of the form:
//
//	metric_name{label="value",...} 123.456
//	metric_name 42
func parsePrometheusText(r io.Reader) ([]MetricLine, error) {
	var lines []MetricLine
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue // skip comments and empty lines
		}

		ml, err := parseMetricLine(line)
		if err != nil {
			continue // skip malformed lines
		}
		lines = append(lines, ml)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return lines, nil
}

// parseMetricLine parses a single Prometheus metric line.
func parseMetricLine(line string) (MetricLine, error) {
	// Find the last space (value separator)
	lastSpace := strings.LastIndex(line, " ")
	if lastSpace < 0 {
		return MetricLine{}, fmt.Errorf("no space in metric line: %q", line)
	}
	valueStr := line[lastSpace+1:]
	nameAndLabels := line[:lastSpace]

	value, err := strconv.ParseFloat(valueStr, 64)
	if err != nil {
		return MetricLine{}, fmt.Errorf("parsing value %q: %w", valueStr, err)
	}

	// Parse name and optional labels
	var name string
	labels := make(map[string]string)

	braceOpen := strings.Index(nameAndLabels, "{")
	if braceOpen < 0 {
		name = nameAndLabels
	} else {
		name = nameAndLabels[:braceOpen]
		braceClose := strings.LastIndex(nameAndLabels, "}")
		if braceClose < 0 {
			return MetricLine{}, fmt.Errorf("unclosed label brace in: %q", nameAndLabels)
		}
		labelStr := nameAndLabels[braceOpen+1 : braceClose]
		labels = parseLabels(labelStr)
	}

	return MetricLine{Name: name, Labels: labels, Value: value}, nil
}

// parseLabels parses a comma-separated label string like: key1="val1",key2="val2"
func parseLabels(s string) map[string]string {
	labels := make(map[string]string)
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		eq := strings.Index(pair, "=")
		if eq < 0 {
			continue
		}
		k := pair[:eq]
		v := strings.Trim(pair[eq+1:], `"`)
		labels[k] = v
	}
	return labels
}

// StartScrapeLoop starts a background goroutine that scrapes Envoy every interval.
// It calls the onMetrics callback with each scraped batch.
// Cancel the context to stop the loop.
func (s *EnvoyScraper) StartScrapeLoop(ctx context.Context, interval time.Duration, onMetrics func([]MetricLine)) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				metrics, err := s.Scrape(ctx)
				if err != nil {
					// Log error but continue — Envoy may be temporarily unavailable
					continue
				}
				if onMetrics != nil {
					onMetrics(metrics)
				}
			}
		}
	}()
}
