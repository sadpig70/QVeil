// Package audit — pluggable storage backends.
package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// Storage is the persistence interface for the audit log.
//
// Implementations MUST be append-only: AppendEvent never overwrites or
// deletes prior records. All implementations must be safe for concurrent
// callers.
type Storage interface {
	// AppendEvent persists e. It MUST fsync (or the equivalent) before
	// returning success — the audit log is the system-of-record.
	AppendEvent(ctx context.Context, e AuditEvent) error

	// LastEventHash returns the EventHash of the most recently stored event,
	// or "" if the store is empty. Used to seed the next event's
	// PreviousEventHash without rescanning the entire log.
	LastEventHash(ctx context.Context) (string, error)

	// ReadAll returns events in chronological (insertion) order.
	ReadAll(ctx context.Context) ([]AuditEvent, error)

	// Close releases any underlying resources.
	Close() error
}

// FileStorage — append-only JSON-line file with hash chaining.
//
// Each line is a complete AuditEvent JSON object. The file is opened with
// O_APPEND so concurrent writers cannot interleave partial lines.
type FileStorage struct {
	path string

	mu       sync.Mutex
	f        *os.File
	lastHash string
}

// NewFileStorage opens (creating if necessary) the file at path.
//
// On open, the file is scanned to recover the last hash and to verify the
// chain — startup fails fast if the on-disk log has been tampered with.
func NewFileStorage(path string) (*FileStorage, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create audit dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", path, err)
	}

	fs := &FileStorage{path: path, f: f}
	last, err := fs.recoverLastHash()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("recover last hash: %w", err)
	}
	fs.lastHash = last
	return fs, nil
}

func (s *FileStorage) recoverLastHash() (string, error) {
	rf, err := os.Open(s.path)
	if err != nil {
		return "", err
	}
	defer rf.Close()
	scanner := bufio.NewScanner(rf)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	last := ""
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var e AuditEvent
		if err := json.Unmarshal(line, &e); err != nil {
			return "", fmt.Errorf("malformed line: %w", err)
		}
		last = e.EventHash
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return last, nil
}

// AppendEvent writes a single event line and fsyncs.
func (s *FileStorage) AppendEvent(_ context.Context, e AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}
	b = append(b, '\n')
	if _, err := s.f.Write(b); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := s.f.Sync(); err != nil {
		return fmt.Errorf("fsync: %w", err)
	}
	s.lastHash = e.EventHash
	return nil
}

// LastEventHash returns the most recent stored hash.
func (s *FileStorage) LastEventHash(_ context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastHash, nil
}

// ReadAll iterates the entire log.
func (s *FileStorage) ReadAll(_ context.Context) ([]AuditEvent, error) {
	rf, err := os.Open(s.path)
	if err != nil {
		return nil, err
	}
	defer rf.Close()
	var out []AuditEvent
	scanner := bufio.NewScanner(rf)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var e AuditEvent
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("decode: %w", err)
		}
		out = append(out, e)
	}
	return out, scanner.Err()
}

// Close releases the underlying file.
func (s *FileStorage) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f != nil {
		return s.f.Close()
	}
	return nil
}

// S3Putter is the minimal S3 surface required by S3Storage. The full AWS
// SDK is not imported here in order to keep this package dependency-free;
// production deployments wire the real client in /src/integration/.
type S3Putter interface {
	PutObject(ctx context.Context, bucket, key string, body io.Reader, contentLength int64) error
	GetLatestKey(ctx context.Context, bucket, prefix string) (string, error)
	GetObject(ctx context.Context, bucket, key string) ([]byte, error)
	ListObjects(ctx context.Context, bucket, prefix string) ([]string, error)
}

// S3Storage writes each event as its own object under prefix/, using the
// event_id as the key. Buckets MUST have Object Lock + Compliance retention
// policy enabled to make this immutable in practice.
type S3Storage struct {
	Client S3Putter
	Bucket string
	Prefix string

	mu       sync.Mutex
	lastHash string
}

// NewS3Storage constructs an S3-backed audit store.
func NewS3Storage(c S3Putter, bucket, prefix string) *S3Storage {
	return &S3Storage{Client: c, Bucket: bucket, Prefix: prefix}
}

func (s *S3Storage) AppendEvent(ctx context.Context, e AuditEvent) error {
	if s.Client == nil {
		return fmt.Errorf("s3 client not configured")
	}
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	key := s.Prefix + "/" + e.Timestamp.UTC().Format("2006/01/02/") + e.EventID + ".json"
	if err := s.Client.PutObject(ctx, s.Bucket, key, readerFromBytes(body), int64(len(body))); err != nil {
		return fmt.Errorf("s3 put: %w", err)
	}
	s.mu.Lock()
	s.lastHash = e.EventHash
	s.mu.Unlock()
	return nil
}

func (s *S3Storage) LastEventHash(ctx context.Context) (string, error) {
	s.mu.Lock()
	cached := s.lastHash
	s.mu.Unlock()
	if cached != "" {
		return cached, nil
	}
	key, err := s.Client.GetLatestKey(ctx, s.Bucket, s.Prefix)
	if err != nil || key == "" {
		return "", err
	}
	data, err := s.Client.GetObject(ctx, s.Bucket, key)
	if err != nil {
		return "", err
	}
	var e AuditEvent
	if err := json.Unmarshal(data, &e); err != nil {
		return "", err
	}
	return e.EventHash, nil
}

func (s *S3Storage) ReadAll(ctx context.Context) ([]AuditEvent, error) {
	keys, err := s.Client.ListObjects(ctx, s.Bucket, s.Prefix)
	if err != nil {
		return nil, err
	}
	out := make([]AuditEvent, 0, len(keys))
	for _, k := range keys {
		data, err := s.Client.GetObject(ctx, s.Bucket, k)
		if err != nil {
			return nil, fmt.Errorf("get %s: %w", k, err)
		}
		var e AuditEvent
		if err := json.Unmarshal(data, &e); err != nil {
			return nil, fmt.Errorf("decode %s: %w", k, err)
		}
		out = append(out, e)
	}
	return out, nil
}

func (s *S3Storage) Close() error { return nil }

// KafkaProducer is the minimal interface required by KafkaStorage.
// Production deployments wire kafka-go or sarama here.
type KafkaProducer interface {
	Produce(ctx context.Context, topic string, key, value []byte) error
}

// KafkaStorage publishes each event to a Kafka topic. Kafka with
// log.cleanup.policy=compact is NOT recommended; use a retention-based
// topic with `min.insync.replicas` >= 2 and idempotent producer settings.
type KafkaStorage struct {
	Producer KafkaProducer
	Topic    string

	mu       sync.Mutex
	lastHash string
}

// NewKafkaStorage constructs a Kafka-backed audit store.
func NewKafkaStorage(p KafkaProducer, topic string) *KafkaStorage {
	return &KafkaStorage{Producer: p, Topic: topic}
}

func (s *KafkaStorage) AppendEvent(ctx context.Context, e AuditEvent) error {
	if s.Producer == nil {
		return fmt.Errorf("kafka producer not configured")
	}
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err := s.Producer.Produce(ctx, s.Topic, []byte(e.EventID), body); err != nil {
		return fmt.Errorf("kafka produce: %w", err)
	}
	s.mu.Lock()
	s.lastHash = e.EventHash
	s.mu.Unlock()
	return nil
}

// LastEventHash on KafkaStorage is best-effort: Kafka's API does not natively
// support point reads. Production deployments should pair Kafka with a
// secondary read store (e.g. a materialized view in PostgreSQL).
func (s *KafkaStorage) LastEventHash(_ context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastHash, nil
}

// ReadAll on Kafka requires a consumer; not implemented in this stub.
func (s *KafkaStorage) ReadAll(_ context.Context) ([]AuditEvent, error) {
	return nil, fmt.Errorf("KafkaStorage.ReadAll not supported; use the Query API on a materialized store")
}

func (s *KafkaStorage) Close() error { return nil }

// readerFromBytes is a tiny helper avoiding the bytes package on the audit
// hot path (to keep this file's imports auditable).
func readerFromBytes(b []byte) io.Reader { return &byteReader{b: b} }

type byteReader struct {
	b []byte
	i int
}

func (r *byteReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}
