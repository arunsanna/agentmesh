package telemetry

import (
	"context"
	"testing"
)

func TestInitTracerNoEndpoint(t *testing.T) {
	// Without OTEL_EXPORTER_OTLP_ENDPOINT, should use noop tracer
	shutdown, err := InitTracer("test-service")
	if err != nil {
		t.Fatalf("InitTracer failed: %v", err)
	}

	if shutdown == nil {
		t.Error("Shutdown function should not be nil")
	}

	// Shutdown should work without error
	if err := shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown failed: %v", err)
	}
}

func TestTracer(t *testing.T) {
	// Initialize first
	_, _ = InitTracer("test-service")

	tr := Tracer()
	if tr == nil {
		t.Error("Tracer should not be nil")
	}
}

func TestTracerNotInitialized(t *testing.T) {
	// Reset tracer to test uninitialized state
	tracer = nil

	tr := Tracer()
	if tr == nil {
		t.Error("Tracer should return a default tracer even when not initialized")
	}
}

func TestStartSpan(t *testing.T) {
	// Initialize tracer
	_, _ = InitTracer("test-service")

	ctx := context.Background()
	ctx, span := StartSpan(ctx, "test-span")

	if span == nil {
		t.Error("Span should not be nil")
	}

	if ctx == nil {
		t.Error("Context should not be nil")
	}

	// End the span
	span.End()
}
