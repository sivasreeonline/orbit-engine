package protocol

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func validRequest() ExecutionRequest {
	return ExecutionRequest{
		ProtocolVersion:    "v2",
		ExecutionID:        "exec_123",
		AttemptID:          "attempt_123",
		CorrelationID:      "corr_123",
		ProblemVersionID:   "problem_v1",
		Action:             ActionRun,
		Language:           LanguageJava,
		RuntimeVersion:     "25",
		RuntimeImageDigest: "sha256:" + strings.Repeat("b", 64),
		SourceArtifactID:   "artifact_123",
		SourceSHA256:       strings.Repeat("a", 64),
		TestBundleID:       "bundle_123",
		ComparisonPolicy:   ComparisonPolicyExactBytes,
		DeadlineUnixMillis: 1_900_000_000_000,
		CancellationRef:    "cancel_123",
		Limits: ResourceLimits{
			CPUQuotaMillis:   1000,
			MemoryBytes:      128 * 1024 * 1024,
			WallTimeMillis:   5000,
			ProcessLimit:     64,
			OutputBytes:      1024 * 1024,
			FilesystemBytes:  64 * 1024 * 1024,
			FilesystemInodes: 4096,
		},
	}
}

func TestExecutionRequestValidateAcceptsValidRequest(t *testing.T) {
	t.Parallel()

	if err := validRequest().Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

func TestExecutionRequestValidateRejectsInvalidFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*ExecutionRequest)
	}{
		{name: "unsupported protocol", mutate: func(request *ExecutionRequest) { request.ProtocolVersion = "v1" }},
		{name: "invalid action", mutate: func(request *ExecutionRequest) { request.Action = "EXEC" }},
		{name: "unsupported language", mutate: func(request *ExecutionRequest) { request.Language = "javascript" }},
		{name: "invalid artifact identifier", mutate: func(request *ExecutionRequest) { request.SourceArtifactID = "../secret" }},
		{name: "invalid source digest", mutate: func(request *ExecutionRequest) { request.SourceSHA256 = "not-a-digest" }},
		{name: "runtime image digest missing prefix", mutate: func(request *ExecutionRequest) { request.RuntimeImageDigest = strings.Repeat("b", 64) }},
		{name: "runtime image digest invalid hex", mutate: func(request *ExecutionRequest) { request.RuntimeImageDigest = "sha256:" + strings.Repeat("z", 64) }},
		{name: "runtime image digest uppercase", mutate: func(request *ExecutionRequest) { request.RuntimeImageDigest = "sha256:" + strings.Repeat("B", 64) }},
		{name: "unsupported comparison policy", mutate: func(request *ExecutionRequest) { request.ComparisonPolicy = "IGNORE_WHITESPACE" }},
		{name: "missing deadline", mutate: func(request *ExecutionRequest) { request.DeadlineUnixMillis = 0 }},
		{name: "missing cancellation reference", mutate: func(request *ExecutionRequest) { request.CancellationRef = "" }},
		{name: "missing memory limit", mutate: func(request *ExecutionRequest) { request.Limits.MemoryBytes = 0 }},
		{name: "negative wall time", mutate: func(request *ExecutionRequest) { request.Limits.WallTimeMillis = -1 }},
		{name: "missing filesystem byte limit", mutate: func(request *ExecutionRequest) { request.Limits.FilesystemBytes = 0 }},
		{name: "missing filesystem inode limit", mutate: func(request *ExecutionRequest) { request.Limits.FilesystemInodes = 0 }},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			request := validRequest()
			test.mutate(&request)

			err := request.Validate()
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v, want ErrInvalidRequest", err)
			}
		})
	}
}

func TestExecutionRequestValidateRejectsWhitespaceAndMissingIDs(t *testing.T) {
	t.Parallel()

	request := validRequest()
	request.ExecutionID = " exec_123 "

	if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected invalid request for whitespace ID, got %v", err)
	}

	request = validRequest()
	request.AttemptID = ""

	if err := request.Validate(); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected invalid request for empty attempt ID, got %v", err)
	}
}


func TestExecutionRequestValidateAgainstTrustedPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*ExecutionRequest)
	}{
		{name: "cpu quota", mutate: func(request *ExecutionRequest) { request.Limits.CPUQuotaMillis++ }},
		{name: "memory", mutate: func(request *ExecutionRequest) { request.Limits.MemoryBytes++ }},
		{name: "wall time", mutate: func(request *ExecutionRequest) { request.Limits.WallTimeMillis++ }},
		{name: "process count", mutate: func(request *ExecutionRequest) { request.Limits.ProcessLimit++ }},
		{name: "output bytes", mutate: func(request *ExecutionRequest) { request.Limits.OutputBytes++ }},
		{name: "filesystem bytes", mutate: func(request *ExecutionRequest) { request.Limits.FilesystemBytes++ }},
		{name: "filesystem inodes", mutate: func(request *ExecutionRequest) { request.Limits.FilesystemInodes++ }},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			request := validRequest()
			maximum := request.Limits
			test.mutate(&request)

			if err := request.ValidateAgainstPolicy(maximum); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v, want ErrInvalidRequest for limit above trusted policy", err)
			}
		})
	}
}

func TestExecutionRequestValidateAgainstPolicyRejectsInvalidMaximum(t *testing.T) {
	t.Parallel()

	request := validRequest()
	maximum := request.Limits
	maximum.MemoryBytes = 0

	if err := request.ValidateAgainstPolicy(maximum); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("error = %v, want ErrInvalidRequest for invalid policy maximum", err)
	}
}

func TestExecutionRequestJSONRoundTrip(t *testing.T) {
	t.Parallel()

	request := validRequest()
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	var decoded ExecutionRequest
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal request: %v", err)
	}
	if !reflect.DeepEqual(decoded, request) {
		t.Fatalf("round-trip mismatch:\n got: %+v\nwant: %+v", decoded, request)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("round-tripped request invalid: %v", err)
	}
}
