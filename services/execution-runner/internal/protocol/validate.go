package protocol

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

var ErrInvalidRequest = errors.New("invalid execution request")

func (request ExecutionRequest) Validate() error {
	if request.ProtocolVersion != "v2" {
		return fieldError("protocolVersion", "must be v2")
	}
	if err := validateOpaqueID("executionId", request.ExecutionID); err != nil {
		return err
	}
	if err := validateOpaqueID("attemptId", request.AttemptID); err != nil {
		return err
	}
	if err := validateOpaqueID("correlationId", request.CorrelationID); err != nil {
		return err
	}
	if err := validateOpaqueID("problemVersionId", request.ProblemVersionID); err != nil {
		return err
	}
	if err := validateOpaqueID("sourceArtifactId", request.SourceArtifactID); err != nil {
		return err
	}
	if err := validateOpaqueID("testBundleId", request.TestBundleID); err != nil {
		return err
	}
	if err := validateOpaqueID("cancellationRef", request.CancellationRef); err != nil {
		return err
	}

	if request.Action != ActionRun && request.Action != ActionSubmit {
		return fieldError("action", "must be RUN or SUBMIT")
	}
	if request.Language != LanguageJava && request.Language != LanguagePython {
		return fieldError("language", "must be java or python")
	}
	if !isBoundedToken(request.RuntimeVersion, 1, 32) {
		return fieldError("runtimeVersion", "must contain 1 to 32 non-whitespace characters")
	}
	if err := validateSHA256Digest("runtimeImageDigest", request.RuntimeImageDigest, true); err != nil {
		return err
	}
	if err := validateSHA256Digest("sourceSha256", request.SourceSHA256, false); err != nil {
		return err
	}
	if request.ComparisonPolicy != ComparisonPolicyExactBytes {
		return fieldError("comparisonPolicy", "must be EXACT_BYTES")
	}
	if request.DeadlineUnixMillis <= 0 {
		return fieldError("deadlineUnixMillis", "must be a positive Unix timestamp in milliseconds")
	}

	if request.Limits.CPUQuotaMillis <= 0 {
		return fieldError("limits.cpuQuotaMillis", "must be positive")
	}
	if request.Limits.MemoryBytes <= 0 {
		return fieldError("limits.memoryBytes", "must be positive")
	}
	if request.Limits.WallTimeMillis <= 0 {
		return fieldError("limits.wallTimeMillis", "must be positive")
	}
	if request.Limits.ProcessLimit <= 0 {
		return fieldError("limits.processLimit", "must be positive")
	}
	if request.Limits.OutputBytes <= 0 {
		return fieldError("limits.outputBytes", "must be positive")
	}
	if request.Limits.FilesystemBytes <= 0 {
		return fieldError("limits.filesystemBytes", "must be positive")
	}
	if request.Limits.FilesystemInodes <= 0 {
		return fieldError("limits.filesystemInodes", "must be positive")
	}

	return nil
}


 // ValidateAgainstPolicy checks the structurally valid request against maxima
 // supplied by trusted server-side policy. Student input must never choose the
 // maximum policy itself.
 func (request ExecutionRequest) ValidateAgainstPolicy(maximum ResourceLimits) error {
  if err := request.Validate(); err != nil {
   return err
  }

  limits := []struct {
   field string
   value int64
   max   int64
  }{
   {"cpuQuotaMillis", request.Limits.CPUQuotaMillis, maximum.CPUQuotaMillis},
   {"memoryBytes", request.Limits.MemoryBytes, maximum.MemoryBytes},
   {"wallTimeMillis", request.Limits.WallTimeMillis, maximum.WallTimeMillis},
   {"processLimit", request.Limits.ProcessLimit, maximum.ProcessLimit},
   {"outputBytes", request.Limits.OutputBytes, maximum.OutputBytes},
   {"filesystemBytes", request.Limits.FilesystemBytes, maximum.FilesystemBytes},
   {"filesystemInodes", request.Limits.FilesystemInodes, maximum.FilesystemInodes},
  }

  for _, limit := range limits {
   if limit.max <= 0 {
    return fieldError("policy.limits."+limit.field, "must be positive")
   }
   if limit.value > limit.max {
    return fieldError("limits."+limit.field, "exceeds trusted policy maximum")
   }
  }
  return nil
}

func validateSHA256Digest(field string, value string, requirePrefix bool) error {
	digestValue := value
	if requirePrefix {
		const prefix = "sha256:"
		if !strings.HasPrefix(value, prefix) {
			return fieldError(field, "must use the sha256:<64 lowercase hexadecimal characters> format")
		}
		digestValue = strings.TrimPrefix(value, prefix)
	}
	if len(digestValue) != 64 || strings.ToLower(digestValue) != digestValue {
		return fieldError(field, "must be a 64-character lowercase hexadecimal SHA-256 digest")
	}
	digest, err := hex.DecodeString(digestValue)
	if err != nil || len(digest) != 32 {
		return fieldError(field, "must be a 64-character lowercase hexadecimal SHA-256 digest")
	}
	return nil
}

func validateOpaqueID(field string, value string) error {
	if !isBoundedToken(value, 1, 128) {
		return fieldError(field, "must contain 1 to 128 non-whitespace characters")
	}

	for _, character := range value {
		if !(character >= 'a' && character <= 'z') &&
			!(character >= 'A' && character <= 'Z') &&
			!(character >= '0' && character <= '9') &&
			character != '-' && character != '_' {
			return fieldError(field, "contains an unsupported character")
		}
	}

	return nil
}

func isBoundedToken(value string, minLength int, maxLength int) bool {
	trimmed := strings.TrimSpace(value)
	return len(trimmed) >= minLength && len(trimmed) <= maxLength && trimmed == value
}

func fieldError(field string, detail string) error {
	return fmt.Errorf("%w: %s %s", ErrInvalidRequest, field, detail)
}
