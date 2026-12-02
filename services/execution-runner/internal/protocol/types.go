package protocol

type Action string

const (
	ActionRun    Action = "RUN"
	ActionSubmit Action = "SUBMIT"
)

type Language string

const (
	LanguageJava   Language = "java"
	LanguagePython Language = "python"
)

// ComparisonPolicy defines the byte-level output comparison used by the
// trusted assessment service. Only exact bytes are supported by protocol v2.
type ComparisonPolicy string

const (
	ComparisonPolicyExactBytes ComparisonPolicy = "EXACT_BYTES"
)

type ResourceLimits struct {
	CPUQuotaMillis     int64 `json:"cpuQuotaMillis"`
	MemoryBytes        int64 `json:"memoryBytes"`
	WallTimeMillis     int64 `json:"wallTimeMillis"`
	ProcessLimit       int64 `json:"processLimit"`
	OutputBytes        int64 `json:"outputBytes"`
	FilesystemBytes    int64 `json:"filesystemBytes"`
	FilesystemInodes   int64 `json:"filesystemInodes"`
}

// ExecutionRequest is an internal control-plane contract. It carries opaque
// artifact references only; source code and hidden test contents are excluded.
//
// Tenant ownership is derived from the authenticated service envelope and
// artifact authorization, never from a student-controlled tenant field.
type ExecutionRequest struct {
	ProtocolVersion      string           `json:"protocolVersion"`
	ExecutionID          string           `json:"executionId"`
	AttemptID            string           `json:"attemptId"`
	CorrelationID        string           `json:"correlationId"`
	ProblemVersionID     string           `json:"problemVersionId"`
	Action               Action           `json:"action"`
	Language             Language         `json:"language"`
	RuntimeVersion       string           `json:"runtimeVersion"`
	RuntimeImageDigest   string           `json:"runtimeImageDigest"`
	SourceArtifactID     string           `json:"sourceArtifactId"`
	SourceSHA256         string           `json:"sourceSha256"`
	TestBundleID         string           `json:"testBundleId"`
	ComparisonPolicy     ComparisonPolicy `json:"comparisonPolicy"`
	DeadlineUnixMillis   int64            `json:"deadlineUnixMillis"`
	CancellationRef      string           `json:"cancellationRef"`
	Limits               ResourceLimits   `json:"limits"`
}
