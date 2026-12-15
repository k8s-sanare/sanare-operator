package analyzer

import (
	"errors"
	"testing"

	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
)

const testManifest = `{
  "apiVersion": "apps/v1",
  "kind": "Deployment",
  "metadata": {"name": "web"},
  "spec": {"template": {"spec": {"containers": [
    {"name": "app", "image": "nginx:no-such-tag", "env": [{"name": "DB_HOST", "value": "<HOST_1>"}]}
  ]}}}
}`

func testInput() Input {
	return Input{
		Reason:       "ImagePullBackOff",
		AllowedPaths: []string{"/spec/template/spec/containers/0/image", "/spec/template/spec/containers/0/env"},
		Fragments: []sanitizer.SanitizedFragment{
			{ID: "deployment", Kind: sanitizer.FragmentKindManifest, Content: []byte(testManifest)},
		},
		Tokens: []sanitizer.TokenInfo{{Token: "<HOST_1>", Type: sanitizer.TokenTypeHost}},
	}
}

func TestValidateProposal(t *testing.T) {
	tests := []struct {
		name    string
		patch   []PatchOp
		wantErr bool
	}{
		{
			name:  "replace image",
			patch: []PatchOp{{Op: OpReplace, Path: "/spec/template/spec/containers/0/image", Value: "nginx:1.27"}},
		},
		{
			name:  "value with a known token",
			patch: []PatchOp{{Op: OpReplace, Path: "/spec/template/spec/containers/0/env/0/value", Value: "<HOST_1>:5432"}},
		},
		{
			name:  "add to the end of an array",
			patch: []PatchOp{{Op: OpAdd, Path: "/spec/template/spec/containers/0/env/-", Value: "x"}},
		},
		{name: "empty patch", wantErr: true},
		{
			name: "too many operations",
			patch: func() []PatchOp {
				ops := make([]PatchOp, MaxPatchOps+1)
				for i := range ops {
					ops[i] = PatchOp{Op: OpReplace, Path: "/spec/template/spec/containers/0/image", Value: "x"}
				}
				return ops
			}(),
			wantErr: true,
		},
		{
			name:    "remove is not allowed",
			patch:   []PatchOp{{Op: "remove", Path: "/spec/template/spec/containers/0/image"}},
			wantErr: true,
		},
		{
			name:    "path outside allowedPaths",
			patch:   []PatchOp{{Op: OpReplace, Path: "/spec/template/spec/containers/0/name", Value: "x"}},
			wantErr: true,
		},
		{
			name:    "prefix matches only whole segments",
			patch:   []PatchOp{{Op: OpReplace, Path: "/spec/template/spec/containers/0/imagePullPolicy", Value: "Always"}},
			wantErr: true,
		},
		{
			name:    "path outside the pod template",
			patch:   []PatchOp{{Op: OpReplace, Path: "/spec/replicas", Value: "0"}},
			wantErr: true,
		},
		{
			name:    "invented token",
			patch:   []PatchOp{{Op: OpReplace, Path: "/spec/template/spec/containers/0/image", Value: "<HOST_7>/nginx:1.27"}},
			wantErr: true,
		},
		{
			name:    "token in path",
			patch:   []PatchOp{{Op: OpAdd, Path: "/spec/template/spec/containers/0/env/<HOST_1>", Value: "x"}},
			wantErr: true,
		},
		{
			name:    "replace of a missing container",
			patch:   []PatchOp{{Op: OpReplace, Path: "/spec/template/spec/containers/1/image", Value: "nginx:1.27"}},
			wantErr: true,
		},
		{
			name:    "index with a leading zero",
			patch:   []PatchOp{{Op: OpReplace, Path: "/spec/template/spec/containers/00/image", Value: "nginx:1.27"}},
			wantErr: true,
		},
		{
			name:    "not a JSON Pointer",
			patch:   []PatchOp{{Op: OpReplace, Path: "spec/template/spec/containers/0/image", Value: "x"}},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateProposal(testInput(), Proposal{Patch: tt.patch})
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateProposal() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, ErrInvalidResponse) {
				t.Errorf("error = %v, want ErrInvalidResponse", err)
			}
		})
	}
}

func TestValidateProposalWithoutManifest(t *testing.T) {
	in := testInput()
	in.Fragments = nil
	err := ValidateProposal(in, Proposal{Patch: []PatchOp{{Op: OpReplace, Path: "/spec/template/spec/containers/0/image", Value: "x"}}})
	if !errors.Is(err, errNoManifest) || errors.Is(err, ErrInvalidResponse) {
		t.Errorf("error = %v, want errNoManifest and not ErrInvalidResponse", err)
	}
}

func TestPathAllowed(t *testing.T) {
	prefixes := []string{"/spec/template/spec/containers/1/", "/spec/template/metadata/labels"}
	tests := []struct {
		path string
		want bool
	}{
		{path: "/spec/template/spec/containers/1", want: true},
		{path: "/spec/template/spec/containers/1/image", want: true},
		{path: "/spec/template/spec/containers/10/image", want: false},
		{path: "/spec/template/metadata/labels/app", want: true},
		{path: "/spec/template/metadata/labelsx", want: false},
	}
	for _, tt := range tests {
		if got := pathAllowed(tt.path, prefixes); got != tt.want {
			t.Errorf("pathAllowed(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}
