package compatibility

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRegisterFlagsAndValidateCompatContext(t *testing.T) {
	origCtx := compatCtx
	t.Cleanup(func() {
		compatCtx = origCtx
	})

	fs := flag.NewFlagSet("compat-unit", flag.ContinueOnError)
	registerFlags(fs)
	require.NoError(t, fs.Parse([]string{
		"-current-frps-path=/tmp/cur-frps",
		"-current-frpc-path=/tmp/cur-frpc",
		"-baseline-frps-path=/tmp/base-frps",
		"-baseline-frpc-path=/tmp/base-frpc",
		"-baseline-version=v0.70.0",
		"-log-level=warn",
		"-debug=true",
		"-run-current-current=false",
	}))

	require.Equal(t, "/tmp/cur-frps", compatCtx.CurrentFRPSPath)
	require.Equal(t, "/tmp/cur-frpc", compatCtx.CurrentFRPCPath)
	require.Equal(t, "/tmp/base-frps", compatCtx.BaselineFRPSPath)
	require.Equal(t, "/tmp/base-frpc", compatCtx.BaselineFRPCPath)
	require.Equal(t, "v0.70.0", compatCtx.BaselineVersion)
	require.Equal(t, "warn", compatCtx.LogLevel)
	require.True(t, compatCtx.Debug)
	require.False(t, compatCtx.RunCurrentCurrent)

	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	require.NoError(t, os.WriteFile(bin, []byte("ok"), 0o600))

	valid := compatTestContext{
		CurrentFRPSPath:  bin,
		CurrentFRPCPath:  bin,
		BaselineFRPSPath: bin,
		BaselineFRPCPath: bin,
	}
	require.NoError(t, validateCompatContext(&valid))

	for _, tc := range []struct {
		name string
		ctx  compatTestContext
		want string
	}{
		{
			name: "empty baseline frps",
			ctx:  compatTestContext{CurrentFRPSPath: bin, CurrentFRPCPath: bin, BaselineFRPCPath: bin},
			want: "can't be empty",
		},
		{
			name: "empty current frpc",
			ctx:  compatTestContext{CurrentFRPSPath: bin, BaselineFRPSPath: bin, BaselineFRPCPath: bin},
			want: "can't be empty",
		},
		{
			name: "missing file",
			ctx: compatTestContext{
				CurrentFRPSPath:  bin,
				CurrentFRPCPath:  bin,
				BaselineFRPSPath: filepath.Join(dir, "does-not-exist"),
				BaselineFRPCPath: bin,
			},
			want: "load baseline-frps-path error",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateCompatContext(&tc.ctx)
			require.ErrorContains(t, err, tc.want)
		})
	}
}
