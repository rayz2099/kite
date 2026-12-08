//go:build darwin

package mitm

import (
	"errors"
	"testing"
)

func TestParseDefaultKeychainOutput(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{
			name: "standard quoted output",
			raw:  `    "/Users/test/Library/Keychains/login.keychain-db"` + "\n",
			want: "/Users/test/Library/Keychains/login.keychain-db",
		},
		{
			name: "unquoted output",
			raw:  "  /Library/Keychains/login.keychain-db\n",
			want: "/Library/Keychains/login.keychain-db",
		},
		{
			name:    "empty quotes",
			raw:     `   ""  `,
			wantErr: true,
		},
		{
			name:    "blank string",
			raw:     "   \n\t ",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseDefaultKeychainOutput(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				if !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("err = %v, want ErrInvalidConfig", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
