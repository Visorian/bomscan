package kernel

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func TestDirectMapGivesRootToTheCaller(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		own        int
		want       []syscall.SysProcIDMap
	}{
		{"root", "0 100000 65536\n", 0, []syscall.SysProcIDMap{{Size: 1}, {ContainerID: 1, HostID: 1, Size: 65535}}},
		{"user inside the range", "0 0 4294967295\n", 1000, []syscall.SysProcIDMap{
			{HostID: 1000, Size: 1}, {ContainerID: 1, Size: 1000}, {ContainerID: 1001, HostID: 1001, Size: 4294966294},
		}},
		{"split range", "         0       1000          1\n         1     100000      65536\n", 0, []syscall.SysProcIDMap{
			{Size: 1}, {ContainerID: 1, HostID: 1, Size: 65536},
		}},
		{"single ID", "0 1000 1\n", 0, nil},
	} {
		file := filepath.Join(t.TempDir(), "map")
		if err := os.WriteFile(file, []byte(tc.file), 0644); err != nil {
			t.Fatal(err)
		}
		got, err := directMap(file, tc.own)
		if !slices.Equal(got, tc.want) || (err != nil) != (tc.want == nil) {
			t.Errorf("%s: %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
}
