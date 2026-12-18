package main

import (
	"reflect"
	"testing"
)

func TestDropPendingDeletesOnlyOurs(t *testing.T) {
	ops := []string{
		`\??\C:\Program Files\CLUCKIFY\cluckify-svc.exe`, ``, // ours, delete → dropped
		`\??\C:\Temp\other.dll`, ``, // someone else's delete → kept
		`\??\C:\Program Files\CLUCKIFY\cluckify-recover.exe`, `\??\C:\x\y.exe`, // ours, but a rename → kept
		`\??\c:\program files\cluckify\CLUCKIFY-SVC.EXE.del-42`, ``, // renamed copy: not in the list → kept
	}
	ours := []string{`C:\Program Files\CLUCKIFY\cluckify-svc.exe`, `C:\Program Files\CLUCKIFY\cluckify-recover.exe`}
	kept, dropped := dropPendingDeletes(ops, ours)
	want := []string{ops[2], ops[3], ops[4], ops[5], ops[6], ops[7]}
	if !reflect.DeepEqual(kept, want) {
		t.Fatalf("kept %q", kept)
	}
	if len(dropped) != 1 || dropped[0] != ops[0] {
		t.Fatalf("dropped %q", dropped)
	}
	if k, d := dropPendingDeletes(nil, ours); k != nil || d != nil {
		t.Fatal("empty input")
	}
}
