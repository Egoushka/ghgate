package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"sort"
	"strconv"
	"testing"
)

// The public surface: the CLI verbs and the admin routes, read from the code that dispatches them.
// A change here is deliberate: edit the lists in this commit and bump the version by the rule
// (a new verb or route is a minor, a removed or renamed one a major).
var (
	wantVerbs  = []string{"--version", "app-register", "ca", "doctor", "hash-token", "healthcheck", "serve", "version"}
	wantRoutes = []string{"GET /ca.pem", "GET /healthz", "GET /installations/{cred}/{owner}", "GET /stats"}
)

func parse(t *testing.T, file string) *ast.File {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestVerbsAreThePublicSurface(t *testing.T) {
	var got []string
	ast.Inspect(parse(t, "main.go"), func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "main" {
			return true
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			if cc, ok := n.(*ast.CaseClause); ok {
				for _, e := range cc.List {
					s, _ := strconv.Unquote(e.(*ast.BasicLit).Value)
					got = append(got, s)
				}
			}
			return true
		})
		return false
	})
	sort.Strings(got)
	if !reflect.DeepEqual(got, wantVerbs) {
		t.Fatalf("CLI verbs changed: got %v, want %v (update wantVerbs and bump the version by the rule)", got, wantVerbs)
	}
}

func TestAdminRoutesAreThePublicSurface(t *testing.T) {
	var got []string
	ast.Inspect(parse(t, "../../internal/proxy/proxy.go"), func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "HandleFunc" {
			s, _ := strconv.Unquote(c.Args[0].(*ast.BasicLit).Value)
			got = append(got, s)
		}
		return true
	})
	sort.Strings(got)
	if !reflect.DeepEqual(got, wantRoutes) {
		t.Fatalf("admin routes changed: got %v, want %v (update wantRoutes and bump the version by the rule)", got, wantRoutes)
	}
}
