package iampolicy

import (
	"strings"
	"testing"
)

func parseStatements(t *testing.T, stmts string) *Policy {
	t.Helper()
	p, err := Parse(`{"Statement":[` + stmts + `]}`)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRemoved(t *testing.T) {
	const read = `{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::b/*"}`
	for name, tc := range map[string]struct{ before, after, want string }{
		"same":               {read, read, ""},
		"split in two":       {read, `{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"},{"Effect":"Allow","Action":"s3:putobject","Resource":"arn:aws:s3:::*"}`, ""},
		"covered by a glob":  {read, `{"Effect":"Allow","Action":"s3:*Object","Resource":"arn:aws:s3:::?/*"}`, ""},
		"covered by all but": {read, `{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}`, ""},
		"excluded by all but": {read, `{"Effect":"Allow","NotAction":"s3:Put*","Resource":"*"}`,
			"no longer allows `s3:PutObject` on `arn:aws:s3:::b/*`"},
		"action gone": {read, `{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`,
			"no longer allows `s3:PutObject` on `arn:aws:s3:::b/*`"},
		"narrower resource": {read, `{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::b/x/*"}`,
			"no longer allows `s3:GetObject`, `s3:PutObject` on `arn:aws:s3:::b/*`"},
		"wildcard narrowed": {`{"Effect":"Allow","Action":"s3:*","Resource":"*"}`, `{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}`,
			"no longer allows `s3:*` on `*` (it keeps `s3:GetObject`)"},
		"condition added": {`{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}`, `{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}`,
			"adds or changes a condition on `s3:GetObject` on `*`"},
		"condition loosened": {`{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:SourceVpc":"a"}}}`, `{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:SourceVpc":["a","b"]}}}`, ""},
		"equals to like":     {`{"Effect":"Allow","Action":"a:b","Resource":"*","Condition":{"StringEquals":{"x:sub":"repo:a/b:main"}}}`, `{"Effect":"Allow","Action":"a:b","Resource":"*","Condition":{"StringLike":{"X:Sub":"repo:a/*"}}}`, ""},
		"like to equals": {`{"Effect":"Allow","Action":"a:b","Resource":"*","Condition":{"StringLike":{"x:sub":"repo:a/*"}}}`, `{"Effect":"Allow","Action":"a:b","Resource":"*","Condition":{"StringEquals":{"x:sub":"repo:a/b:main"}}}`,
			"adds or changes a condition on `a:b` on `*`"},
		"value dropped": {`{"Effect":"Allow","Action":"a:b","Resource":"*","Condition":{"StringEquals":{"x:sub":["a","b"]}}}`, `{"Effect":"Allow","Action":"a:b","Resource":"*","Condition":{"StringEquals":{"x:sub":"a"}}}`,
			"adds or changes a condition on `a:b` on `*`"},
		"deny added": {read, read + `,{"Effect":"Deny","Action":"s3:*","Resource":"*"}`, "adds a Deny of `s3:*`"},
		"principal gone": {`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":["arn:aws:iam::111122223333:role/a","arn:aws:iam::111122223333:role/b"]}}`,
			`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::111122223333:role/a"}}`,
			"no longer names `AWS:arn:aws:iam::111122223333:role/b`"},
		"account spelt another way": {`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"111122223333"}}`,
			`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::111122223333:root"}}`, ""},
		"percent sign in a resource": {`{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/%s"}`, `{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}`,
			"no longer allows `s3:GetObject` on `arn:aws:s3:::b/%s`"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := strings.Join(Removed(parseStatements(t, tc.before), parseStatements(t, tc.after)), "; "); got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestAdmin(t *testing.T) {
	for doc, want := range map[string]bool{
		`{"Effect":"Allow","Action":"*","Resource":"*"}`:                                                     true,
		`{"Effect":"Allow","Action":"s3:*","Resource":"*"}`:                                                  false,
		`{"Effect":"Deny","Action":"*","Resource":"*"}`:                                                      false,
		`{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}`: false,
	} {
		if got := Admin(parseStatements(t, doc)); got != want {
			t.Errorf("Admin(%s) = %v", doc, got)
		}
	}
}
