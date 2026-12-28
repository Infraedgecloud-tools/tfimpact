package rules

import "testing"

func TestLifecycleExpiry(t *testing.T) {
	rule := func(days float64, prefix, status string) obj {
		return obj{"status": status, "filter": []any{obj{"prefix": prefix}}, "expiration": []any{obj{"days": days}}}
	}
	conf := func(rules ...any) obj { return obj{"bucket": "logs", "rule": rules} }
	up := func(before, after obj) string {
		return wrap(rc("aws_s3_bucket_lifecycle_configuration.l", "aws_s3_bucket_lifecycle_configuration", []string{"update"}, "", before, after))
	}
	kept := []string{"PLAN-DATA-003"}
	long := conf(rule(365, "", "Enabled"))
	expect(t, up(long, conf(rule(30, "", "Enabled"))), []string{"high PLAN-DATA-003"}, nil)
	expect(t, up(conf(rule(30, "", "Disabled")), conf(rule(30, "", "Enabled"))), kept, nil)
	expect(t, up(long, conf(rule(365, "", "Enabled"), rule(7, "tmp/", "Enabled"))), kept, nil)
	expect(t, up(long, conf(rule(400, "", "Enabled"))), nil, kept)
	expect(t, up(long, conf(rule(365, "", "Enabled"), rule(400, "tmp/", "Enabled"))), nil, kept)

	create := rc("aws_s3_bucket_lifecycle_configuration.l", "aws_s3_bucket_lifecycle_configuration", []string{"create"}, "", nil, long)
	expect(t, wrap(create), []string{"medium PLAN-DATA-003"}, nil)
	expect(t, wrap(create, rc("aws_s3_bucket.b", "aws_s3_bucket", []string{"create"}, "", nil, obj{"bucket": "logs"})), nil, kept)
}

func TestShorterRetention(t *testing.T) {
	logs := func(before, after float64) string {
		return wrap(rc("aws_cloudwatch_log_group.g", "aws_cloudwatch_log_group", []string{"update"}, "", obj{"retention_in_days": before}, obj{"retention_in_days": after}))
	}
	kept := []string{"PLAN-DATA-003"}
	expect(t, logs(90, 7), kept, nil)
	expect(t, logs(0, 7), kept, nil) // 0 is for ever
	expect(t, logs(7, 0), nil, kept)
	expect(t, logs(7, 90), nil, kept)
}

func TestTrailRecordsLess(t *testing.T) {
	sel := func(rw string, buckets ...any) []any {
		s := obj{"read_write_type": rw, "include_management_events": true}
		if len(buckets) > 0 {
			s["data_resource"] = []any{obj{"type": "AWS::S3::Object", "values": buckets}}
		}
		return []any{s}
	}
	trail := func(before, after []any) string {
		return wrap(rc("aws_cloudtrail.t", "aws_cloudtrail", []string{"update"}, "", obj{"event_selector": before}, obj{"event_selector": after}))
	}
	less := []string{"`aws_cloudtrail.t` records fewer events"}
	expect(t, trail(sel("All", "arn:aws:s3"), sel("All")), less, nil)
	expect(t, trail(sel("All"), sel("WriteOnly")), less, nil)
	expect(t, trail(sel("All", "arn:aws:s3"), sel("All", "arn:aws:s3:::one/")), less, nil)
	// Wider, or the default written out.
	expect(t, trail(sel("All", "arn:aws:s3:::one/"), sel("All", "arn:aws:s3")), nil, less)
	expect(t, trail(nil, sel("All")), nil, less)
}

func TestBucketPolicyRemoved(t *testing.T) {
	del := func(doc string) string {
		return wrap(rc("aws_s3_bucket_policy.p", "aws_s3_bucket_policy", []string{"delete"}, "", obj{"bucket": "b", "policy": doc}, nil))
	}
	allow := `{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}`
	deny := `{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::b/*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}`
	expect(t, del(`{"Statement":[`+allow+`]}`), []string{"PLAN-IAM-004"}, []string{"PLAN-DELETE-001"})
	expect(t, del(`{"Statement":[`+allow+`,`+deny+`]}`), []string{"PLAN-DELETE-001"}, nil)
}

// When the bucket goes too, its loss is what matters.
func TestPolicyRemovedWithItsBucket(t *testing.T) {
	expect(t, wrap(
		rc("aws_s3_bucket_policy.p", "aws_s3_bucket_policy", []string{"delete"}, "", obj{"bucket": "b", "policy": `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}`}, nil),
		rc("aws_s3_bucket.b", "aws_s3_bucket", []string{"delete"}, "", obj{"bucket": "b"}, nil)),
		[]string{"PLAN-DATA-001"}, []string{"PLAN-IAM-004", "PLAN-DELETE-001"})
}

// An endpoint policy grants nothing, so a wide one is no exposure.
func TestEndpointPolicy(t *testing.T) {
	wide := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}]}`
	narrow := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}]}`
	up := func(before, after string) string {
		return wrap(rc("aws_vpc_endpoint_policy.p", "aws_vpc_endpoint_policy", []string{"update"}, "", obj{"policy": before}, obj{"policy": after}))
	}
	expect(t, up(narrow, wide), nil, []string{"PLAN-IAM"})
	expect(t, up(wide, narrow), []string{"less can pass this VPC endpoint"}, []string{"PLAN-IAM-001"})
}
