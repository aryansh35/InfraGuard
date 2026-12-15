package main

import rego.v1

test_open_ssh_blocked if {
msgs := deny with input as {
"resource": {
"aws_security_group": {
"open_sg": [{
"ingress": [{
"from_port": 22,
"to_port": 22,
"cidr_blocks": ["0.0.0.0/0"],
}],
"tags": {"Owner": "sec", "Environment": "prod"},
}],
},
},
}
some msg in msgs
startswith(msg, "SG_OPEN_PORT:")
}

test_public_unencrypted_s3_blocked if {
msgs := deny with input as {
"resource": {
"aws_s3_bucket": {
"leaky": [{
"bucket": "leaky-bucket",
"tags": {"Owner": "sec", "Environment": "prod"},
}],
},
},
}
some m1 in msgs
startswith(m1, "S3_PUBLIC_ACCESS:")
some m2 in msgs
startswith(m2, "S3_UNENCRYPTED:")
}

test_public_unencrypted_rds_blocked if {
msgs := deny with input as {
"resource": {
"aws_db_instance": {
"bad_db": [{
"storage_encrypted": false,
"publicly_accessible": true,
"tags": {"Owner": "sec", "Environment": "prod"},
}],
},
},
}
some m1 in msgs
startswith(m1, "RDS_UNENCRYPTED:")
some m2 in msgs
startswith(m2, "RDS_PUBLIC:")
}

test_missing_tags_blocked if {
msgs := deny with input as {
"resource": {
"aws_security_group": {
"untagged_sg": [{
"ingress": [{
"from_port": 443,
"to_port": 443,
"cidr_blocks": ["10.0.0.0/16"],
}],
}],
},
},
}
some msg in msgs
startswith(msg, "MISSING_TAG:")
}

test_compliant_setup_passes if {
msgs := deny with input as {
"resource": {
"aws_s3_bucket": {
"safe": [{
"bucket": "safe-bucket",
"tags": {"Owner": "sec", "Environment": "prod"},
}],
},
"aws_s3_bucket_public_access_block": {
"safe": [{
"bucket": "${aws_s3_bucket.safe.id}",
"block_public_acls": true,
"block_public_policy": true,
"ignore_public_acls": true,
"restrict_public_buckets": true,
}],
},
"aws_s3_bucket_server_side_encryption_configuration": {
"safe": [{
"bucket": "${aws_s3_bucket.safe.id}",
}],
},
},
}
count(msgs) == 0
}
