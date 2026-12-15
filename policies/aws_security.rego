package main

import rego.v1

sensitive_ports := {0, 22, 3389, 5432, 3306}
tagged_resource_types := {"aws_s3_bucket", "aws_security_group", "aws_db_instance"}
required_tags := {"Owner", "Environment"}

exposes_sensitive_port(rule) if {
some port in sensitive_ports
rule.from_port <= port
rule.to_port >= port
}

has_full_public_block(bucket_name) if {
resources := object.get(input, "resource", {})
some _, blocks in object.get(resources, "aws_s3_bucket_public_access_block", {})
some block in blocks
contains(block.bucket, sprintf("aws_s3_bucket.%s", [bucket_name]))
block.block_public_acls == true
block.block_public_policy == true
block.ignore_public_acls == true
block.restrict_public_buckets == true
}

has_s3_encryption(bucket_name) if {
resources := object.get(input, "resource", {})
some _, configs in object.get(resources, "aws_s3_bucket_server_side_encryption_configuration", {})
some cfg in configs
contains(cfg.bucket, sprintf("aws_s3_bucket.%s", [bucket_name]))
}

deny contains msg if {
resources := object.get(input, "resource", {})
some name, configs in object.get(resources, "aws_security_group", {})
some sg in configs
some rule in object.get(sg, "ingress", [])
some cidr in object.get(rule, "cidr_blocks", [])
cidr in {"0.0.0.0/0", "::/0"}
exposes_sensitive_port(rule)

msg := sprintf("SG_OPEN_PORT: Security group '%s' exposes ports %d-%d to %s", [name, rule.from_port, rule.to_port, cidr])
}

deny contains msg if {
resources := object.get(input, "resource", {})
some name, _ in object.get(resources, "aws_s3_bucket", {})
not has_full_public_block(name)

msg := sprintf("S3_PUBLIC_ACCESS: S3 bucket '%s' must have a complete aws_s3_bucket_public_access_block enabled", [name])
}

deny contains msg if {
resources := object.get(input, "resource", {})
some name, _ in object.get(resources, "aws_s3_bucket", {})
not has_s3_encryption(name)

msg := sprintf("S3_UNENCRYPTED: S3 bucket '%s' must enable server-side encryption", [name])
}

deny contains msg if {
resources := object.get(input, "resource", {})
some name, configs in object.get(resources, "aws_db_instance", {})
some db in configs
not object.get(db, "storage_encrypted", false)

msg := sprintf("RDS_UNENCRYPTED: Database '%s' must set storage_encrypted = true", [name])
}

deny contains msg if {
resources := object.get(input, "resource", {})
some name, configs in object.get(resources, "aws_db_instance", {})
some db in configs
object.get(db, "publicly_accessible", false) == true

msg := sprintf("RDS_PUBLIC: Database '%s' must not be publicly accessible", [name])
}

deny contains msg if {
resources := object.get(input, "resource", {})
some res_type in tagged_resource_types
some name, configs in object.get(resources, res_type, {})
some cfg in configs
tags := object.get(cfg, "tags", {})
some req_tag in required_tags
val := object.get(tags, req_tag, "")
trim_space(val) == ""

msg := sprintf("MISSING_TAG: Resource '%s.%s' is missing required tag '%s'", [res_type, name, req_tag])
}
