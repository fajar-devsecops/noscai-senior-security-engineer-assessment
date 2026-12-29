# Private document storage for ClinicOS.
# Requires a recent hashicorp/aws provider.

resource "aws_s3_bucket" "clinic_docs" {
  bucket        = "clinicos-dev-documents-export"
  force_destroy = false
}

# Enforce private bucket access.
resource "aws_s3_bucket_public_access_block" "clinic_docs" {
  bucket = aws_s3_bucket.clinic_docs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Disable ACL-based access control.
resource "aws_s3_bucket_ownership_controls" "clinic_docs" {
  bucket = aws_s3_bucket.clinic_docs.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Enable encryption at rest using S3-managed keys.
resource "aws_s3_bucket_server_side_encryption_configuration" "clinic_docs" {
  bucket = aws_s3_bucket.clinic_docs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Deny requests that do not use HTTPS.
resource "aws_s3_bucket_policy" "clinic_docs" {
  bucket = aws_s3_bucket.clinic_docs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.clinic_docs.arn,
          "${aws_s3_bucket.clinic_docs.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}

# Restrict document-service permissions to this bucket only.
resource "aws_iam_policy" "doc_service_policy" {
  name        = "doc-service-policy"
  description = "Least-privilege access to ClinicOS document storage."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ListClinicDocuments"
        Effect = "Allow"
        Action = [
          "s3:ListBucket"
        ]
        Resource = aws_s3_bucket.clinic_docs.arn
      },
      {
        Sid    = "ReadWriteClinicDocuments"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject",
          "s3:AbortMultipartUpload"
        ]
        Resource = "${aws_s3_bucket.clinic_docs.arn}/*"
      }
    ]
  })
}

# Only the application security group may access PostgreSQL.
variable "vpc_id" {
  description = "VPC where the application and PostgreSQL security groups reside."
  type        = string

  validation {
    condition     = can(regex("^vpc-[0-9a-f]+$", var.vpc_id))
    error_message = "Provide a valid AWS VPC ID."
  }
}

variable "application_security_group_id" {
  description = "Security group ID attached to the authorized application workload."
  type        = string

  validation {
    condition     = can(regex("^sg-[0-9a-f]+$", var.application_security_group_id))
    error_message = "Provide a valid AWS security group ID."
  }
}

resource "aws_security_group" "postgres_sg" {
  name        = "postgres-sg"
  description = "PostgreSQL access restricted to the application workload."
  vpc_id      = var.vpc_id

  ingress {
    description     = "PostgreSQL from application security group only"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [var.application_security_group_id]
  }
}
