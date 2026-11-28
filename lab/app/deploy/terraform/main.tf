# Planted: a storage bucket anyone on the internet can read.
resource "aws_s3_bucket" "exports" {
  bucket = "lab-shop-exports"
}

resource "aws_s3_bucket_acl" "exports" {
  bucket = aws_s3_bucket.exports.id
  acl    = "public-read"
}
